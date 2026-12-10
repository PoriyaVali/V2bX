package cmd

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/memguard"
	"github.com/PoriyaVali/V2bX/common/metrics"
	"github.com/PoriyaVali/V2bX/common/shield"
	"github.com/PoriyaVali/V2bX/common/smartdns"
	"github.com/PoriyaVali/V2bX/conf"
	vCore "github.com/PoriyaVali/V2bX/core"
	"github.com/PoriyaVali/V2bX/limiter"
	"github.com/PoriyaVali/V2bX/node"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

var (
	config string
	watch  bool
)

var serverCommand = cobra.Command{
	Use:   "server",
	Short: "Run V2bX server",
	// RunE, not Run: a start that fails must end the process with a non-zero
	// status. With Run the error was only logged and the process exited 0, and
	// the systemd unit restarts on FAILURE only - so a node that booted while the
	// panel was unreachable simply stayed down until someone noticed.
	RunE: serverHandle,
	Args: cobra.NoArgs,
}

func init() {
	serverCommand.PersistentFlags().
		StringVarP(&config, "config", "c",
			"/etc/V2bX/config.json", "config file path")
	serverCommand.PersistentFlags().
		BoolVarP(&watch, "watch", "w",
			true, "watch file path change")
	command.AddCommand(&serverCommand)
}

// logLevel reads Log.Level. Every value sets a level: an embedded core's
// package may have changed the process default (Mihomo's sets debug), so a
// blank or misspelt level used to leave the journal at whatever that was.
func logLevel(level string) (log.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "info":
		return log.InfoLevel, nil
	case "debug", "trace":
		return log.DebugLevel, nil
	case "warn", "warning":
		return log.WarnLevel, nil
	case "error":
		return log.ErrorLevel, nil
	case "none", "silent", "off":
		return log.PanicLevel, nil
	}
	return log.InfoLevel, fmt.Errorf("unknown log level %q (use debug, info, warn, error or none)", level)
}

func serverHandle(_ *cobra.Command, _ []string) error {
	showVersion()
	// Before any node builds its panel client, so every request carries it.
	panel.SetVersion(version)
	c := conf.New()
	if err := c.LoadFromPath(config); err != nil {
		return fmt.Errorf("load config file: %w", err)
	}
	level, levelErr := logLevel(c.LogConfig.Level)
	log.SetLevel(level)
	if levelErr != nil {
		log.WithError(levelErr).Warn("Using log level info")
	}
	if c.LogConfig.Output != "" {
		f, err := os.OpenFile(c.LogConfig.Output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			// Keep stdout. Handing logrus the nil *os.File from a failed open
			// silently discarded every log line from then on.
			log.WithField("err", err).Error("Open log file failed, using stdout instead")
		} else {
			log.SetOutput(f)
		}
	}
	// Before anything allocates much: the soft limit steers the collector from
	// the first connection on.
	memguard.Start(c.MemoryConfig.LimitPercent)
	// Before any core is built: each is pointed at the forwarder as it is.
	startDNS(c.DNSConfig)
	defer smartdns.Disable()
	limiter.Init()
	// Before the nodes, so each tells it its port as it comes up. What it
	// learned (trusted addresses, repeat offenders) is kept beside the config.
	shield.Start(c.ShieldConfig, filepath.Join(filepath.Dir(config), "shield-state.json"))
	defer shield.Stop()
	log.Info("Start V2bX...")
	vc, err := vCore.NewCore(c.CoresConfig)
	if err != nil {
		return fmt.Errorf("new core: %w", err)
	}
	if err = vc.Start(); err != nil {
		_ = vc.Close()
		return fmt.Errorf("start core: %w", err)
	}
	// lifecycle keeps a config reload and the shutdown from overlapping: the
	// reload runs on the watcher's goroutine and replaces nodes and vc, which
	// the shutdown below closes. stopping tells a reload that was waiting for
	// the lock that there is nothing left to reload.
	var (
		lifecycle sync.Mutex
		stopping  bool
		nodes     *node.Node
	)
	// A closure, not `defer vc.Close()`: that form binds the core that exists
	// right now, so after a reload the process would close the old one on exit
	// and leave the running one open. Close nodes before vc under lifecycle so
	// early startup failures (metrics.Start / c.Watch) and fatal reloads also
	// tear down running nodes cleanly.
	defer func() {
		lifecycle.Lock()
		defer lifecycle.Unlock()
		stopping = true
		if nodes != nil {
			nodes.Close()
		}
		if vc != nil {
			_ = vc.Close()
		}
	}()
	log.Info("Core ", vc.Type(), " started")
	nodes = node.New()
	if err = nodes.Start(c.NodeConfig, vc); err != nil {
		return fmt.Errorf("run nodes: %w", err)
	}
	if err := metrics.Start(c.MetricsConfig.Listen); err != nil {
		return fmt.Errorf("start metrics: %w", err)
	}
	fatalCh := make(chan error, 1)
	reloader := &serverReloader{
		lifecycle:    &lifecycle,
		stopping:     &stopping,
		vc:           &vc,
		nodesClose:   nodes.Close,
		nodesStart:   nodes.Start,
		newCore:      vCore.NewCore,
		startMetrics: metrics.Start,
		fatalCh:      fatalCh,
	}
	xdns := os.Getenv("XRAY_DNS_PATH")
	sdns := os.Getenv("SING_DNS_PATH")
	if watch {
		err = c.Watch(config, xdns, sdns, reloader.reload)
		if err != nil {
			return fmt.Errorf("start watch: %w", err)
		}
	}
	// clear memory
	runtime.GC()
	// wait exit signal or fatal reload error
	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(osSignals)
	select {
	case <-osSignals:
		return nil
	case err := <-fatalCh:
		return err
	}
}

type serverReloader struct {
	lifecycle    *sync.Mutex
	stopping     *bool
	vc           *vCore.Core
	nodesClose   func()
	nodesStart   func([]conf.NodeConfig, vCore.Core) error
	newCore      func([]conf.CoreConfig) (vCore.Core, error)
	startMetrics func(string) error
	fatalCh      chan error
}

func (r *serverReloader) reload(next *conf.Conf) error {
	r.lifecycle.Lock()
	defer r.lifecycle.Unlock()
	if *r.stopping {
		return nil
	}
	// Decode/build the replacement before retiring healthy nodes. A bad
	// DNS, route or inbound file must not tear down the active service.
	newCore, err := r.newCore(next.CoresConfig)
	if err != nil {
		return fmt.Errorf("new core config rejected; keeping the running nodes: %w", err)
	}
	if err := r.startMetrics(next.MetricsConfig.Listen); err != nil {
		_ = newCore.Close()
		return fmt.Errorf("reconfigure metrics: %w", err)
	}
	// Everything below runs after the old nodes and core are gone, so a
	// failure here would leave the process alive and serving nobody -
	// and systemd, seeing it alive, would never step in. Send on fatalCh
	// so serverHandle runs all defers and exits non-zero for systemd to restart.
	r.nodesClose()
	if *r.vc != nil {
		if err := (*r.vc).Close(); err != nil {
			log.WithField("err", err).Error("Close core before reload failed")
		}
		*r.vc = nil
	}
	if err = newCore.Start(); err != nil {
		_ = newCore.Close()
		*r.stopping = true
		log.WithField("err", err).Error("Start core failed during reload; exiting so the service restarts")
		select {
		case r.fatalCh <- fmt.Errorf("start core during reload: %w", err):
		default:
		}
		return err
	}
	*r.vc = newCore
	log.Info("Core ", (*r.vc).Type(), " restarted")
	if err = r.nodesStart(next.NodeConfig, *r.vc); err != nil {
		*r.stopping = true
		log.WithField("err", err).Error("Run nodes failed during reload; exiting so the service restarts")
		select {
		case r.fatalCh <- fmt.Errorf("run nodes during reload: %w", err):
		default:
		}
		return err
	}
	log.Info("Nodes restarted")
	runtime.GC()
	return nil
}

// startDNS runs V2bX's DNS forwarder. A machine it cannot run on resolves as
// it did before: that is never a reason not to start.
func startDNS(c conf.DNSConfig) {
	reason, err := smartdns.Enable(smartdns.Config{Mode: c.Mode, Servers: c.Servers})
	if err != nil {
		log.WithError(err).Warn("DNS forwarder not started: names are resolved by the system resolver")
		return
	}
	s := smartdns.Active()
	if s == nil {
		log.WithField("reason", reason).Info("DNS forwarder not started: names are resolved by the system resolver")
		return
	}
	log.WithFields(log.Fields{"listen": s.Addr().String(), "resolvers": s.Servers(), "over_tcp": s.OverTCP()}).
		Info("DNS forwarder started: every core resolves through it, over TCP while UDP queries are being lost")
}
