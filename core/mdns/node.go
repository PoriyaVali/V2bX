package mdns

import (
	"fmt"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/format"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/PoriyaVali/V2bX/limiter"
	log "github.com/sirupsen/logrus"
	mdnssrv "masterdnsvpn-go/server"
)

func (m *Mdns) AddNode(tag string, info *panel.NodeInfo, config *conf.Options) error {
	if info == nil || info.Mdns == nil {
		return fmt.Errorf("mdns: node %s has no mdns params", tag)
	}
	m.mu.RLock()
	_, exists := m.nodes[tag]
	m.mu.RUnlock()
	if exists {
		return fmt.Errorf("mdns: node %s already exists", tag)
	}

	var listenIP string
	if config != nil {
		listenIP = config.ListenIP
	}
	var rateLimiterFor func(string) mdnssrv.UserRateLimiter
	if limits, err := limiter.GetLimiter(tag); err == nil {
		rateLimiterFor = func(uuid string) mdnssrv.UserRateLimiter {
			return limits.RateLimiter(format.UserTag(tag, uuid))
		}
	}
	srv, err := mdnssrv.New(mdnssrv.Options{
		Domains:          info.Mdns.Domain,
		UDPHost:          listenIP,
		UDPPort:          info.Mdns.ServerPort,
		EncryptionMethod: info.Mdns.EncryptionMethod,
		EncryptionKey:    info.Mdns.EncryptionKey,
		NodeSecret:       info.Mdns.NodeSecret,
		LogLevel:         serverLogLevel(),
		UserRateLimiter:  rateLimiterFor,
	})
	if err != nil {
		return fmt.Errorf("mdns: build server for %s: %w", tag, err)
	}
	// Enforce the device limit at the handshake. The tunnel counts devices but
	// cannot act on the count: a limit belongs to the subscription and is
	// counted across every node the subscriber may be on, which only the limiter
	// knows. Looked up per handshake rather than captured here, because the
	// limiter for this tag is created by the node controller and may not exist
	// yet when the node starts - and a missing limiter admits, since refusing
	// during a startup race would lock out a paying subscriber on the one core
	// that exists to work when nothing else does.
	srv.SetSessionAuthorizer(func(uuid, ip string) bool {
		l, err := limiter.GetLimiter(tag)
		if err != nil {
			return true
		}
		return l.AdmitDevice(format.UserTag(tag, uuid), ip)
	})

	if err := srv.Start(); err != nil {
		return fmt.Errorf("mdns: start server for %s: %w", tag, err)
	}

	m.mu.Lock()
	if _, exists := m.nodes[tag]; exists {
		m.mu.Unlock()
		_ = srv.Close()
		return fmt.Errorf("mdns: node %s already exists", tag)
	}
	m.nodes[tag] = &node{server: srv}
	m.mu.Unlock()
	return nil
}

func (m *Mdns) DelNode(tag string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n, ok := m.nodes[tag]; ok {
		if err := n.server.Close(); err != nil {
			return err
		}
		// Carry the counters after the tunnel has finished accounting.
		for _, s := range n.server.Traffic(true) {
			if s.Upload == 0 && s.Download == 0 {
				continue
			}
			c := m.carried[tag]
			if c == nil {
				c = make(map[string][2]int64)
				m.carried[tag] = c
			}
			v := c[s.UUID]
			v[0] += s.Upload
			v[1] += s.Download
			c[s.UUID] = v
		}
		delete(m.nodes, tag)
	}
	return nil
}

func (m *Mdns) RetireNode(tag string) ([]panel.UserTraffic, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.nodes[tag]
	if n == nil {
		return nil, nil
	}
	if err := n.server.Close(); err != nil {
		return nil, err
	}
	traffic := m.userTrafficLocked(tag, n, true)
	delete(m.nodes, tag)
	delete(m.users, tag)
	delete(m.carried, tag)
	return traffic, nil
}

// serverLogLevel follows V2bX's own log level. The tunnel's was fixed at
// error, so raising V2bX's level to diagnose a client showed nothing from it.
func serverLogLevel() string {
	switch log.GetLevel() {
	case log.TraceLevel, log.DebugLevel:
		return "debug"
	case log.InfoLevel:
		return "info"
	case log.WarnLevel:
		return "warn"
	default:
		return "error"
	}
}
