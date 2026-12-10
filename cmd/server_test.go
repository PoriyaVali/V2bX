package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
	vCore "github.com/PoriyaVali/V2bX/core"
)

func TestRun(t *testing.T) {
	Run()
}

type fakeCore struct {
	name     string
	startErr error
	started  bool
	closed   bool
}

func (f *fakeCore) Start() error {
	if f.startErr != nil {
		return f.startErr
	}
	f.started = true
	return nil
}
func (f *fakeCore) Close() error { f.closed = true; return nil }
func (f *fakeCore) AddNode(string, *panel.NodeInfo, *conf.Options) error {
	return nil
}
func (f *fakeCore) DelNode(string) error { return nil }
func (f *fakeCore) AddUsers(*vCore.AddUsersParams) (int, error) {
	return 0, nil
}
func (f *fakeCore) GetUserTrafficSlice(string, bool) ([]panel.UserTraffic, error) {
	return nil, nil
}
func (f *fakeCore) DelUsers([]panel.UserInfo, string, *panel.NodeInfo) error {
	return nil
}
func (f *fakeCore) Protocols() []string { return nil }
func (f *fakeCore) Type() string        { return f.name }

func TestServerReloadMetricsFailureKeepsHealthyNodes(t *testing.T) {
	var mu sync.Mutex
	stopping := false
	oldCore := &fakeCore{name: "old", started: true}
	var vc vCore.Core = oldCore
	newCore := &fakeCore{name: "new"}
	nodesClosed := false
	fatalCh := make(chan error, 1)

	r := &serverReloader{
		lifecycle:  &mu,
		stopping:   &stopping,
		vc:         &vc,
		nodesClose: func() { nodesClosed = true },
		nodesStart: func([]conf.NodeConfig, vCore.Core) error { return nil },
		newCore:    func([]conf.CoreConfig) (vCore.Core, error) { return newCore, nil },
		startMetrics: func(string) error {
			return errors.New("address already in use")
		},
		fatalCh: fatalCh,
	}

	err := r.reload(conf.New())
	if err == nil || !strings.Contains(err.Error(), "reconfigure metrics") {
		t.Fatalf("expected reconfigure metrics error, got %v", err)
	}
	if !newCore.closed {
		t.Fatal("newCore was not closed after metrics failure")
	}
	if oldCore.closed || nodesClosed {
		t.Fatal("healthy running core or nodes were torn down on metrics reload failure")
	}
	if vc != oldCore {
		t.Fatal("active core pointer changed on metrics reload failure")
	}
	if stopping {
		t.Fatal("stopping flag was set on recoverable metrics reload failure")
	}
	select {
	case fatal := <-fatalCh:
		t.Fatalf("unexpected fatal error sent on recoverable metrics failure: %v", fatal)
	default:
	}
}

func TestServerReloadPostTeardownCoreStartFailureSendsFatal(t *testing.T) {
	var mu sync.Mutex
	stopping := false
	oldCore := &fakeCore{name: "old", started: true}
	var vc vCore.Core = oldCore
	newCore := &fakeCore{name: "new", startErr: errors.New("bind failed")}
	nodesClosed := false
	fatalCh := make(chan error, 1)

	r := &serverReloader{
		lifecycle:    &mu,
		stopping:     &stopping,
		vc:           &vc,
		nodesClose:   func() { nodesClosed = true },
		nodesStart:   func([]conf.NodeConfig, vCore.Core) error { return nil },
		newCore:      func([]conf.CoreConfig) (vCore.Core, error) { return newCore, nil },
		startMetrics: func(string) error { return nil },
		fatalCh:      fatalCh,
	}

	if err := r.reload(conf.New()); err == nil {
		t.Fatal("expected reload error when newCore.Start fails")
	}
	if !nodesClosed || !oldCore.closed || !newCore.closed {
		t.Fatalf("expected teardown of old nodes/core and close of failed newCore: nodesClosed=%v oldClosed=%v newClosed=%v", nodesClosed, oldCore.closed, newCore.closed)
	}
	if vc != nil {
		t.Fatal("vc should be nil after failed newCore.Start so defer does not double-close")
	}
	if !stopping {
		t.Fatal("stopping should be true after fatal reload failure")
	}
	select {
	case fatal := <-fatalCh:
		if !strings.Contains(fatal.Error(), "start core during reload") {
			t.Fatalf("unexpected fatal error: %v", fatal)
		}
	default:
		t.Fatal("expected fatal error on fatalCh")
	}
}

func TestServerReloadPostTeardownNodesStartFailureSendsFatal(t *testing.T) {
	var mu sync.Mutex
	stopping := false
	oldCore := &fakeCore{name: "old", started: true}
	var vc vCore.Core = oldCore
	newCore := &fakeCore{name: "new"}
	fatalCh := make(chan error, 1)

	r := &serverReloader{
		lifecycle:    &mu,
		stopping:     &stopping,
		vc:           &vc,
		nodesClose:   func() {},
		nodesStart:   func([]conf.NodeConfig, vCore.Core) error { return errors.New("no node could be started") },
		newCore:      func([]conf.CoreConfig) (vCore.Core, error) { return newCore, nil },
		startMetrics: func(string) error { return nil },
		fatalCh:      fatalCh,
	}

	if err := r.reload(conf.New()); err == nil {
		t.Fatal("expected reload error when nodes.Start fails")
	}
	if vc != newCore || !newCore.started {
		t.Fatal("vc should hold started newCore so serverHandle defer closes it cleanly")
	}
	if !stopping {
		t.Fatal("stopping should be true after fatal reload failure")
	}
	select {
	case fatal := <-fatalCh:
		if !strings.Contains(fatal.Error(), "run nodes during reload") {
			t.Fatalf("unexpected fatal error: %v", fatal)
		}
	default:
		t.Fatal("expected fatal error on fatalCh")
	}
}

func TestServerHandleMetricsStartupFailureClosesNodes(t *testing.T) {
	// Occupy a TCP port so metrics.Start fails at startup after nodes.Start succeeds.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	// Pick a free UDP port for an mdns node.
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpPort := udp.LocalAddr().(*net.UDPAddr).Port
	_ = udp.Close()

	var mu sync.Mutex
	var events []string
	const coreType = "test-metrics-close"
	vCore.RegisterCore(coreType, func(_ *conf.CoreConfig) (vCore.Core, error) {
		return &orderTrackingCore{
			coreType: coreType,
			record: func(ev string) {
				mu.Lock()
				events = append(events, ev)
				mu.Unlock()
			},
		}, nil
	})

	panelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch filepath.Base(r.URL.Path) {
		case "config":
			fmt.Fprintf(w, `{"server_port":%d,"domain":["t.example.test"],"base_config":{"push_interval":60,"pull_interval":60}}`, udpPort)
		case "user":
			fmt.Fprint(w, `{"users":[]}`)
		case "alivelist":
			fmt.Fprint(w, `{"alive":{}}`)
		default:
			fmt.Fprint(w, `{"data":true}`)
		}
	}))
	defer panelSrv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfgBody, err := json.Marshal(map[string]any{
		"Log":     map[string]any{"Level": "error"},
		"DNS":     map[string]any{"Mode": "system"},
		"Shield":  map[string]any{"Enable": false, "Firewall": "off"},
		"Metrics": map[string]any{"Listen": occupied.Addr().String()},
		"Cores":   []map[string]any{{"Type": coreType}},
		"Nodes": []map[string]any{{
			"ApiHost":  panelSrv.URL,
			"NodeID":   1,
			"NodeType": "mdns",
			"ApiKey":   "test-token",
			"ListenIP": "127.0.0.1",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, cfgBody, 0600); err != nil {
		t.Fatal(err)
	}

	origConfig, origWatch := config, watch
	config, watch = cfgPath, false
	defer func() { config, watch = origConfig, origWatch }()

	err = serverHandle(nil, nil)
	if err == nil || !strings.Contains(err.Error(), "start metrics") {
		t.Fatalf("expected start metrics error, got %v", err)
	}
	mu.Lock()
	got := append([]string(nil), events...)
	mu.Unlock()
	delIdx, closeIdx := -1, -1
	for i, ev := range got {
		if ev == "delNode" && delIdx < 0 {
			delIdx = i
		}
		if ev == "close" && closeIdx < 0 {
			closeIdx = i
		}
	}
	if delIdx < 0 || closeIdx < 0 || delIdx > closeIdx {
		t.Fatalf("expected nodes.Close() (delNode) before vc.Close(), got events: %v", got)
	}
}

type orderTrackingCore struct {
	coreType string
	record   func(string)
}

func (c *orderTrackingCore) Start() error { return nil }
func (c *orderTrackingCore) Close() error { c.record("close"); return nil }
func (c *orderTrackingCore) AddNode(string, *panel.NodeInfo, *conf.Options) error {
	c.record("addNode")
	return nil
}
func (c *orderTrackingCore) DelNode(string) error { c.record("delNode"); return nil }
func (c *orderTrackingCore) AddUsers(*vCore.AddUsersParams) (int, error) {
	return 0, nil
}
func (c *orderTrackingCore) GetUserTrafficSlice(string, bool) ([]panel.UserTraffic, error) {
	return nil, nil
}
func (c *orderTrackingCore) DelUsers([]panel.UserInfo, string, *panel.NodeInfo) error { return nil }
func (c *orderTrackingCore) Protocols() []string                                      { return []string{"mdns"} }
func (c *orderTrackingCore) Type() string                                             { return c.coreType }
