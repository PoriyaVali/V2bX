package node

import (
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/format"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/PoriyaVali/V2bX/limiter"
)

func TestClose_DeletedNodeDoesNotFlushOrReport(t *testing.T) {
	f := newFakePanel(t, 0, []panel.UserInfo{{Id: 1, Uuid: "u1"}})
	core := &countingCore{}
	c := newSyncedController(t, f, core)

	// Record an active online snapshot before deletion, plus unsent traffic.
	if err := c.reportOnlineSnapshot(map[int][]string{1: {"192.0.2.10"}}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	aliveBefore := f.aliveReports
	f.mu.Unlock()
	core.setTraffic([]panel.UserTraffic{{UID: 1, Upload: 123, Download: 456}})

	f.setDeleted(true)
	_ = c.nodeInfoMonitor() // retires node and sets removed=true, unmanaged=false, forgetTraffic=true
	if err := c.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if pushes := f.pushLog(); len(pushes) != 0 {
		t.Fatalf("closing a deleted node flushed traffic reports: %+v", pushes)
	}
	f.mu.Lock()
	aliveAfter := f.aliveReports
	f.mu.Unlock()
	if aliveAfter != aliveBefore {
		t.Fatalf("closing a deleted node sent %d extra /alive report(s)", aliveAfter-aliveBefore)
	}
}

type coreTypeSelectorStub struct {
	reloadCore
	selectedType string
}

func (s *coreTypeSelectorStub) CoreType(*panel.NodeInfo, *conf.Options) string {
	return s.selectedType
}

type typedCoreStub struct {
	reloadCore
	typ string
}

func (s *typedCoreStub) Type() string { return s.typ }

func TestNeedsCertificate_ResolvesSelectorCoreTypeAndSingleCore(t *testing.T) {
	ttInfo := &panel.NodeInfo{Type: "trusttunnel", Security: panel.Tls}

	t.Run("selector CoreType returning mihomo", func(t *testing.T) {
		c := &Controller{
			server:  &coreTypeSelectorStub{selectedType: "mihomo"},
			Options: &conf.Options{CoreName: "my-mihomo"},
		}
		if !c.needsCertificate(ttInfo) {
			t.Fatal("trusttunnel node routed to mihomo via selector CoreType must need a certificate")
		}
	})

	t.Run("selector CoreType returning trusttunnel", func(t *testing.T) {
		c := &Controller{
			server:  &coreTypeSelectorStub{selectedType: "trusttunnel"},
			Options: &conf.Options{},
		}
		if c.needsCertificate(ttInfo) {
			t.Fatal("standalone trusttunnel node via selector CoreType must skip generic certificate manager")
		}
	})

	t.Run("single mihomo core", func(t *testing.T) {
		c := &Controller{
			server:  &typedCoreStub{typ: "mihomo"},
			Options: &conf.Options{},
		}
		if !c.needsCertificate(ttInfo) {
			t.Fatal("trusttunnel node on single mihomo core must need a certificate")
		}
	})

	t.Run("Controller.Start validates certificate before AddNode when selector picks mihomo", func(t *testing.T) {
		f := newFakePanel(t, 0, []panel.UserInfo{{Id: 1, Uuid: "u1"}})
		limiter.Init()
		api, err := panel.New(&conf.ApiConfig{APIHost: f.srv.URL, NodeID: 1, NodeType: "trusttunnel", Key: "k", Timeout: 5})
		if err != nil {
			t.Fatal(err)
		}
		sel := &coreTypeSelectorStub{selectedType: "mihomo"}
		missing := filepath.Join(t.TempDir(), "missing.pem")
		c := NewController(sel, api, &conf.Options{
			CoreName: "mihomo-primary",
			CertConfig: &conf.CertConfig{
				CertMode: "file",
				CertFile: missing,
				KeyFile:  missing + ".key",
			},
		})
		if err := c.Start(); err == nil {
			_ = c.Close()
			t.Fatal("expected Start to fail certificate check before AddNode")
		}
		sel.mu.Lock()
		adds := sel.addCalls
		sel.mu.Unlock()
		if adds != 0 {
			t.Fatalf("AddNode was called %d times despite missing certificate", adds)
		}
	})
}

type failingOnlineCore struct {
	stubCore
	onlineErr error
	online    []panel.OnlineUser
}

func (c *failingOnlineCore) OnlineDevices(string) ([]panel.OnlineUser, error) {
	if c.onlineErr != nil {
		return nil, c.onlineErr
	}
	return c.online, nil
}

func TestReportUserTrafficTask_OnlineReadFailurePreservesDeviceGrace(t *testing.T) {
	f := newFakePanel(t, 0, []panel.UserInfo{{Id: 1, Uuid: "u1", DeviceLimit: 1}})
	core := &failingOnlineCore{onlineErr: errors.New("temporary core read error")}
	c := newSyncedController(t, f, core)
	key := format.UserTag(c.tag, "u1")

	// Cores that implement OnlineDevices admit with isOnline=false, recording
	// the IP in admittedIPs so GetOnlineDevice() moves it into grace until
	// SetOnlineDeviceGrace replaces it with the core's complete snapshot.
	if _, rej := c.limiter.CheckLimit(key, "10.0.0.1", true, false); rej {
		t.Fatal("initial device rejected")
	}
	c.limiter.SetAliveList(map[int]int{1: 1})

	// OnlineDevices fails transiently; reportUserTrafficTask must NOT call
	// SetOnlineDeviceGrace(nil) and wipe the admittedIPs grace reservation.
	_ = c.reportUserTrafficTask()

	if _, rej := c.limiter.CheckLimit(key, "10.0.0.1", true, false); rej {
		t.Fatal("transient OnlineDevices error wiped admitted device grace and rejected the existing device")
	}
}

func TestPauseNode_StopsCertRenewalAndReloadRestores(t *testing.T) {
	f := newFakePanel(t, 0, []panel.UserInfo{{Id: 1, Uuid: "u1"}})
	core := &reloadCore{}
	limiter.Init()
	api, err := panel.New(&conf.ApiConfig{APIHost: f.srv.URL, NodeID: 1, Key: "k", NodeType: "trojan", Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	c := NewController(core, api, &conf.Options{CertConfig: taskCertificate(t, "self")})
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })

	if c.renewCertPeriodic == nil || !c.renewCertPeriodic.Running() {
		t.Fatal("expected certificate renewal loop running after Start")
	}

	f.setDeleted(true)
	_ = c.nodeInfoMonitor()
	if c.nodeUp {
		t.Fatal("expected nodeUp=false after pauseNode")
	}
	if c.renewCertPeriodic != nil {
		t.Fatal("pauseNode left certificate renewal loop running for retired node")
	}

	// Restoring the node must bring certificate renewal back.
	f.setDeleted(false)
	_ = c.nodeInfoMonitor()
	if !c.nodeUp || c.renewCertPeriodic == nil || !c.renewCertPeriodic.Running() {
		t.Fatal("resuming node did not restore certificate renewal loop")
	}
}

func TestStartTasks_NoRaceWithDynamicSpeedLimitAndCertRenewal(t *testing.T) {
	f := newFakePanel(t, 0, []panel.UserInfo{{Id: 1, Uuid: "u1"}})
	core := &reloadCore{}
	limiter.Init()
	api, err := panel.New(&conf.ApiConfig{APIHost: f.srv.URL, NodeID: 1, Key: "k", NodeType: "trojan", Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	c := NewController(core, api, &conf.Options{
		CertConfig: taskCertificate(t, "self"),
		LimitConfig: conf.LimitConfig{
			EnableDynamicSpeedLimit: true,
			DynamicSpeedLimitConfig: &conf.DynamicSpeedLimitConfig{
				Periodic:   1,
				Traffic:    100,
				SpeedLimit: 10,
				ExpireTime: 1,
			},
		},
	})
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	// Trigger immediate concurrent activity on report/monitor tasks.
	core.setTraffic([]panel.UserTraffic{{UID: 1, Upload: 50, Download: 50}})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = c.reportUserTrafficTask()
	}()
	go func() {
		defer wg.Done()
		_ = c.nodeInfoMonitor()
	}()
	wg.Wait()
	if err := c.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
}

func TestReloadNode_FailedRetirePreservesPreviousNodeInfo(t *testing.T) {
	f := newFakePanel(t, 0, []panel.UserInfo{{Id: 1, Uuid: "u1"}})
	core := &reloadCore{}
	c := startedController(t, f, core, &conf.Options{})
	_, beforeInfo, _ := c.state()
	if beforeInfo == nil || beforeInfo.Common.ServerPort != 1234 {
		t.Fatalf("unexpected initial node info: %+v", beforeInfo)
	}

	f.setPort(5555)
	core.set(func(r *reloadCore) { r.failDel = 1 })
	_ = c.nodeInfoMonitor()

	_, afterFailInfo, _ := c.state()
	if afterFailInfo == nil || afterFailInfo.Common.ServerPort != 1234 {
		t.Fatalf("failed retire overwrote live node info: got port %v, want 1234", afterFailInfo)
	}
	if !c.nodeUp || !c.needsReload {
		t.Fatalf("expected live node waiting for reload retry: nodeUp=%v needsReload=%v", c.nodeUp, c.needsReload)
	}
}

func TestRetryStart_SkipsFailureReportAfterClose(t *testing.T) {
	fastRetries(t)
	limiter.Init()

	var statusReports atomic.Int32
	configEntered := make(chan struct{}, 4)
	releaseConfig := make(chan struct{})
	var firstAttempt atomic.Bool
	firstAttempt.Store(true)
	f := &fakePanel{srv: newTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/server/UniProxy/status" {
			statusReports.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		if firstAttempt.Swap(false) {
			http.Error(w, "initial fail", http.StatusBadGateway)
			return
		}
		select {
		case configEntered <- struct{}{}:
		default:
		}
		<-releaseConfig
		http.Error(w, "retry fail", http.StatusBadGateway)
	}))}

	n := New()
	if err := n.Start(nodeConfigFor(f), &flakyCore{}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Wait until the first retry attempt is inside GetNodeInfo.
	select {
	case <-configEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for retry attempt")
	}
	reportsBeforeClose := statusReports.Load()

	// Initiate Close (which closes n.stop) and then let the in-flight Start fail.
	closeDone := make(chan struct{})
	go func() {
		n.Close()
		close(closeDone)
	}()
	// Give n.Close() a moment to close n.stop before releasing the HTTP request.
	waitFor(t, "Node.Close to close stop channel", func() bool {
		n.mu.Lock()
		stopped := n.stop == nil
		n.mu.Unlock()
		return stopped
	})
	close(releaseConfig)

	select {
	case <-closeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Node.Close stalled")
	}
	if got := statusReports.Load(); got != reportsBeforeClose {
		t.Fatalf("retryStart sent %d failure report(s) after Close", got-reportsBeforeClose)
	}
}
