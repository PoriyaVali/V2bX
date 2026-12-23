package mihomo

import (
	"context"
	"fmt"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/counter"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/PoriyaVali/V2bX/limiter"
	C "github.com/metacubex/mihomo/constant"
)

// admissionNode is a node without a listener and with one user, "u1".
func admissionNode(t *testing.T, deviceLimit int) (*node, *user) {
	t.Helper()
	const id = "11111111-1111-1111-1111-111111111111"
	l := limiter.AddLimiter(t.Name(), &conf.LimitConfig{}, []panel.UserInfo{{Id: 1, Uuid: id, DeviceLimit: deviceLimit}}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); limiter.DeleteLimiter(t.Name()) })
	u := &user{id: 1, uuid: id, name: "u1", password: "u1", devices: map[string]*counter.TrafficStorage{}, sourceFlows: map[string]int{}}
	return &node{
		tag:        t.Name(),
		limiter:    l,
		ctx:        ctx,
		cancel:     cancel,
		generation: 1,
		users:      map[string]*user{"u1": u},
		records:    []*user{u},
		flows:      map[*flow]struct{}{},
	}, u
}

// A phone gets another address every few minutes. The counters of each one it
// had stayed for as long as the node ran.
func TestAddressesThatHaveGoneQuietAreForgotten(t *testing.T) {
	n, u := admissionNode(t, 0)
	meta := &C.Metadata{InUser: "u1", NetWork: C.TCP}
	open, kept, err := n.admit(meta, 1, "198.51.100.1")
	if err != nil {
		t.Fatal(err)
	}
	const addresses = 200
	for i := range addresses {
		f, device, err := n.admit(meta, 1, fmt.Sprintf("203.0.113.%d", i))
		if err != nil {
			t.Fatal(err)
		}
		device.UpCounter.Add(10)
		n.finish(f)
	}
	if got := n.deviceTraffic(false); len(got[1]) != addresses {
		t.Fatalf("traffic of %d addresses, want %d", len(got[1]), addresses)
	}
	if got := n.deviceTraffic(true); len(got[1]) != addresses || got[1]["203.0.113.7"] != 10 {
		t.Fatalf("the last bytes of %d addresses are reported, want %d", len(got[1]), addresses)
	}
	if got := n.deviceTraffic(true); len(got) != 0 {
		t.Fatalf("reported twice: %v", got)
	}
	if len(u.devices) != 1 {
		t.Fatalf("%d addresses are still remembered, want the one with a connection", len(u.devices))
	}
	kept.DownCounter.Add(7)
	if got := n.deviceTraffic(true); got[1]["198.51.100.1"] != 7 {
		t.Fatalf("a quiet connection's traffic is not reported any more: %v", got)
	}
	n.finish(open)
}

func TestAdmitO1CountersControlFlowAndDeviceLimit(t *testing.T) {
	n, u := admissionNode(t, 2)
	n.limiter.MaxConns = 2
	meta := &C.Metadata{InUser: "u1", NetWork: C.TCP}

	// Admit 1st flow from IP A.
	f1, _, err := n.admit(meta, 1, "198.51.100.1")
	if err != nil {
		t.Fatalf("admit f1: %v", err)
	}
	// Mark f1 as a control flow (SOCKS UDP associate): must not count against MaxConns.
	n.markControlFlow(f1)
	if u.activeConns != 0 || u.sourceFlows["198.51.100.1"] != 1 {
		t.Fatalf("after markControlFlow: activeConns=%d sourceFlows=%v", u.activeConns, u.sourceFlows)
	}

	// Admit 2 non-control flows (IP A and IP B): fills MaxConns=2 and DeviceLimit=2.
	f2, _, err := n.admit(meta, 1, "198.51.100.1")
	if err != nil {
		t.Fatalf("admit f2: %v", err)
	}
	f3, _, err := n.admit(meta, 1, "198.51.100.2")
	if err != nil {
		t.Fatalf("admit f3: %v", err)
	}
	if u.activeConns != 2 || len(u.sourceFlows) != 2 {
		t.Fatalf("after f2+f3: activeConns=%d sourceFlows=%v", u.activeConns, u.sourceFlows)
	}

	// 3rd non-control flow on existing IP A must be rejected by MaxConns.
	if _, _, err := n.admit(meta, 1, "198.51.100.1"); err == nil {
		t.Fatal("expected MaxConns rejection")
	}

	// Finish f2 so MaxConns has room, then IP C must still be rejected by DeviceLimit=2.
	n.finish(f2)
	if u.activeConns != 1 || u.sourceFlows["198.51.100.1"] != 1 {
		t.Fatalf("after finish(f2): activeConns=%d sourceFlows=%v", u.activeConns, u.sourceFlows)
	}
	if _, _, err := n.admit(meta, 1, "198.51.100.3"); err == nil {
		t.Fatal("expected DeviceLimit rejection for 3rd source IP")
	}

	// Finish f1 (control) and f3 (non-control): counters must return cleanly to 0.
	n.finish(f1)
	n.finish(f3)
	if u.activeConns != 0 || len(u.sourceFlows) != 0 || len(n.flows) != 0 {
		t.Fatalf("after finishing all flows: activeConns=%d sourceFlows=%v flows=%d", u.activeConns, u.sourceFlows, len(n.flows))
	}
}
