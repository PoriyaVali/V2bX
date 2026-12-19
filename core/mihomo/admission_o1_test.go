package mihomo

import (
	"context"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/counter"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/PoriyaVali/V2bX/limiter"
	C "github.com/metacubex/mihomo/constant"
)

func TestAdmitO1CountersControlFlowAndDeviceLimit(t *testing.T) {
	tag := "mihomo-o1-test"
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, []panel.UserInfo{
		{Id: 1, Uuid: "11111111-1111-1111-1111-111111111111", DeviceLimit: 2},
	}, nil)
	l.MaxConns = 2
	t.Cleanup(func() { limiter.DeleteLimiter(tag) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u := &user{
		id:          1,
		uuid:        "11111111-1111-1111-1111-111111111111",
		name:        "u1",
		password:    "u1",
		devices:     map[string]*counter.TrafficStorage{},
		sourceFlows: map[string]int{},
	}
	n := &node{
		tag:        tag,
		limiter:    l,
		ctx:        ctx,
		cancel:     cancel,
		generation: 1,
		users:      map[string]*user{"u1": u},
		flows:      map[*flow]struct{}{},
	}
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
