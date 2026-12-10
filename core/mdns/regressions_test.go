package mdns

import (
	"net"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
)

func TestGetDeviceTrafficSliceReturnsNonNilEmptyMapForActiveNode(t *testing.T) {
	c, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	m := c.(*Mdns)
	defer m.Close()

	// Missing node returns nil (unavailable).
	got, err := m.GetDeviceTrafficSlice("missing", true)
	if err != nil || got != nil {
		t.Fatalf("missing node: got=%v err=%v", got, err)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()

	md := &panel.MdnsNode{Domain: []string{"t.example.com"}}
	md.ServerPort = port
	info := &panel.NodeInfo{Type: "mdns", Mdns: md, Common: &md.CommonNode}
	if err := m.AddNode("active", info, &conf.Options{ListenIP: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	// Active node with zero traffic must return a non-nil empty map so the
	// controller keeps per-device online filtering enabled.
	got, err = m.GetDeviceTrafficSlice("active", true)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("active empty node: got=%#v err=%v", got, err)
	}
	// Duplicate AddNode on the same tag must fail without overwriting the active node.
	if err := m.AddNode("active", info, &conf.Options{ListenIP: "127.0.0.1"}); err == nil {
		t.Fatal("expected error when adding duplicate mdns node tag")
	}
}
