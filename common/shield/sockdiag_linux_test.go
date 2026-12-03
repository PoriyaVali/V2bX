//go:build linux

package shield

import (
	"cmp"
	"net"
	"os"
	"slices"
	"testing"
)

// sock_diag and /proc/net must agree on what listens.
func TestDiagSocketsMatchProcNet(t *testing.T) {
	tl, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	ul, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	client, err := net.Dial("udp4", ul.LocalAddr().String()) // connected: not a listener
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	local, err := net.Listen("tcp4", "127.0.0.1:0") // loopback: never listed
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()

	tcp, udp, err := diagSockets()
	if err != nil {
		t.Skip("no sock_diag here: ", err)
	}
	var ptcp, pudp []procSocket
	for _, f := range []struct {
		path string
		udp  bool
	}{{"/proc/net/tcp", false}, {"/proc/net/tcp6", false}, {"/proc/net/udp", true}, {"/proc/net/udp6", true}} {
		if data, err := os.ReadFile(f.path); err == nil {
			if f.udp {
				pudp = append(pudp, parseProcNet(string(data), true)...)
			} else {
				ptcp = append(ptcp, parseProcNet(string(data), false)...)
			}
		}
	}
	order := func(a, b procSocket) int { return cmp.Or(cmp.Compare(a.port, b.port), cmp.Compare(a.inode, b.inode)) }
	for _, s := range [][]procSocket{tcp, udp, ptcp, pudp} {
		slices.SortFunc(s, order)
	}
	if !slices.Equal(tcp, ptcp) || !slices.Equal(udp, pudp) {
		t.Fatalf("sock_diag tcp %v udp %v, /proc tcp %v udp %v", tcp, udp, ptcp, pudp)
	}
	has := func(list []procSocket, port int) bool {
		return slices.ContainsFunc(list, func(s procSocket) bool { return int(s.port) == port })
	}
	if !has(tcp, tl.Addr().(*net.TCPAddr).Port) || !has(udp, ul.LocalAddr().(*net.UDPAddr).Port) {
		t.Fatalf("missing the test's listeners: tcp %v udp %v", tcp, udp)
	}
	if has(udp, client.LocalAddr().(*net.UDPAddr).Port) || has(tcp, local.Addr().(*net.TCPAddr).Port) {
		t.Fatal("a connected UDP socket or a loopback listener was listed")
	}
}
