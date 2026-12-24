package mihomo

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/sockopt"
	"github.com/PoriyaVali/V2bX/conf"
	"golang.org/x/sys/unix"
)

// Both sides of a node's TCP connections are set up as on the other cores. The
// keep-alive times are seconds: taken for nanoseconds, they had every silent
// connection to a web site probed once a second, and given up after eight.
func TestNodeConnectionsAreTuned(t *testing.T) {
	c, _, _ := fixture(t, "socks5", []panel.UserInfo{subscriber})
	sockets := newSocketFactory()
	sockets.notSent = conf.DefaultSharedTCPNotSentLowat
	defer sockets.Close()
	l, err := sockets.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddrPort(l.Addr().String())
	dialed, err := c.nodes[t.Name()].dialTCP(context.Background(), []netip.Addr{address.Addr()}, address.Port())
	if err != nil {
		t.Fatal(err)
	}
	defer dialed.Close()
	accepted, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer accepted.Close()
	for side, conn := range map[string]net.Conn{"to the destination": dialed, "of a subscriber": accepted.(*trackedConn).Conn} {
		raw, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		notSent := conf.DefaultTCPNotSentLowat
		if conn != dialed {
			notSent = sockets.notSent
		}
		_ = raw.Control(func(fd uintptr) {
			for name, option := range map[string][2]int{"TCP_KEEPIDLE": {unix.TCP_KEEPIDLE, conf.DefaultTCPKeepAliveIdle}, "TCP_KEEPINTVL": {unix.TCP_KEEPINTVL, conf.DefaultTCPKeepAliveInterval}, "TCP_NOTSENT_LOWAT": {unix.TCP_NOTSENT_LOWAT, notSent}} {
				if got, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, option[0]); err != nil || got != option[1] {
					t.Errorf("connection %s: %s is %d (%v), want %d", side, name, got, err, option[1])
				}
			}
			if got, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION); sockopt.Congestion("bbr") && (err != nil || got != "bbr") {
				t.Errorf("connection %s: congestion control is %q (%v), want bbr", side, got, err)
			}
		})
	}
}
