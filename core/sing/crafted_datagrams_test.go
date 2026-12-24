//go:build with_quic

package sing

import (
	"fmt"
	"net"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
	vCore "github.com/PoriyaVali/V2bX/core"
	"github.com/PoriyaVali/V2bX/internal/quicprobe"
	"github.com/PoriyaVali/V2bX/internal/udpecho"
	"github.com/PoriyaVali/V2bX/limiter"
)

// craftedNodes runs a test on a TUIC and on a Hysteria 2 node.
func craftedNodes(t *testing.T, test func(t *testing.T, protocol quicprobe.Protocol, address string)) {
	t.Run("tuic", func(t *testing.T) {
		port, user := tuicNode(t)
		test(t, quicprobe.TUIC(user, user.String()), fmt.Sprint("127.0.0.1:", port))
	})
	t.Run("hysteria2", func(t *testing.T) {
		b, _, _ := ssNode(t, true)
		hysteria := &panel.Hysteria2Node{}
		hysteria.ServerPort = freeTCPUDPPort(t)
		info := &panel.NodeInfo{Type: "hysteria2", Security: panel.Tls, Hysteria2: hysteria, Common: &hysteria.CommonNode}
		if err := b.AddNode("hysteria2", info, tlsNodeOptions(t)); err != nil {
			t.Fatal(err)
		}
		users := []panel.UserInfo{{Id: 1, Uuid: "user"}}
		if _, err := b.AddUsers(&vCore.AddUsersParams{Tag: "hysteria2", Users: users, NodeInfo: info}); err != nil {
			t.Fatal(err)
		}
		limiter.AddLimiter("hysteria2", &conf.LimitConfig{}, users, map[int]int{})
		t.Cleanup(func() { limiter.DeleteLimiter("hysteria2") })
		test(t, quicprobe.Hysteria2("user"), fmt.Sprint("127.0.0.1:", hysteria.ServerPort))
	})
}

// A client says how large a datagram it takes, and it may be too small for
// anything beside the header of TUIC or Hysteria 2.
func TestSing_ClientsThatTakeOnlySmallDatagrams(t *testing.T) {
	craftedNodes(t, func(t *testing.T, protocol quicprobe.Protocol, address string) {
		if err := protocol.SmallDatagrams(address); err != nil {
			t.Fatal(err)
		}
	})
}

// A lost piece never comes, and a client need not send any.
func TestSing_PiecesOfDatagramsThatNeverComeWhole(t *testing.T) {
	echo, err := udpecho.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	craftedNodes(t, func(t *testing.T, protocol quicprobe.Protocol, address string) {
		if err := protocol.Unfinished(address, echo.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
			t.Fatal(err)
		}
	})
}
