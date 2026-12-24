package sing

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
	vCore "github.com/PoriyaVali/V2bX/core"
	"github.com/PoriyaVali/V2bX/internal/udpecho"
	"github.com/PoriyaVali/V2bX/limiter"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	M "github.com/sagernet/sing/common/metadata"
)

// clientHello is the first flight a TLS client sends for serverName.
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c, s := net.Pipe()
	go tls.Client(c, &tls.Config{ServerName: serverName}).Handshake()
	s.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 4096)
	n, err := s.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	s.Close()
	return b[:n]
}

// 🔴 The panel's domain and protocol rules on a sing node, for traffic whose
// domain or protocol only sniffing reveals.
//
// The node asked for sniffing through the listener's legacy inbound fields,
// which sing-box 1.13 removed: they still exist in the Go struct, so the
// build kept compiling, but nothing reads them. Sniffing was simply off. A
// client that resolves names itself and connects to the IP (any TUN-mode
// app) walked past every "block domain" rule, and "protocol: bittorrent"
// never matched anything.
func TestSing_SniffedDomainAndProtocolRulesApply(t *testing.T) {
	b, info, port := ssNode(t, true)
	user := panel.UserInfo{Id: 7, Uuid: "3b1f6c1e-5d7a-4c55-9b0e-6f2d7e8a9c10"}
	b.AddUsers(&vCore.AddUsersParams{Tag: "ss", Users: []panel.UserInfo{user}, NodeInfo: info})
	limiter.AddLimiter("ss", &conf.LimitConfig{}, []panel.UserInfo{user}, map[int]int{})
	t.Cleanup(func() { limiter.DeleteLimiter("ss") })
	l, err := limiter.GetLimiter("ss")
	if err != nil {
		t.Fatal(err)
	}

	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()

	m, _ := shadowaead.New("aes-128-gcm", nil, user.Uuid)
	// reaches sends first to the echo server's IP and reports whether it came
	// back - i.e. whether the node let the connection through.
	reaches := func(first []byte) bool {
		raw, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			t.Fatal(err)
		}
		conn := m.DialEarlyConn(raw, M.ParseSocksaddr(echo.Addr().String()))
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write(first); err != nil {
			return false
		}
		got := make([]byte, len(first))
		_, err = io.ReadFull(conn, got)
		return err == nil && bytes.Equal(got, first)
	}

	hello := clientHello(t, "blocked.example")
	torrent := append([]byte("\x13BitTorrent protocol"), make([]byte, 48)...)

	for name, first := range map[string][]byte{"TLS": hello, "BitTorrent": torrent} {
		if !reaches(first) {
			t.Fatalf("%s: not reachable through the node with no rules", name)
		}
	}
	for name, c := range map[string]struct {
		rules *panel.Rules
		first []byte
	}{
		"domain rule, client connects to the IP": {&panel.Rules{Domain: []string{"domain:blocked.example"}}, hello},
		"protocol rule bittorrent":               {&panel.Rules{Protocol: []string{"bittorrent"}}, torrent},
		"protocol rule tls":                      {&panel.Rules{Protocol: []string{"tls"}}, hello},
	} {
		_ = l.UpdateRule(c.rules)
		if reaches(c.first) {
			t.Errorf("%s: a connection the rule blocks went through", name)
		}
	}
	_ = l.UpdateRule(&panel.Rules{Domain: []string{"domain:other.example"}, Protocol: []string{"quic"}})
	if !reaches(hello) || !reaches(torrent) {
		t.Fatal("rules that match neither connection blocked it")
	}
}

// craftedInitials are QUIC packets no QUIC client sends. The keys of a first
// packet follow from the connection ID in it, so anybody can write one.
var craftedInitials = map[string]string{
	"5000 bytes said, 20 sent":      "c10000000108010203040506070800004033d57a5f8d3fb51a6b04769aeb604633ff3abb2fa2381578de4210e59ce0e689a3a43b0f321711aeaecc4d7a15287c68c869a27f",
	"an empty piece of nothing":     "c00000000108010203040506070800004027701d59a83fb51a6b04769aeb6055bbfe3abb10a13b1578af8d30aea5202aa22aa9b513d751bbe6",
	"200 bytes of versions, 2 sent": "cf0000000108010203040506070800004055837eb0be3fb51a6b04769aeb60558dff3abb22a2381578de4210e59ce0e689a3a43b0f50ccb1ed9499e0ff4b4c93a9d58c64d9d583a9ecf721f0af888a55cfa89028215401a432e7d91ecc3b4b28bc566a4c0cf633",
}

// 🔴 The node looks for the domain in the first packets of every UDP flow, and
// believed the lengths in them. One packet from any subscriber ended the
// process with every node in it, or left a core busy until it was restarted.
func TestSing_CraftedQUICPacketsAreForwarded(t *testing.T) {
	b, info, port := ssNode(t, true)
	user := panel.UserInfo{Id: 7, Uuid: "3b1f6c1e-5d7a-4c55-9b0e-6f2d7e8a9c10"}
	b.AddUsers(&vCore.AddUsersParams{Tag: "ss", Users: []panel.UserInfo{user}, NodeInfo: info})
	limiter.AddLimiter("ss", &conf.LimitConfig{}, []panel.UserInfo{user}, map[int]int{})
	t.Cleanup(func() { limiter.DeleteLimiter("ss") })
	echo, err := udpecho.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	m, _ := shadowaead.New("aes-128-gcm", nil, user.Uuid)
	flow := func(t *testing.T) net.PacketConn {
		raw, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { raw.Close() })
		conn := m.DialPacketConn(raw)
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		return conn
	}
	for name, crafted := range craftedInitials {
		t.Run(name, func(t *testing.T) {
			packet, _ := hex.DecodeString(crafted)
			conn := flow(t)
			if _, err := conn.WriteTo(packet, echo.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 2000)
			if n, _, err := conn.ReadFrom(got); err != nil || !bytes.Equal(got[:n], packet) {
				t.Fatalf("%d bytes came back: %v", n, err)
			}
		})
	}
	// They were also held back, 64 KB each, for as long as more of them came.
	t.Run("without end", func(t *testing.T) {
		packet, _ := hex.DecodeString(craftedInitials["an empty piece of nothing"])
		conn := flow(t)
		answered := make(chan error, 1)
		go func() {
			_, _, err := conn.ReadFrom(make([]byte, 2000))
			answered <- err
		}()
		for range 100 {
			_, _ = conn.WriteTo(packet, echo.LocalAddr())
			select {
			case err := <-answered:
				if err != nil {
					t.Fatal(err)
				}
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
		t.Fatal("100 packets in 2 seconds, and the first is still held back")
	})
}
