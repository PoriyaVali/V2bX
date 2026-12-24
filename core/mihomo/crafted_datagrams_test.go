package mihomo

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/internal/quicprobe"
	"github.com/gofrs/uuid/v5"
	C "github.com/metacubex/mihomo/constant"
)

var craftedUser = panel.UserInfo{Id: 1, Uuid: "3b1f6c1e-5d7a-4c55-9b0e-6f2d7e8a9c10"}

func craftedProtocols() map[string]quicprobe.Protocol {
	return map[string]quicprobe.Protocol{
		"tuic":      quicprobe.TUIC(uuid.FromStringOrNil(craftedUser.Uuid), craftedUser.Uuid),
		"hysteria2": quicprobe.Hysteria2(craftedUser.Uuid),
	}
}

// 🔴 A client says how large a datagram it takes. If that left no room beside
// the header of TUIC or Hysteria 2, the first answer ended the process.
func TestClientsThatTakeOnlySmallDatagrams(t *testing.T) {
	for name, protocol := range craftedProtocols() {
		t.Run(name, func(t *testing.T) {
			_, info, _ := fixture(t, name, []panel.UserInfo{craftedUser})
			if err := protocol.SmallDatagrams(fmt.Sprint("127.0.0.1:", info.Common.ServerPort)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Pieces of datagrams were kept for as long as they came, and each session a
// piece named was one to serve.
func TestPiecesOfDatagramsThatNeverComeWhole(t *testing.T) {
	for name, protocol := range craftedProtocols() {
		t.Run(name, func(t *testing.T) {
			_, info, _ := fixture(t, name, []panel.UserInfo{craftedUser})
			echo := netip.MustParseAddrPort(udpEcho(t).String())
			if err := protocol.Unfinished(fmt.Sprint("127.0.0.1:", info.Common.ServerPort), echo); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// 🔴 The length of a domain has one byte, and TUIC's parser added one to it in
// that byte: 255 made room for nothing. It does not take a user to send one.
func TestTUICDomainOf255BytesBeforeTheLogin(t *testing.T) {
	_, info, _ := fixture(t, "tuic", []panel.UserInfo{craftedUser})
	address := fmt.Sprint("127.0.0.1:", info.Common.ServerPort)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := quicprobe.Connect(ctx, address, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	domain := append([]byte{0, 255}, strings.Repeat("a", 255)+"\x00\x50"...)
	packet := append([]byte{5, 2, 0, 1, 0, 1, 1, 0, 0, 2}, domain...)
	if err = conn.SendDatagram(append(packet, "hi"...)); err != nil {
		t.Fatal(err)
	}
	upload, err := conn.OpenUniStream()
	if err != nil {
		t.Fatal(err)
	}
	stream, err := conn.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = upload.Write(append(packet, "hi"...)); err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Write(append([]byte{5, 1}, domain...)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err = craftedProtocols()["tuic"].Answers(address, netip.MustParseAddrPort(udpEcho(t).String())); err != nil {
		t.Fatal(err)
	}
}

// 🔴 Likewise for whoever made an address of what a listener had read: domains
// of 254 and 255 bytes ended the process, whatever the protocol.
func TestDomainsAsLongAsTheyCanBe(t *testing.T) {
	for _, name := range []string{"trojan", "tuic", "hysteria2", "anytls", "vless", "vmess", "mieru", "sudoku", "snell", "shadowquic", "socks5"} {
		t.Run(name, func(t *testing.T) {
			_, info, _ := fixture(t, name, []panel.UserInfo{craftedUser})
			p := client(t, info, craftedUser)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			association := metadata(t, udpEcho(t).String())
			association.NetWork = C.UDP
			pc, err := p.ListenPacketContext(ctx, association)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			for length := 252; length <= 255; length++ {
				host := strings.Repeat("a", length)
				c, err := p.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: host, DstPort: 80})
				if err == nil {
					_, err = c.Write([]byte("hello"))
					_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
					_, _ = c.Read(make([]byte, 1))
					_ = c.Close()
				}
				if err != nil {
					t.Logf("the client does not ask for a domain of %d bytes: %v", length, err)
				}
				if _, err = pc.WriteTo([]byte("hello"), longAddress(host+":80")); err != nil {
					t.Logf("the client sends no datagram to a domain of %d bytes: %v", length, err)
				}
			}
			time.Sleep(100 * time.Millisecond)
			c := dial(t, p, tcpEcho(t))
			defer c.Close()
			if err := roundtrip(c, []byte("still there")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type longAddress string

func (longAddress) Network() string  { return "udp" }
func (a longAddress) String() string { return string(a) }
