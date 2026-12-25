package mihomo

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/udprelay"
	vCore "github.com/PoriyaVali/V2bX/core"
	M "github.com/sagernet/sing/common/metadata"
)

// A connection that says nothing waits with small buffers. Two of 32 KB for
// each made the memory of a node a matter of how many tabs its users had open.
func TestSilentConnectionsHoldNoLargeBuffers(t *testing.T) {
	c, info, _ := fixture(t, "socks5", []panel.UserInfo{subscriber})
	if _, err := c.AddUsers(&vCore.AddUsersParams{Tag: t.Name(), Users: []panel.UserInfo{subscriber}, NodeInfo: info}); err != nil {
		t.Fatal(err)
	}
	p, target := client(t, info, subscriber), tcpEcho(t)
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	open := func() net.Conn {
		conn := dial(t, p, target)
		if err := roundtrip(conn, []byte("hello")); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	defer open().Close()
	before := heap()
	const count = 50 // within the fixture's connection limit
	for range count {
		defer open().Close()
	}
	time.Sleep(100 * time.Millisecond)
	// The client, the echo server and this test's sockets are in it as well.
	if each := (heap() - before) / count; each > 32<<10 {
		t.Fatalf("a silent connection holds %d KB", each>>10)
	}
}

// An association's datagrams arrive whole, whatever their size, both from a
// socket and from a gateway, and those of a gateway from its one peer.
func TestDatagramsArriveWhole(t *testing.T) {
	remote, stranger := listenUDP(t), listenUDP(t)
	for name, open := range map[string]func(*net.UDPConn) udprelay.ReadSender{
		"socket": udprelay.Open,
		"gateway": func(conn *net.UDPConn) udprelay.ReadSender {
			peer := remote.LocalAddr().(*net.UDPAddr)
			return &gatewaySocket{PacketConn: conn, peer: peer, from: [1]M.Socksaddr{M.SocksaddrFromNet(peer)}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			conn := listenUDP(t)
			socket, peer := open(conn), M.SocksaddrFromNet(remote.LocalAddr())
			for _, size := range []int{1, 1200, 0, 1500, 9000, 65507, 3} {
				sent := make([]byte, size)
				rand.Read(sent)
				go func() {
					time.Sleep(time.Millisecond) // the reader waits first
					if name == "gateway" {
						stranger.WriteTo([]byte("a stranger's"), conn.LocalAddr())
					}
					remote.WriteTo(sent, conn.LocalAddr())
				}()
				conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				datagrams, sources, err := socket.ReadDatagrams()
				if err != nil || len(datagrams) != 1 {
					t.Fatalf("%d datagrams of %d bytes: %v", len(datagrams), size, err)
				}
				if !bytes.Equal(datagrams[0], sent) || sources[0].Unwrap() != peer {
					t.Fatalf("%d bytes arrived of %d, from %v", len(datagrams[0]), size, sources[0])
				}
				if n, err := socket.SendDatagrams([][]byte{sent}, []M.Socksaddr{peer}); n != 1 || err != nil {
					t.Fatalf("%d bytes: sent %d: %v", size, n, err)
				}
				back := make([]byte, 65535)
				remote.SetReadDeadline(time.Now().Add(5 * time.Second))
				if n, from, err := remote.ReadFrom(back); err != nil || !bytes.Equal(back[:n], sent) || from.String() != conn.LocalAddr().String() {
					t.Fatalf("%d bytes came back as %d from %v: %v", size, n, from, err)
				}
			}
			conn.SetReadDeadline(time.Time{})
			time.AfterFunc(20*time.Millisecond, func() { conn.Close() })
			if _, _, err := socket.ReadDatagrams(); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("read from a closed socket: %v", err)
			}
		})
	}
}

func listenUDP(t *testing.T) *net.UDPConn {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}
