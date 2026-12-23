package mihomo

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	vCore "github.com/PoriyaVali/V2bX/core"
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

// A flow's datagrams arrive whole, whatever their size, both from a socket and
// from a gateway that has none.
func TestDatagramsArriveWhole(t *testing.T) {
	remote, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	conn, err := net.DialUDP("udp", nil, remote.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for name, flow := range map[string]net.Conn{"socket": conn, "gateway": struct{ net.Conn }{conn}} {
		next := replies(flow)
		for _, size := range []int{1, 1200, 0, 1500, 9000, 65507, 3} {
			sent := make([]byte, size)
			rand.Read(sent)
			go func() {
				time.Sleep(time.Millisecond) // the reader waits first
				remote.WriteTo(sent, conn.LocalAddr())
			}()
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			b, err := next()
			if err != nil {
				t.Fatalf("%s, %d bytes: %v", name, size, err)
			}
			if !bytes.Equal(b.Bytes(), sent) {
				t.Fatalf("%s: %d bytes arrived of %d", name, b.Len(), size)
			}
			b.Release()
		}
		// UDPTimeout ends a flow that has nothing more to say, and closing its
		// socket ends it at once.
		conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		if _, err := next(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%s: read past the deadline: %v", name, err)
		}
	}
	conn.SetReadDeadline(time.Time{})
	time.AfterFunc(20*time.Millisecond, func() { conn.Close() })
	if _, err := replies(conn)(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read from a closed socket: %v", err)
	}
}
