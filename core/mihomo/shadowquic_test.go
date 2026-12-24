package mihomo

import (
	"bytes"
	"context"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	C "github.com/metacubex/mihomo/constant"
)

// TestShadowQUICForgetsAssociations opens UDP sessions on one connection and
// closes them, as a phone does with every DNS query. Each left a goroutine and
// its queue behind until the connection ended.
func TestShadowQUICForgetsAssociations(t *testing.T) {
	_, info, _ := fixture(t, "shadowquic", []panel.UserInfo{subscriber})
	p := client(t, info, subscriber)
	echo := udpEcho(t)
	open := func() net.PacketConn {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		m := metadata(t, echo.String())
		m.NetWork = C.UDP
		pc, err := p.ListenPacketContext(ctx, m)
		if err != nil {
			t.Fatal(err)
		}
		_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err = pc.WriteTo([]byte("hello"), echo); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 16)
		if n, _, err := pc.ReadFrom(b); err != nil || string(b[:n]) != "hello" {
			t.Fatalf("got %q, %v", b[:n], err)
		}
		return pc
	}
	left := func() (n int) {
		b := make([]byte, 16<<20)
		return bytes.Count(b[:runtime.Stack(b, true)], []byte("transport/shadowquic.newAssociation.func"))
	}
	stays := open() // which keeps the connection
	defer stays.Close()
	before := left()
	const sessions = 50
	for range sessions {
		_ = open().Close()
	}
	for range 50 {
		if left() <= before {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%d goroutines are left of %d sessions", left()-before, sessions)
}
