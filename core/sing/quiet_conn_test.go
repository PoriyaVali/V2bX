package sing

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/common/counter"
	"github.com/PoriyaVali/V2bX/common/rate"
	"github.com/juju/ratelimit"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/bufio/deadline"
)

// roomConn notes how much room each read of it had.
type roomConn struct {
	net.Conn
	mu   sync.Mutex
	room []int
}

func (c *roomConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	c.room = append(c.room, len(p))
	c.mu.Unlock()
	return c.Conn.Read(p)
}

// 🔴 Regression: a user's open connection that is silent waits with one small
// buffer. It held two of 32 KB, one of them in the wrapper sing-box had sniffed
// it through, which was most of the memory a node used. What is read is still
// counted, and closing the connection still ends the copy.
func TestSilentConnectionHoldsOneSmallBuffer(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	raw, storage := &roomConn{Conn: left}, &counter.TrafficStorage{}
	conn := &trackedConn{Conn: counter.NewConnCounter(rate.NewConnRateLimiter(
		deadline.NewConn(raw), rate.NewLiveLimiter(func() *ratelimit.Bucket { return nil })), storage)}
	ended := make(chan error, 1)
	go func() {
		_, err := bufio.Copy(io.Discard, conn)
		ended <- err
	}()
	for range 3 {
		if _, err := right.Write(make([]byte, 500)); err != nil {
			t.Fatal(err)
		}
	}
	for until := time.Now().Add(5 * time.Second); storage.UpCounter.Load() < 1500; time.Sleep(time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("%d bytes counted of 1500", storage.UpCounter.Load())
		}
	}
	raw.mu.Lock()
	for _, room := range raw.room {
		if room > 4096 {
			t.Errorf("the connection waited with room for %v bytes", raw.room)
			break
		}
	}
	raw.mu.Unlock()
	conn.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the copy goes on after its connection was closed")
	}
}
