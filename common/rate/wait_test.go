package rate_test

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/common/rate"
	"github.com/juju/ratelimit"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/bufio/deadline"
	N "github.com/sagernet/sing/common/network"
)

func unlimited() rate.Waiter { return rate.NewLiveLimiter(func() *ratelimit.Bucket { return nil }) }

// client brings one of its pieces per read, or as much of it as there is room
// for, and notes the room it was given.
type client struct {
	net.Conn
	pieces []int
	room   []int
}

func (c *client) Read(p []byte) (int, error) {
	c.room = append(c.room, len(p))
	if len(c.pieces) == 0 {
		return 0, io.EOF
	}
	n := min(c.pieces[0], len(p))
	if c.pieces[0] -= n; c.pieces[0] == 0 {
		c.pieces = c.pieces[1:]
	}
	return n, nil
}

// 🔴 Regression: a connection waits for its client with a small buffer. Every
// open connection held 32 KB for the next read, and as much again in the
// wrapper that had sniffed it, while most of them had nothing to send.
func TestQuietConnectionsWaitWithASmallBuffer(t *testing.T) {
	const small, large = 4096, buf.BufferSize
	for name, test := range map[string]struct{ pieces, room []int }{
		"requests": {
			pieces: []int{517, 80, 1200, 300},
			room:   []int{small, small, small, small, small},
		},
		"an upload, then requests": {
			// 16 KB records with a little one behind each, as TLS inside TLS
			// makes them.
			pieces: []int{517, 16384, 22, 16384, 22, 16384, 22, 60, 60},
			room:   []int{small, small, large, large, large, large, large, large, large, small, small},
		},
	} {
		var want int64
		for _, piece := range test.pieces {
			want += int64(piece)
		}
		source := &client{pieces: test.pieces}
		moved, err := bufio.Copy(io.Discard, rate.NewConnRateLimiter(source, unlimited()))
		if err != nil || moved != want {
			t.Errorf("%s: %d bytes arrived of %d, %v", name, moved, want, err)
		}
		if !slices.Equal(source.room, test.room) {
			t.Errorf("%s: read with room for %v, want %v", name, source.room, test.room)
		}
	}
}

// An outbound that puts its own header and tag around the data gets the room
// for them, in small buffers as in large ones, and none longer than it takes.
func TestSmallBuffersKeepTheOutboundsRoom(t *testing.T) {
	for _, options := range []N.ReadWaitOptions{
		{FrontHeadroom: 40, RearHeadroom: 16},
		{FrontHeadroom: 8, RearHeadroom: 32, MTU: 1300},
		{FrontHeadroom: 3000, RearHeadroom: 1200},
	} {
		waiter, _ := rate.NewConnRateLimiter(&client{pieces: []int{100, 9000, 9000, 9000}}, unlimited()).CreateReadWaiter()
		waiter.InitializeReadWaiter(options)
		for range 4 {
			buffer, err := waiter.WaitReadBuffer()
			if err != nil {
				t.Fatal(err)
			}
			if buffer.Start() < options.FrontHeadroom || buffer.FreeLen() < options.RearHeadroom {
				t.Errorf("%+v: %d bytes of room before %d of data and %d after", options, buffer.Start(), buffer.Len(), buffer.FreeLen())
			}
			if options.MTU > 0 && buffer.Len() > options.MTU {
				t.Errorf("%+v: %d bytes at once", options, buffer.Len())
			}
			buffer.Release()
		}
	}
}

// Reads skip the wrapper that gave a protocol its read deadline for as long as
// no deadline is asked for, and lose nothing on the way out of it.
func TestReadsPassADeadlineThatIsOver(t *testing.T) {
	server, remote := net.Pipe()
	defer remote.Close()
	conn := rate.NewConnRateLimiter(deadline.NewConn(server), unlimited())
	defer conn.Close()
	p := make([]byte, 64)
	conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := conn.Read(p); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read past its deadline: %v", err)
	}
	conn.SetReadDeadline(time.Time{})
	// The wrapper's own read is still waiting, and gets the first bytes.
	sent := []byte("one two three four")
	go func() {
		for piece := range slices.Chunk(sent, 4) {
			remote.Write(piece)
		}
	}()
	var got []byte
	for len(got) < len(sent) {
		n, err := conn.Read(p)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, p[:n]...)
	}
	if !bytes.Equal(got, sent) {
		t.Fatalf("got %q, want %q", got, sent)
	}
	for until := time.Now().Add(5 * time.Second); N.UnwrapReader(conn.Conn) != io.Reader(server); time.Sleep(time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("reads still go through %T", N.UnwrapReader(conn.Conn))
		}
	}
}
