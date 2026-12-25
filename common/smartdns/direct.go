package smartdns

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"time"
)

var errOverloaded = errors.New("too many names are being looked up")

// direct is a connection of Go's resolver to the forwarder that does not leave
// the process. A connection to a name begins with a lookup, and for a name that
// the forwarder has kept, two sockets on the loopback and the goroutines behind
// them cost more CPU than the whole TCP connection the lookup was for.
//
// Go's resolver uses a connection from one goroutine: it sets a deadline, writes
// a question and reads the answer. What is no net.PacketConn gets, and gives, the
// length of a message before it, as DNS over TCP does, and no answer is cut
// short.
type direct struct {
	s       *Service
	until   time.Time
	pending chan []byte // where the answer comes from, unless it is there
	answer  []byte      // what has not been read
}

func (s *Service) connect() net.Conn { return &direct{s: s} }

func (c *direct) Write(b []byte) (int, error) {
	if len(b) < 2 || int(binary.BigEndian.Uint16(b)) != len(b)-2 {
		return 0, io.ErrShortWrite
	}
	req := question(b[2:])
	if req == nil {
		return 0, errors.New("not a DNS query")
	}
	if resp := c.s.kept(req); resp != nil {
		c.answer = framed(pack(req, resp, false))
		return len(b), nil
	}
	select {
	case c.s.slots <- struct{}{}:
	default:
		return 0, errOverloaded
	}
	pending := make(chan []byte, 1)
	c.pending = pending
	go func() {
		defer func() { <-c.s.slots }()
		pending <- framed(pack(req, c.s.ask(req), false))
	}()
	return len(b), nil
}

func (c *direct) Read(b []byte) (int, error) {
	if c.pending != nil {
		var late <-chan time.Time
		if !c.until.IsZero() {
			timer := time.NewTimer(time.Until(c.until))
			defer timer.Stop()
			late = timer.C
		}
		select {
		case c.answer = <-c.pending:
			c.pending = nil
		case <-late:
			return 0, os.ErrDeadlineExceeded
		}
	}
	if len(c.answer) == 0 {
		return 0, io.EOF
	}
	n := copy(b, c.answer)
	c.answer = c.answer[n:]
	return n, nil
}

func framed(answer []byte) []byte {
	return append(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(answer)), uint16(len(answer))), answer...)
}

func (c *direct) SetDeadline(t time.Time) error {
	c.until = t
	return nil
}

func (c *direct) SetReadDeadline(t time.Time) error { return c.SetDeadline(t) }
func (c *direct) SetWriteDeadline(time.Time) error  { return nil }
func (c *direct) Close() error                      { return nil }
func (c *direct) LocalAddr() net.Addr               { return net.TCPAddrFromAddrPort(c.s.addr) }
func (c *direct) RemoteAddr() net.Addr              { return net.TCPAddrFromAddrPort(c.s.addr) }
