package h2tunnel

import (
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Stream is a request, and once it is answered a connection.
type Stream struct {
	Method, Scheme, Authority, Path string
	Header                          http.Header

	conn *Conn
	id   uint32

	// Guarded by conn.mu.
	err        error // once the stream is over
	sentEnd    bool
	gotEnd     bool
	sendWindow int64
	writable   sync.Cond // a writer waits for a window
	waiting    bool      // in conn.blocked
	late       bool      // past the write deadline
	writeTimer *time.Timer
	recvWindow int64
	limit      int64 // of recvWindow and buffered together
	buffered   int64
	declared   int64 // content-length, or -1
	total      int64 // received so far

	// over says that err is set, to whoever holds conn.wmu: nothing may be
	// sent on the stream any more.
	over     atomic.Bool
	answered bool // guarded by conn.wmu

	rmu       sync.Mutex
	readable  sync.Cond
	chunks    []*buf.Buffer // received, not read
	finished  error         // what there is to read after them
	expired   bool          // past the read deadline
	readTimer *time.Timer
}

var _ net.Conn = (*Stream)(nil)

// newStream is the stream that f opens. The caller holds c.mu.
func newStream(c *Conn, f *http2.MetaHeadersFrame) (*Stream, error) {
	s := &Stream{
		conn: c, id: f.StreamID, gotEnd: f.StreamEnded(), sendWindow: c.peerWindow,
		recvWindow: startWindow, limit: startWindow, declared: -1,
		Header: make(http.Header, len(f.RegularFields())),
	}
	s.writable.L, s.readable.L = &c.mu, &s.rmu
	malformed := http2.StreamError{StreamID: s.id, Code: http2.ErrCodeProtocol}
	for _, field := range f.PseudoFields() {
		switch field.Name {
		case ":method":
			s.Method = field.Value
		case ":scheme":
			s.Scheme = field.Value
		case ":authority":
			s.Authority = field.Value
		case ":path":
			s.Path = field.Value
		default:
			return nil, malformed
		}
	}
	if !f.Truncated {
		if s.Method == http.MethodConnect {
			if s.Authority == "" {
				return nil, malformed
			}
		} else if s.Method == "" || s.Path == "" || s.Scheme != "https" && s.Scheme != "http" {
			return nil, malformed
		}
	}
	for _, field := range f.RegularFields() {
		switch field.Name {
		case "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade":
			return nil, malformed // they are of HTTP/1.1
		case "te":
			if field.Value != "trailers" {
				return nil, malformed
			}
		case "content-length":
			if s.declared = parseLength(field.Value); s.declared < 0 || s.gotEnd && s.declared > 0 {
				return nil, malformed
			}
		}
		s.Header.Add(field.Name, field.Value)
	}
	if s.Authority == "" {
		s.Authority = s.Header.Get("Host") // of a request that was HTTP/1.1 before
	}
	if s.gotEnd {
		s.finished = io.EOF
	}
	return s, nil
}

// received hands the stream's reader a chunk, or the end of what it reads.
func (s *Stream) received(chunk *buf.Buffer, end bool) error {
	c := s.conn
	if end {
		c.mu.Lock()
		if s.declared >= 0 && s.total < s.declared {
			c.mu.Unlock()
			return http2.StreamError{StreamID: s.id, Code: http2.ErrCodeProtocol}
		}
		s.gotEnd = true
		s.settle()
		c.mu.Unlock()
	}
	dropped := 0
	s.rmu.Lock()
	if chunk != nil {
		last := len(s.chunks) - 1
		switch {
		case s.finished != nil:
			dropped = chunk.Len()
			chunk.Release()
		case last >= 0 && s.chunks[last].FreeLen() >= chunk.Len():
			// Were each of a client's one-byte frames to keep a buffer, a
			// window of them would take a thousand times its size.
			_, _ = s.chunks[last].Write(chunk.Bytes())
			chunk.Release()
		default:
			s.chunks = append(s.chunks, chunk)
		}
	}
	if end && s.finished == nil {
		s.finished = io.EOF
	}
	s.readable.Broadcast()
	s.rmu.Unlock()
	s.drop(dropped)
	return nil
}

// drop says that size bytes will not be read.
func (s *Stream) drop(size int) {
	if size == 0 {
		return
	}
	s.conn.mu.Lock()
	renewal := s.conn.release(size)
	s.conn.mu.Unlock()
	s.conn.queue(renewal, false)
}

// settle forgets a stream on which both sides have said everything. The caller
// holds conn.mu.
func (s *Stream) settle() {
	if s.sentEnd && s.gotEnd && s.conn.streams[s.id] == s {
		delete(s.conn.streams, s.id)
	}
}

// kill ends the stream in both directions without telling the client. It
// returns false when the stream was over already.
func (s *Stream) kill(err error) bool {
	c := s.conn
	c.mu.Lock()
	first := s.err == nil
	if first {
		s.err = err
		s.over.Store(true)
		if c.streams[s.id] == s {
			delete(c.streams, s.id)
		}
		if s.writeTimer != nil {
			s.writeTimer.Stop()
		}
		s.writable.Broadcast()
	}
	c.mu.Unlock()
	if !first {
		return false
	}
	s.rmu.Lock()
	chunks := s.chunks
	s.chunks = nil
	s.finished = err
	if s.readTimer != nil {
		s.readTimer.Stop()
	}
	s.readable.Broadcast()
	s.rmu.Unlock()
	dropped := 0
	for _, chunk := range chunks {
		dropped += chunk.Len()
		chunk.Release()
	}
	s.drop(dropped)
	return true
}

// Close ends the stream. A client that has not heard its end, or not said its
// own, hears that it was cut off.
func (s *Stream) Close() error {
	c := s.conn
	c.mu.Lock()
	sentEnd, gotEnd := s.sentEnd, s.gotEnd
	c.mu.Unlock()
	if !s.kill(net.ErrClosed) || sentEnd && gotEnd {
		return nil
	}
	code := http2.ErrCodeCancel
	if sentEnd {
		code = http2.ErrCodeNo // the answer was complete, the rest of the question is not needed
	}
	c.queue(appendUint32Frame(nil, http2.FrameRSTStream, s.id, uint32(code)), false)
	return nil
}

// Respond answers the request. With end the answer has no body; without, what
// is written to the stream follows.
func (s *Stream) Respond(status int, header http.Header, end bool) error {
	c := s.conn
	c.wmu.Lock()
	if s.over.Load() || s.answered {
		c.unlockWrite()
		return net.ErrClosed
	}
	s.answered = true
	c.block.Reset()
	c.encoder.SetMaxDynamicTableSizeLimit(c.tableSize.Load())
	_ = c.encoder.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
	for name, values := range header {
		name = strings.ToLower(name)
		for _, value := range values {
			_ = c.encoder.WriteField(hpack.HeaderField{Name: name, Value: value})
		}
	}
	block := c.block.Bytes()
	var flags http2.Flags
	if end {
		flags = http2.FlagHeadersEndStream
	}
	b, kind := make([]byte, 0, headerLen+len(block)), http2.FrameHeaders
	for {
		part := block[:min(len(block), maxFrameSize)]
		if block = block[len(part):]; len(block) == 0 {
			flags |= http2.FlagHeadersEndHeaders
		}
		b = append(appendHeader(b, len(part), kind, flags, s.id), part...)
		if len(block) == 0 {
			break
		}
		kind, flags = http2.FrameContinuation, 0
	}
	err := c.write(b)
	c.unlockWrite()
	if err != nil {
		c.end(err)
	} else if end {
		s.sent()
	}
	return err
}

// sent notes that the client has been told the end.
func (s *Stream) sent() {
	c := s.conn
	c.mu.Lock()
	s.sentEnd = true
	s.settle()
	c.mu.Unlock()
}

func (s *Stream) Write(p []byte) (n int, err error) {
	for len(p) > 0 {
		size := min(len(p), MaxData)
		if s.conn.batch != nil {
			size = min(len(p), int(s.conn.batch.burst.Load()))
		}
		size, err := s.reserve(size)
		if err != nil {
			return n, err
		}
		if err = s.writeData(p[:size], 0); err != nil {
			return n, err
		}
		n += size
		p = p[size:]
	}
	return n, nil
}

// CloseWrite tells the client that nothing more is coming. It may go on
// sending.
func (s *Stream) CloseWrite() error {
	s.conn.mu.Lock()
	err, sentEnd := s.err, s.sentEnd
	s.conn.mu.Unlock()
	if err != nil || sentEnd {
		return err
	}
	if err = s.writeData(nil, http2.FlagDataEndStream); err == nil {
		s.sent()
	}
	return err
}

// reserve takes up to size bytes out of both windows, waiting until each has
// some.
func (s *Stream) reserve(size int) (int, error) {
	c := s.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		var err error
		switch {
		case s.err != nil:
			err = s.err
		case s.sentEnd:
			err = net.ErrClosed
		case s.late:
			err = os.ErrDeadlineExceeded
		}
		n := min(int64(size), s.sendWindow, c.sendWindow)
		if err != nil || n > 0 {
			if s.waiting {
				s.waiting = false
				for i, other := range c.blocked {
					if other == s {
						c.blocked = append(c.blocked[:i], c.blocked[i+1:]...)
						break
					}
				}
			}
			if err != nil {
				n = 0
			}
			s.sendWindow -= n
			c.sendWindow -= n
			c.wakeNext()
			return int(n), err
		}
		if s.sendWindow > 0 && !s.waiting {
			s.waiting = true
			c.blocked = append(c.blocked, s)
		}
		s.writable.Wait()
	}
}

// writeData sends p, for which the windows were reserved. Flags are for a frame
// without data.
func (s *Stream) writeData(p []byte, flags http2.Flags) error {
	c, reserved := s.conn, len(p)
	b := buf.Get(headerLen + min(len(p), MaxData))
	defer buf.Put(b)
	next := func() []byte {
		size := copy(b[headerLen:], p)
		appendHeader(b[:0], size, http2.FrameData, flags, s.id)
		p = p[size:]
		return b[:headerLen+size]
	}
	frame := next()
	c.writers.Add(1)
	c.wmu.Lock()
	c.writers.Add(-1)
	if s.over.Load() {
		c.unlockWrite()
		c.mu.Lock()
		// The client never sees these, so it will not give them back.
		c.sendWindow += int64(reserved)
		c.wakeNext()
		err := s.err
		c.mu.Unlock()
		return err
	}
	if !s.answered {
		c.unlockWrite()
		return errUnanswered
	}
	for {
		c.batch.expect(len(p) > 0 || c.queued.Load() || c.writers.Load() > 0 && c.batch.room(len(frame)))
		err := c.write(frame)
		if err != nil || len(p) == 0 {
			c.unlockWrite()
			if err != nil {
				c.end(err)
			}
			return err
		}
		frame = next()
	}
}

var errUnanswered = &net.OpError{Op: "write", Net: "http2", Err: os.ErrInvalid}

func (s *Stream) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.rmu.Lock()
	for len(s.chunks) == 0 {
		if s.finished != nil {
			err = s.finished
		} else if s.expired {
			err = os.ErrDeadlineExceeded
		}
		if err != nil {
			s.rmu.Unlock()
			return 0, err
		}
		s.readable.Wait()
	}
	for n < len(p) && len(s.chunks) > 0 {
		chunk := s.chunks[0]
		size := copy(p[n:], chunk.Bytes())
		n += size
		if chunk.Advance(size); chunk.IsEmpty() {
			chunk.Release()
			s.chunks[0] = nil
			s.chunks = s.chunks[1:]
		}
	}
	if len(s.chunks) == 0 {
		s.chunks = nil
	}
	s.rmu.Unlock()

	c := s.conn
	c.mu.Lock()
	s.buffered -= int64(n)
	renewal := c.release(n)
	if s.err == nil && !s.gotEnd {
		renewal = s.renew(renewal)
	}
	c.mu.Unlock()
	c.queue(renewal, true)
	return n, nil
}

// renew lets the client go on sending on the stream. Its window grows while
// whoever reads it is waiting for more, and shrinks when it only fills our
// memory. The caller holds conn.mu.
func (s *Stream) renew(frames []byte) []byte {
	if s.limit-s.recvWindow-s.buffered < s.limit/4 {
		return frames
	}
	if s.buffered < s.limit/8 {
		s.limit = min(2*s.limit, maxWindow)
	} else if s.buffered > s.limit/2 {
		s.limit = max(s.limit/2, startWindow)
	}
	due := s.limit - s.recvWindow - s.buffered
	if due <= 0 {
		return frames
	}
	s.recvWindow += due
	return appendUint32Frame(frames, http2.FrameWindowUpdate, s.id, uint32(due))
}

func (s *Stream) LocalAddr() net.Addr  { return s.conn.net.LocalAddr() }
func (s *Stream) RemoteAddr() net.Addr { return s.conn.net.RemoteAddr() }

// Conn is what the stream's connection was accepted as.
func (s *Stream) Conn() net.Conn { return s.conn.net }

// SetIdleTimeout changes Server.IdleTimeout for the stream's connection.
func (s *Stream) SetIdleTimeout(d time.Duration) {
	c := s.conn
	c.mu.Lock()
	changed := c.idleFor != d
	c.idleFor = d
	c.mu.Unlock()
	if changed {
		c.wmu.Lock()
		c.extendAt = time.Time{}
		c.unlockWrite()
	}
}

func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetWriteDeadline(t)
	return s.SetReadDeadline(t)
}

// SetReadDeadline ends a read that waits. What arrives later can still be read
// after the deadline is moved.
func (s *Stream) SetReadDeadline(t time.Time) error {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if s.readTimer != nil {
		s.readTimer.Stop()
		s.readTimer = nil
	}
	s.expired = false
	if t.IsZero() || s.finished != nil {
		return nil
	}
	if left := time.Until(t); left > 0 {
		var timer *time.Timer
		timer = time.AfterFunc(left, func() {
			s.rmu.Lock()
			if s.readTimer == timer {
				s.expired = true
				s.readable.Broadcast()
			}
			s.rmu.Unlock()
		})
		s.readTimer = timer
		return nil
	}
	s.expired = true
	s.readable.Broadcast()
	return nil
}

// SetWriteDeadline ends a write that waits for the client to take more on this
// stream. One that is under way to the client cannot be taken back.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	c := s.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.writeTimer != nil {
		s.writeTimer.Stop()
		s.writeTimer = nil
	}
	s.late = false
	if t.IsZero() || s.err != nil {
		return nil
	}
	if left := time.Until(t); left > 0 {
		var timer *time.Timer
		timer = time.AfterFunc(left, func() {
			c.mu.Lock()
			if s.writeTimer == timer {
				s.late = true
				s.writable.Broadcast()
			}
			c.mu.Unlock()
		})
		s.writeTimer = timer
		return nil
	}
	s.late = true
	s.writable.Broadcast()
	return nil
}
