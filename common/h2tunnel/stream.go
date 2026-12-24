package h2tunnel

import (
	"context"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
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
	bodyless   bool  // nothing follows the request

	kept    bool // open until it is closed, not until Handle returns
	retired bool // no longer among conn.running
	ctx     context.Context
	cancel  context.CancelFunc

	// over says that err is set, to whoever holds conn.wmu: nothing may be
	// sent on the stream any more.
	over atomic.Bool

	// Guarded by conn.wmu.
	answered        bool
	ended           bool                // the end of the answer was sent
	status          int                 // to answer with, along with the next two, if it was prepared
	header, trailer []hpack.HeaderField // in lower case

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
		recvWindow: c.newWindow, limit: c.newWindow, declared: -1,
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
		s.bodyless, s.finished = true, io.EOF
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
	first, cancel := s.err == nil, s.cancel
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
	if cancel != nil {
		cancel()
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

// Context ends with the stream: when it is closed, when the client gives it up,
// or with the connection.
func (s *Stream) Context() context.Context {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if s.ctx == nil {
		s.ctx, s.cancel = context.WithCancel(context.Background())
		if s.err != nil {
			s.cancel()
		}
	}
	return s.ctx
}

// Prepare says that the request is answered with status and header as soon as
// something is written, in the same packet, and that an answer ends with
// trailer when the stream is closed. It must come before any use of the stream.
// The fields are not copied, so that all streams can share them.
func (s *Stream) Prepare(status int, header, trailer []hpack.HeaderField) {
	s.status, s.header, s.trailer = status, header, trailer
}

// Keep lets the stream outlive Handle. It ends when it is closed.
func (s *Stream) Keep() {
	s.conn.mu.Lock()
	s.kept = true
	s.conn.mu.Unlock()
}

// retire says that nobody handles the stream any more.
func (s *Stream) retire() {
	c := s.conn
	c.mu.Lock()
	first := !s.retired
	if s.retired = true; first {
		c.running--
		c.rest()
	}
	c.mu.Unlock()
	if first {
		c.handlers.Done()
	}
}

// Close ends the stream. A client that has not heard its end, or not said its
// own, hears that it was cut off, unless Prepare said what the end is. Close
// does not wait for the client.
func (s *Stream) Close() error { return s.close(s.status != 0) }

// End is Close for an answer that is complete: that is what the client hears.
func (s *Stream) End() error { return s.close(true) }

// reset ends the stream with an error.
func (s *Stream) reset(code http2.ErrCode) error {
	if s.kill(net.ErrClosed) {
		s.conn.queue(appendUint32Frame(nil, http2.FrameRSTStream, s.id, uint32(code)), false)
	}
	return nil
}

func (s *Stream) close(complete bool) error {
	c := s.conn
	c.mu.Lock()
	over, sentEnd, gotEnd, kept := s.err != nil, s.sentEnd, s.gotEnd, s.kept
	c.mu.Unlock()
	if kept {
		defer s.retire()
	}
	if complete && !sentEnd && !over {
		// Before the stream is over, or the client could be told so first, if it
		// is still sending.
		c.conclude(ending{s, !gotEnd})
		s.kill(net.ErrClosed)
		return nil
	}
	switch {
	case sentEnd && gotEnd:
		s.kill(net.ErrClosed)
		return nil
	case sentEnd:
		return s.reset(http2.ErrCodeNo) // the rest of the question is not needed
	}
	return s.reset(http2.ErrCodeCancel)
}

// Respond answers the request. With end the answer has no body; without, what
// is written to the stream follows.
func (s *Stream) Respond(status int, header http.Header, end bool) error {
	return s.respond(status, header, end, nil)
}

// respond is Respond with more fields after those of header.
func (s *Stream) respond(status int, header http.Header, end bool, last []hpack.HeaderField) error {
	fields := fieldsOf(header, last)
	c := s.conn
	c.wmu.Lock()
	if s.over.Load() || s.answered {
		c.unlockWrite()
		return net.ErrClosed
	}
	s.answered, s.ended = true, end
	err := c.write(c.headers(nil, s.id, status, end, fields))
	c.unlockWrite()
	if err != nil {
		c.end(err)
	} else if end {
		s.sent()
	}
	return err
}

// fieldsOf are the fields of header in order, and then last.
func fieldsOf(header http.Header, last []hpack.HeaderField) []hpack.HeaderField {
	fields := make([]hpack.HeaderField, 0, len(header)+len(last))
	for _, name := range slices.Sorted(maps.Keys(header)) {
		for _, value := range header[name] {
			fields = append(fields, hpack.HeaderField{Name: strings.ToLower(name), Value: value})
		}
	}
	return append(fields, last...)
}

// sent notes that the client has been told the end.
func (s *Stream) sent() {
	c := s.conn
	c.mu.Lock()
	s.sentEnd = true
	s.settle()
	c.mu.Unlock()
}

func (s *Stream) Write(p []byte) (n int, err error) { return s.WriteParts(p) }

// WriteParts writes the parts as if they were one.
func (s *Stream) WriteParts(parts ...[]byte) (n int, err error) { return s.writeParts(0, parts) }

// writeParts is WriteParts with flags for the last frame.
func (s *Stream) writeParts(flags http2.Flags, parts [][]byte) (n int, err error) {
	left := 0
	for _, part := range parts {
		left += len(part)
	}
	rest := pieces{parts: parts}
	for left > 0 {
		size, err := s.reserve(min(left, int(s.conn.batch.burst.Load())))
		if err != nil {
			return n, err
		}
		var last http2.Flags
		if left -= size; left == 0 {
			last = flags
		}
		if err = s.writeData(&rest, size, last); err != nil {
			return n, err
		}
		n += size
	}
	return n, nil
}

// pieces are what is left to write of several slices.
type pieces struct {
	parts [][]byte
	begun int // so much of the first is written
}

// take copies the next len(b) bytes into b.
func (p *pieces) take(b []byte) {
	for len(b) > 0 {
		n := copy(b, p.parts[0][p.begun:])
		if b, p.begun = b[n:], p.begun+n; p.begun == len(p.parts[0]) {
			p.parts, p.begun = p.parts[1:], 0
		}
	}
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
	if err = s.writeData(nil, 0, http2.FlagDataEndStream); err == nil {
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

// writeData sends the next size bytes of rest, for which the windows were
// reserved. The last frame, which may have no data, gets the flags.
func (s *Stream) writeData(rest *pieces, size int, flags http2.Flags) error {
	c, left := s.conn, size
	var b []byte
	if frames := (size + MaxData - 1) / MaxData; frames < 2 || !c.plain {
		b = buf.Get(headerLen + min(size, MaxData))
		defer buf.Put(b)
	} else {
		batch := batches.Get().(*[batchSize]byte)
		defer batches.Put(batch)
		b = batch[:size+frames*headerLen]
	}
	// next is a frame, or without TLS all of them.
	next := func() []byte {
		out := b[:0]
		for {
			n, last := min(left, MaxData), http2.Flags(0)
			if left -= n; left == 0 {
				last = flags
			}
			out = appendHeader(out, n, http2.FrameData, last, s.id)
			if n > 0 {
				out = out[:len(out)+n]
				rest.take(out[len(out)-n:])
			}
			if left == 0 || !c.plain {
				return out
			}
		}
	}
	frame := next()
	c.writers.Add(1)
	c.wmu.Lock()
	c.writers.Add(-1)
	if s.over.Load() || s.ended {
		c.unlockWrite()
		c.mu.Lock()
		// The client never sees these, so it will not give them back.
		c.sendWindow += int64(size)
		c.wakeNext()
		err := s.err
		c.mu.Unlock()
		if err == nil {
			err = net.ErrClosed
		}
		return err
	}
	if !s.answered {
		if s.status == 0 {
			c.unlockWrite()
			return errUnanswered
		}
		s.answered = true
		c.earned.Add(1)
		frame = append(c.headers(nil, s.id, s.status, false, s.header), frame...)
	}
	s.ended = flags.Has(http2.FlagDataEndStream)
	if size > 0 && !c.spoken.Load() {
		c.spoken.Store(true)
	}
	for {
		c.batch.expect(left > 0 || c.queued.Load() || c.writers.Load() > 0 && c.batch.room(len(frame)))
		err := c.write(frame)
		if err != nil || left == 0 {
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
	if err = s.wait(); err != nil {
		s.rmu.Unlock()
		return 0, err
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
	s.taken(n)
	return n, nil
}

// ReadChunk returns what was received first, in the buffer that it was received
// in, which is the caller's from then on. Without wait it returns nil when
// there is nothing yet.
func (s *Stream) ReadChunk(wait bool) (*buf.Buffer, error) {
	s.rmu.Lock()
	if !wait && len(s.chunks) == 0 {
		s.rmu.Unlock()
		return nil, nil
	}
	if err := s.wait(); err != nil {
		s.rmu.Unlock()
		return nil, err
	}
	chunk := s.chunks[0]
	s.chunks[0] = nil
	if s.chunks = s.chunks[1:]; len(s.chunks) == 0 {
		s.chunks = nil
	}
	s.rmu.Unlock()
	s.taken(chunk.Len())
	return chunk, nil
}

// wait returns once there is something to read, or nothing to wait for. The
// caller holds rmu.
func (s *Stream) wait() error {
	for len(s.chunks) == 0 {
		if s.finished != nil {
			return s.finished
		} else if s.expired {
			return os.ErrDeadlineExceeded
		}
		s.readable.Wait()
	}
	return nil
}

// taken lets the client send as much more as was read.
func (s *Stream) taken(size int) {
	c := s.conn
	c.mu.Lock()
	s.buffered -= int64(size)
	renewal := c.release(size)
	if s.err == nil && !s.gotEnd {
		renewal = s.renew(renewal)
	}
	c.mu.Unlock()
	c.queue(renewal, true)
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
	} else if s.buffered > s.limit/2 && s.limit > narrowWindow {
		s.limit = max(s.limit/2, narrowWindow)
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

// Trust says that the client is known. Its connection gets this timeout in place
// of Server.IdleTimeout, and other limits than those of Server.Greeting.
func (s *Stream) Trust(idle time.Duration) {
	c := s.conn
	c.mu.Lock()
	changed := c.idleFor != idle || !c.trusted
	c.idleFor = idle
	c.mu.Unlock()
	if changed {
		c.trust()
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
