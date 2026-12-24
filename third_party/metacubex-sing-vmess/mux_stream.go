package vmess

import (
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
)

const (
	// What a connection waits with for its client's next frames, and what it
	// reads the rest of them with, up to a TLS record.
	muxQuietChunk = 2 << 10
	muxLargeChunk = 16 << 10
	// How much of its upload a stream holds for a reader that is behind: chunks
	// of this many bytes, or this many pieces.
	muxMaxQueued = 64 << 10
	muxMaxPieces = 256
)

// muxChunk is a piece of the connection as it was read. The data of the frames
// in it is handed out where it stands, and the chunk goes back to the pool when
// the last reader is done with its part.
type muxChunk struct {
	data []byte
	refs atomic.Int32
}

var muxChunks = sync.Pool{New: func() any { return new(muxChunk) }}

func newMuxChunk(size int) *muxChunk {
	chunk := muxChunks.Get().(*muxChunk)
	chunk.data = buf.Get(size)
	chunk.refs.Store(1)
	return chunk
}

func (c *muxChunk) release() {
	if c.refs.Add(-1) == 0 {
		buf.Put(c.data)
		c.data = nil
		muxChunks.Put(c)
	}
}

// muxReader reads frames off their connection.
type muxReader struct {
	conn       net.Conn
	chunk      *muxChunk
	start, end int  // what is left of the chunk
	more       bool // the last read filled it
}

// next returns the connection's next n bytes in one piece. They are there until
// the next call, or for as long as the chunk is held.
func (r *muxReader) next(n int) ([]byte, error) {
	if r.end-r.start < n {
		if err := r.fill(n); err != nil {
			return nil, err
		}
	}
	b := r.chunk.data[r.start : r.start+n : r.start+n]
	r.start += n
	return b, nil
}

// some returns what has come, up to n bytes, and waits if nothing has.
func (r *muxReader) some(n int) ([]byte, error) {
	if r.start == r.end {
		if err := r.fill(1); err != nil {
			return nil, err
		}
	}
	return r.next(min(n, r.end-r.start))
}

func (r *muxReader) skip(n int) error {
	for n > 0 {
		b, err := r.some(n)
		if err != nil {
			return err
		}
		n -= len(b)
	}
	return nil
}

// fill reads until n bytes are left in the chunk.
func (r *muxReader) fill(n int) error {
	left := r.end - r.start
	size := muxQuietChunk
	if r.more || left > 0 {
		size = muxLargeChunk
	}
	switch {
	case r.chunk == nil:
		r.chunk = newMuxChunk(max(size, n))
		r.start, r.end = 0, 0
	case left == 0 && len(r.chunk.data) == size && size >= n && r.chunk.refs.Load() == 1:
		// Nobody else has a part of it.
		r.start, r.end = 0, 0
	case left == 0, len(r.chunk.data)-r.start < n, len(r.chunk.data)-r.end < len(r.chunk.data)/8:
		chunk := newMuxChunk(max(size, n))
		copy(chunk.data, r.chunk.data[r.start:r.end])
		r.chunk.release()
		r.chunk, r.start, r.end = chunk, 0, left
	}
	read, err := io.ReadAtLeast(r.conn, r.chunk.data[r.end:], n-left)
	r.end += read
	r.more = r.end == len(r.chunk.data)
	return err
}

func (r *muxReader) release() {
	if r.chunk != nil {
		r.chunk.release()
		r.chunk, r.start, r.end = nil, 0, 0
	}
}

// muxBatch is what has come for a stream since its reader looked last.
type muxBatch struct {
	pieces       [][]byte
	destinations []M.Socksaddr // of datagrams
	chunks       []*muxChunk   // the pieces are in
	size         int           // of the chunks
}

var muxBatches = sync.Pool{New: func() any { return new(muxBatch) }}

func (b *muxBatch) isFull() bool {
	return b.size >= muxMaxQueued || len(b.pieces) >= muxMaxPieces
}

func (b *muxBatch) add(chunk *muxChunk, piece []byte, destination M.Socksaddr) {
	if n := len(b.chunks); n == 0 || b.chunks[n-1] != chunk {
		chunk.refs.Add(1)
		b.chunks = append(b.chunks, chunk)
		b.size += len(chunk.data)
	}
	b.pieces = append(b.pieces, piece)
	b.destinations = append(b.destinations, destination)
}

func (b *muxBatch) release() {
	for _, chunk := range b.chunks {
		chunk.release()
	}
	clear(b.chunks)
	clear(b.pieces)
	clear(b.destinations)
	b.chunks, b.pieces, b.destinations, b.size = b.chunks[:0], b.pieces[:0], b.destinations[:0], 0
	muxBatches.Put(b)
}

// serverStream is what the two kinds of streams have in common.
type serverStream struct {
	session     *serverSession
	id          uint16
	network     byte
	destination M.Socksaddr
	over        atomic.Bool // in both directions

	access   sync.Mutex
	arrived  sync.Cond // for the reader
	room     sync.Cond // for the connection's reader
	pending  *muxBatch // nil: nothing
	err      error     // what the reader gets once it has read what came before
	closed   bool      // nobody reads any more
	deadline time.Time
	timer    *time.Timer
	fires    time.Time // when the timer does; zero: it does not run

	// The reader's own.
	reading *muxBatch
	at      int
}

// put queues a piece of chunk for the stream's reader. A reader that is behind
// is waited for, and the whole connection with it: mux.cool has no other way to
// slow down a client. false: nobody reads any more.
func (s *serverStream) put(chunk *muxChunk, piece []byte, destination M.Socksaddr) bool {
	s.access.Lock()
	defer s.access.Unlock()
	for s.pending != nil && s.pending.isFull() && s.err == nil {
		s.room.Wait()
	}
	if s.err != nil {
		return false
	}
	if s.pending == nil {
		s.pending = muxBatches.Get().(*muxBatch)
	}
	s.pending.add(chunk, piece, destination)
	s.arrived.Signal()
	return true
}

// end is the end of both directions. What has come can still be read.
func (s *serverStream) end(err error) {
	s.over.Store(true)
	s.access.Lock()
	if s.err == nil {
		s.err = err
	}
	s.access.Unlock()
	s.arrived.Broadcast()
	s.room.Broadcast()
}

func (s *serverStream) Close() error {
	s.over.Store(true)
	s.access.Lock()
	s.closed, s.err = true, net.ErrClosed
	if s.pending != nil {
		s.pending.release()
		s.pending = nil
	}
	if s.timer != nil {
		s.timer.Stop()
	}
	s.access.Unlock()
	s.arrived.Broadcast()
	s.room.Broadcast()
	s.session.drop(s)
	return nil
}

// wait returns when the reader has a piece in front of it.
func (s *serverStream) wait() error {
	if s.reading != nil && s.at == len(s.reading.pieces) {
		// The datagrams of the last call.
		s.reading.release()
		s.reading, s.at = nil, 0
	}
	s.access.Lock()
	defer s.access.Unlock()
	for !s.closed && s.reading == nil && s.pending == nil {
		if s.err != nil {
			return s.err
		}
		if !s.deadline.IsZero() {
			now := time.Now()
			if !now.Before(s.deadline) {
				return os.ErrDeadlineExceeded
			}
			s.wakeAt(s.deadline, now)
		}
		s.arrived.Wait()
	}
	if s.closed {
		if s.reading != nil {
			s.reading.release()
			s.reading, s.at = nil, 0
		}
		return s.err
	}
	if s.reading == nil {
		s.reading, s.pending = s.pending, nil
		s.room.Signal()
	}
	return nil
}

// advance is called when the reader has copied a piece. Unlike the datagrams it
// is given where they are, nothing of it is needed any more.
func (s *serverStream) advance() {
	if s.at++; s.at == len(s.reading.pieces) {
		s.reading.release()
		s.reading, s.at = nil, 0
	}
}

// copyTo fills p from what has come, of which there is some.
func (s *serverStream) copyTo(p []byte) (n int) {
	for s.reading != nil && n < len(p) {
		piece := s.reading.pieces[s.at]
		copied := copy(p[n:], piece)
		n += copied
		if copied < len(piece) {
			s.reading.pieces[s.at] = piece[copied:]
			break
		}
		s.advance()
	}
	return n
}

// wakeAt has a waiting reader look at its deadline when it has passed. A timer
// that fires before is not moved: the reader waits again, for the rest.
func (s *serverStream) wakeAt(deadline, now time.Time) {
	if !s.fires.IsZero() && !s.fires.After(deadline) {
		return
	}
	s.fires = deadline
	if s.timer == nil {
		s.timer = time.AfterFunc(deadline.Sub(now), func() {
			s.access.Lock()
			s.fires = time.Time{}
			s.access.Unlock()
			s.arrived.Broadcast()
		})
	} else {
		s.timer.Reset(deadline.Sub(now))
	}
}

func (s *serverStream) SetReadDeadline(t time.Time) error {
	s.access.Lock()
	s.deadline = t
	s.access.Unlock()
	// A reader that waits looks at the new one.
	s.arrived.Broadcast()
	return nil
}

func (s *serverStream) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (s *serverStream) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (s *serverStream) NeedAdditionalReadDeadline() bool {
	return false
}

func (s *serverStream) LocalAddr() net.Addr {
	return M.Socksaddr{}
}
