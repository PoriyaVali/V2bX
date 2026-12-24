package h2tunnel

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Batch goes between a connection and the TLS on it. TLS writes every record of
// 16 KB by itself; with a Batch below it, what a Conn has ready at the same
// time leaves in one system call.
//
// That is as much as the client has been taking within a millisecond or two.
// Any more would keep its other streams waiting behind, and on a slow link one
// record is a lot already. A connection without TLS has a Batch for that alone.
type Batch struct {
	net.Conn

	mu    sync.Mutex // TLS writes by itself too, to answer a key update
	more  bool       // is about to be written, so what comes is held for it
	held  *[batchSize]byte
	size  int
	quick int // writes in a row that did not have to wait

	burst atomic.Int64 // what a stream may send before it lets others
}

const (
	// maxBurst is what comes out of a buffer of 64 KB, with what a protocol
	// puts around it.
	maxBurst = 66 << 10
	// batchSize has room for a burst in its frames and records.
	batchSize = maxBurst + 1<<10

	slowWrite = 2 * time.Millisecond
	// quickWrites double the burst. On a link that is busy every other write
	// has to wait.
	quickWrites = 8
)

var batches = sync.Pool{New: func() any { return new([batchSize]byte) }}

// NewBatch returns the connection on which to run TLS. Serve finds it below.
func NewBatch(c net.Conn) *Batch {
	b := &Batch{Conn: c}
	b.burst.Store(MaxData)
	return b
}

// NetConn is the connection below, as it is of a tls.Conn.
func (b *Batch) NetConn() net.Conn { return b.Conn }

// batchBelow is the Batch that c runs on, or one that holds nothing.
func batchBelow(c net.Conn) *Batch {
	for {
		if b, ok := c.(*Batch); ok {
			return b
		}
		above, ok := c.(interface{ NetConn() net.Conn })
		if !ok {
			return nil
		}
		c = above.NetConn()
	}
}

// expect says whether the next Write is followed by another at once, or by a
// flush.
func (b *Batch) expect(more bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.more = more
	b.mu.Unlock()
}

// room tells whether what is held may wait for size bytes more.
func (b *Batch) room(size int) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return int64(b.size+size) < b.burst.Load()
}

func (b *Batch) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.size+len(p) > batchSize {
		if err := b.send(); err != nil {
			return 0, err
		}
	}
	if b.size == 0 && !b.more || len(p) > batchSize {
		return b.write(p)
	}
	if b.held == nil {
		b.held = batches.Get().(*[batchSize]byte)
	}
	b.size += copy(b.held[b.size:], p)
	if b.more {
		return len(p), nil
	}
	return len(p), b.send()
}

// CloseWrite, ReadFrom and WriteTo are for REALITY, which passes strangers on to
// the site that it hides behind: it ends one direction at a time, and leaves it
// to the kernel to move the data if both connections let it.

func (b *Batch) CloseWrite() error {
	if err := b.flush(); err != nil {
		return err
	}
	c := b.Conn
	if proxied, ok := c.(interface{ Raw() net.Conn }); ok { // said who it is from
		c = proxied.Raw()
	}
	if c, ok := c.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return b.Conn.Close()
}

func (b *Batch) ReadFrom(r io.Reader) (int64, error) {
	if err := b.flush(); err != nil {
		return 0, err
	}
	return io.Copy(b.Conn, r)
}

func (b *Batch) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, b.Conn) }

func (b *Batch) flush() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.more = false
	return b.send()
}

func (b *Batch) send() error {
	if b.size == 0 {
		return nil
	}
	_, err := b.write(b.held[:b.size])
	batches.Put(b.held)
	b.held, b.size = nil, 0
	return err
}

func (b *Batch) write(p []byte) (int, error) {
	begun := time.Now()
	n, err := b.Conn.Write(p)
	burst := b.burst.Load()
	if time.Since(begun) > slowWrite {
		b.quick = 0
		b.burst.Store(max(burst/2, MaxData))
	} else if burst < maxBurst && int64(n) >= burst/2 {
		if b.quick++; b.quick == quickWrites {
			b.quick = 0
			b.burst.Store(min(burst*2, maxBurst))
		}
	}
	return n, err
}
