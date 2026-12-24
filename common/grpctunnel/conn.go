package grpctunnel

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/PoriyaVali/V2bX/common/h2tunnel"
	"github.com/sagernet/sing/common/buf"
)

const (
	// maxMessage is how much data a message carries. Clients take messages of
	// up to 4 MB; the longer one is, the longer another write waits.
	maxMessage = 64 << 10
	// maxHeader is the longest beginning of a message: whether it is compressed
	// and its length, the field's tag, and the field's length.
	maxHeader = 5 + 1 + binary.MaxVarintLen32
	// trustAfter is more than anybody reads to find out that a client is not one
	// of theirs.
	trustAfter = 32 << 10
)

// Conn is the connection that a call carries.
type Conn struct {
	stream *h2tunnel.Stream

	rmu    sync.Mutex
	reader messageReader
	rest   *buf.Buffer // received, for the next read
	taken  int         // read, up to trustAfter

	wmu     sync.Mutex // a message is written whole
	known   bool       // something was written
	message [maxHeader]byte
	parts   [][]byte
}

var _ net.Conn = (*Conn)(nil)

// Header is what the client sent along with its call.
func (c *Conn) Header() http.Header { return c.stream.Header }

// Carrier is the connection over which the call came, along with others.
func (c *Conn) Carrier() net.Conn { return c.stream.Conn() }

func (c *Conn) Read(p []byte) (n int, err error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for n < len(p) {
		chunk, err := c.next(n == 0)
		if err != nil && n == 0 {
			return 0, err
		}
		if chunk == nil {
			break
		}
		size := copy(p[n:], chunk.Bytes())
		n += size
		if chunk.Advance(size); chunk.IsEmpty() {
			chunk.Release()
		} else {
			c.rest = chunk
		}
	}
	return n, nil
}

// ReadChunk returns data in the buffer in which it was received, which is the
// caller's from then on. Without wait it returns nil when there is none yet.
func (c *Conn) ReadChunk(wait bool) (*buf.Buffer, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return c.next(wait)
}

// next is ReadChunk for who holds rmu.
func (c *Conn) next(wait bool) (*buf.Buffer, error) {
	if chunk := c.rest; chunk != nil {
		c.rest = nil
		return chunk, nil
	}
	for {
		chunk, err := c.stream.ReadChunk(wait)
		if chunk == nil {
			if errors.Is(err, io.EOF) && c.reader.inside() {
				err = io.ErrUnexpectedEOF
			}
			return nil, cutOff(err)
		}
		if err = c.reader.strip(chunk); err != nil {
			chunk.Release()
			_ = c.stream.Close()
			return nil, err
		}
		if !chunk.IsEmpty() {
			if c.taken < trustAfter {
				if c.taken += chunk.Len(); c.taken >= trustAfter {
					c.stream.Trust(idleUser)
				}
			}
			return chunk, nil
		}
		chunk.Release()
	}
}

func (c *Conn) Write(p []byte) (n int, err error) {
	for len(p) > 0 {
		size := min(len(p), maxMessage)
		if err = c.WriteParts(p[:size]); err != nil {
			return n, err
		}
		n += size
		p = p[size:]
	}
	return n, nil
}

// WriteParts writes the parts in one message. They should not be more than
// 64 KB together.
func (c *Conn) WriteParts(parts ...[]byte) error {
	size := 0
	for _, part := range parts {
		size += len(part)
	}
	if size == 0 {
		return nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.parts = append(append(c.parts[:0], appendMessage(c.message[:0], size)), parts...)
	_, err := c.stream.WriteParts(c.parts...)
	clear(c.parts)
	if err == nil && !c.known {
		c.known = true
		c.stream.Trust(idleUser)
	}
	return cutOff(err)
}

// ReadBuffer and WriteBuffer are how sing copies.
func (c *Conn) ReadBuffer(buffer *buf.Buffer) error {
	_, err := buffer.ReadOnceFrom(c)
	return err
}

func (c *Conn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	_, err := c.Write(buffer.Bytes())
	return err
}

// Close ends the call as one that went well.
func (c *Conn) Close() error {
	err := c.stream.Close()
	c.rmu.Lock()
	if c.rest != nil {
		c.rest.Release()
		c.rest = nil
	}
	c.rmu.Unlock()
	return err
}

func (c *Conn) LocalAddr() net.Addr                { return c.stream.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.stream.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

// cutOff marks the end of a connection that did not end with its data.
func cutOff(err error) error {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, net.ErrClosed) {
		return err
	}
	return cutOffError{err}
}

type cutOffError struct{ error }

func (e cutOffError) Error() string      { return "gRPC tunnel: " + e.error.Error() }
func (e cutOffError) Unwrap() error      { return e.error }
func (cutOffError) Is(target error) bool { return target == net.ErrClosed }
