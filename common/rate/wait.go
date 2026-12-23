package rate

import (
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

// quietBuffer is what a connection waits for its client's next bytes with.
const quietBuffer = 4 << 10

// ReadWaiter gives sing's copy of a connection buffers that fit what the
// connection is doing. A copy waits for the next bytes with the buffer for
// them in hand, 32 KB of it, and 64 KB once half a megabyte has gone through.
// Most connections of a node are waiting at any moment, long after their last
// request, so those buffers were the greater part of a node's memory.
type ReadWaiter struct {
	source  N.ExtendedReader
	options N.ReadWaitOptions
	large   int // reads to come that get a large buffer
}

func NewReadWaiter(source N.ExtendedReader) *ReadWaiter {
	return &ReadWaiter{source: source}
}

func (w *ReadWaiter) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	w.options = options
	return false
}

func (w *ReadWaiter) WaitReadBuffer() (*buf.Buffer, error) {
	quiet := quietBuffer - w.options.FrontHeadroom - w.options.RearHeadroom
	if w.options.MTU > 0 {
		quiet = min(quiet, w.options.MTU)
	}
	var buffer *buf.Buffer
	if w.large > 0 || quiet <= 0 {
		buffer = w.options.NewBuffer()
	} else {
		buffer = N.ReadWaitOptions{FrontHeadroom: w.options.FrontHeadroom, RearHeadroom: w.options.RearHeadroom}.NewBufferSize(quiet)
	}
	if err := w.source.ReadBuffer(buffer); err != nil {
		buffer.Release()
		return nil, err
	}
	// Whoever fills the small buffer has more to send. A small read alone does
	// not end that: an upload is TLS records of 16 KB and a little, which come
	// as 16 KB and a little every time.
	if buffer.Len() >= quiet {
		w.large = 2
	} else if w.large > 0 {
		w.large--
	}
	w.options.PostReturn(buffer)
	return buffer, nil
}
