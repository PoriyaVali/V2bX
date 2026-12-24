package datagram

import (
	"sync"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// Batch is what the reader of a session got last. It is nil while the session
// has nothing to read, so one at rest keeps no memory for it.
type Batch struct {
	Datagrams    [][]byte
	Destinations []M.Socksaddr
	buffers      []*buf.Buffer
}

var batches = sync.Pool{New: func() any { return new(Batch) }}

func NewBatch() *Batch { return batches.Get().(*Batch) }

func (b *Batch) Add(data *buf.Buffer, destination M.Socksaddr) {
	b.buffers = append(b.buffers, data)
	b.Datagrams = append(b.Datagrams, data.Bytes())
	b.Destinations = append(b.Destinations, destination)
}

func (b *Batch) Release() {
	if b == nil {
		return
	}
	for _, data := range b.buffers {
		data.Release()
	}
	clear(b.buffers)
	clear(b.Datagrams)
	clear(b.Destinations)
	b.buffers, b.Datagrams, b.Destinations = b.buffers[:0], b.Datagrams[:0], b.Destinations[:0]
	batches.Put(b)
}
