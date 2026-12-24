// Package datagram carries the datagrams of UDP sessions in those of a QUIC
// connection, in pieces if they do not fit.
package datagram

import (
	"math"
	"sync"

	"github.com/sagernet/sing/common/buf"
)

// places is how many datagrams of a connection can miss pieces at a time. A
// lost piece never comes, and the other side need not send any: then a later
// datagram takes the place.
const places = 64

// Pieces puts together the datagrams of a connection that come in pieces. H is
// what comes along with a piece, its destination.
type Pieces[H any] struct {
	access    sync.Mutex
	datagrams *[places]incomplete[H] // nil until there is a piece
}

type incomplete[H any] struct {
	session uint32
	id      uint16
	missing uint8
	size    int
	header  H
	pieces  []*buf.Buffer // nil: missing
}

// Add takes a piece. With the last one it returns the whole datagram, and what
// came with the first piece.
func (p *Pieces[H]) Add(session uint32, id uint16, total, piece uint8, header H, data *buf.Buffer) (whole *buf.Buffer, first H) {
	if piece >= total {
		data.Release()
		return
	}
	p.access.Lock()
	defer p.access.Unlock()
	if p.datagrams == nil {
		p.datagrams = new([places]incomplete[H])
	}
	// Those of a session have consecutive ids.
	d := &p.datagrams[(session*31+uint32(id))%places]
	if d.missing == 0 || d.session != session || d.id != id || len(d.pieces) != int(total) {
		d.clear()
		d.session, d.id, d.missing = session, id, total
		if cap(d.pieces) < int(total) {
			d.pieces = make([]*buf.Buffer, total)
		}
		d.pieces = d.pieces[:total]
	} else if d.pieces[piece] != nil {
		data.Release()
		return
	}
	d.pieces[piece] = data
	d.missing--
	d.size += data.Len()
	if piece == 0 {
		d.header = header
	}
	if d.size > math.MaxUint16 { // more than a datagram can have
		d.clear()
		return
	}
	if d.missing > 0 {
		return
	}
	whole, first = buf.NewSize(d.size), d.header
	for _, data := range d.pieces {
		_, _ = whole.Write(data.Bytes())
	}
	d.clear()
	return
}

func (d *incomplete[H]) clear() {
	for i, data := range d.pieces {
		data.Release()
		d.pieces[i] = nil
	}
	*d = incomplete[H]{pieces: d.pieces[:0]}
}
