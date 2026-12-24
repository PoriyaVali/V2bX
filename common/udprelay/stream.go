package udprelay

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Framing is how a protocol carries datagrams in a stream: each behind the
// address it goes to or comes from and its length.
type Framing struct {
	// What an address begins with, which says of what kind it is.
	IPv4, IPv6, Name byte
	// If valid, there are no addresses: all datagrams go to or come from this.
	Peer M.Socksaddr
	// What follows the length.
	End string
}

// Framings tell the framing of a protocol's connection and the stream it is
// in, or nil. Whoever knows a protocol adds to them.
var Framings []func(conn any) (stream net.Conn, framing *Framing)

func framingOf(conn any) (net.Conn, *Framing) {
	for _, find := range Framings {
		if stream, framing := find(conn); framing != nil {
			return stream, framing
		}
	}
	return nil, nil
}

// parse returns the size of the header b begins with, or 0 if there is not all
// of it yet, and what it says.
func (f *Framing) parse(b []byte) (header int, address M.Socksaddr, length int, err error) {
	host := 0
	if !f.Peer.IsValid() {
		switch b[0] {
		case f.IPv4:
			host = 1 + 4
		case f.IPv6:
			host = 1 + 16
		case f.Name:
			if len(b) < 2 {
				return
			}
			host = 2 + int(b[1])
		default:
			err = fmt.Errorf("unknown kind of address: %d", b[0])
			return
		}
		header = host + 2
	}
	at := header
	header += 2 + len(f.End)
	if len(b) < header {
		return 0, M.Socksaddr{}, 0, nil
	}
	length = int(binary.BigEndian.Uint16(b[at:]))
	if host == 0 {
		return header, f.Peer, length, nil
	}
	port := binary.BigEndian.Uint16(b[host:])
	if b[0] == f.Name {
		address = M.ParseSocksaddrHostPort(string(b[2:host]), port)
	} else {
		addr, _ := netip.AddrFromSlice(b[1:host])
		address = M.Socksaddr{Addr: addr, Port: port}
	}
	return
}

func (f *Framing) headerSize(address M.Socksaddr) int {
	size := 2 + len(f.End)
	switch {
	case f.Peer.IsValid():
	case address.Addr.Unmap().Is4():
		size += 1 + 4 + 2
	case address.IsIPv6():
		size += 1 + 16 + 2
	default:
		size += 2 + len(address.Fqdn) + 2
	}
	return size
}

func (f *Framing) appendHeader(b []byte, address M.Socksaddr, length int) []byte {
	if !f.Peer.IsValid() {
		switch {
		case address.Addr.Unmap().Is4():
			ip := address.Addr.As4()
			b = append(append(b, f.IPv4), ip[:]...)
		case address.IsIPv6():
			ip := address.Addr.As16()
			b = append(append(b, f.IPv6), ip[:]...)
		default:
			b = append(append(b, f.Name, byte(len(address.Fqdn))), address.Fqdn...)
		}
		b = binary.BigEndian.AppendUint16(b, address.Port)
	}
	return append(binary.BigEndian.AppendUint16(b, uint16(length)), f.End...)
}

const (
	quietRead  = 128 // the acknowledgements of a download fit
	streamRead = 2 << 10
	largeRead  = 16 << 10 // a TLS record
	// The most that is put together for one write: two TLS records.
	streamWrite = 32 << 10
)

// streamReader returns the datagrams that came with one read of a stream.
type streamReader struct {
	conn      net.Conn
	framing   *Framing
	size      int    // of the buffer of the next read, 0: quiet is enough
	buffer    []byte // of the pool, or nil
	rest      []byte // what was read and not returned yet, of buffer or quiet
	datagrams [][]byte
	addresses []M.Socksaddr
	quiet     [quietRead]byte // what a session without traffic waits with
}

func (r *streamReader) ReadDatagrams() ([][]byte, []M.Socksaddr, error) {
	r.datagrams, r.addresses = r.datagrams[:0], r.addresses[:0]
	for {
		need := 0
		for len(r.rest) > 0 {
			header, address, length, err := r.framing.parse(r.rest)
			if err != nil {
				return nil, nil, err
			}
			if need = header + length; header == 0 || need > len(r.rest) {
				break
			}
			r.datagrams, r.addresses = append(r.datagrams, r.rest[header:need:need]), append(r.addresses, address)
			r.rest = r.rest[need:]
		}
		if len(r.datagrams) > 0 {
			return r.datagrams, r.addresses, nil
		}
		if err := r.read(need); err != nil {
			r.release()
			return nil, nil, err
		}
	}
}

// read adds to the rest, in a buffer with room for need bytes in all.
func (r *streamReader) read(need int) error {
	had := len(r.rest)
	if size := max(need, r.size, had+1); had == 0 && r.size == 0 {
		r.release()
		r.rest = r.quiet[:]
	} else if size <= cap(r.buffer) {
		copy(r.buffer, r.rest)
		r.rest = r.buffer
	} else {
		size = max(size, streamRead)
		next := buf.Get(size)
		if next == nil { // more than the pool has
			next = make([]byte, size)
		}
		next = next[:cap(next)]
		copy(next, r.rest)
		r.release()
		r.buffer, r.rest = next, next
	}
	n, err := r.conn.Read(r.rest[had:])
	r.rest = r.rest[:had+n]
	switch total := had + n; {
	case total < quietRead:
		r.size = 0
	case total < streamRead:
		r.size = streamRead
	default:
		r.size = largeRead
	}
	if n > 0 || err == nil {
		return nil
	}
	if had > 0 && err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (r *streamReader) release() {
	if r.buffer != nil {
		_ = buf.Put(r.buffer) // refuses what is not of the pool
		r.buffer = nil
	}
}

// streamWriter puts datagrams together for one write to a stream, as many as
// there are.
type streamWriter struct {
	conn        N.ExtendedWriter
	framing     *Framing
	front, rear int // what the stream puts around a write
}

func newStreamWriter(conn net.Conn, framing *Framing) *streamWriter {
	w := &streamWriter{conn: bufio.NewExtendedWriter(conn), framing: framing}
	w.front, w.rear = N.CalculateFrontHeadroom(w.conn), N.CalculateRearHeadroom(w.conn)
	return w
}

func (w *streamWriter) WriteDatagrams(datagrams [][]byte, addresses []M.Socksaddr) error {
	for len(datagrams) > 0 {
		size, count := w.front+w.rear, 0
		for count < len(datagrams) {
			more := w.framing.headerSize(addresses[count]) + len(datagrams[count])
			if count > 0 && size+more > streamWrite {
				break
			}
			size, count = size+more, count+1
		}
		buffer := buf.NewSize(size)
		buffer.Resize(w.front, 0)
		b := buffer.FreeBytes()[:0]
		for i, datagram := range datagrams[:count] {
			b = append(w.framing.appendHeader(b, addresses[i], len(datagram)), datagram...)
		}
		buffer.Truncate(len(b))
		if err := w.conn.WriteBuffer(buffer); err != nil {
			return err
		}
		datagrams, addresses = datagrams[count:], addresses[count:]
	}
	return nil
}
