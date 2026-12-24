// Package udprelay carries the datagrams of UDP sessions between a client and
// the socket opened for it, as many at a time as there are.
//
// Most UDP is QUIC, which sends its datagrams in bursts. One by one, each of
// them takes a system call and a wakeup on the socket, and a TLS record and
// another system call towards the client: a gigabyte cost ten to twenty times
// the CPU it costs over TCP.
package udprelay

import (
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/canceler"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Reader is a packet connection that gives all datagrams it has at once.
type Reader interface {
	// ReadDatagrams waits for datagrams and returns those that have come, with
	// the address of each. All of it is the caller's until it reads again.
	ReadDatagrams() (datagrams [][]byte, addresses []M.Socksaddr, err error)
}

// Writer is a packet connection that takes several datagrams at once.
type Writer interface {
	// WriteDatagrams sends datagrams, and keeps nothing of them.
	WriteDatagrams(datagrams [][]byte, addresses []M.Socksaddr) error
}

// NewReader is conn, or what reads for it, if that is a Reader. Otherwise it
// reads one datagram at a time, or those that come together in a stream.
func NewReader(conn N.PacketReader) Reader {
	conn = untimed(N.UnwrapPacketReader(conn))
	if reader, ok := conn.(Reader); ok {
		return reader
	}
	if stream, framing := framingOf(conn); framing != nil {
		return &streamReader{conn: stream, framing: framing}
	}
	r := &singleReader{conn: conn}
	if waiter, ok := bufio.CreatePacketReadWaiter(conn); ok {
		// What it needs a copy for is headroom, and there is none.
		waiter.InitializeReadWaiter(N.ReadWaitOptions{})
		r.waiter = waiter
	}
	return r
}

// untimed is conn without sing's timeout around it, which sets a timer for
// each datagram: a Relay looks after that itself.
func untimed(conn N.PacketReader) N.PacketReader {
	timed, ok := conn.(*canceler.TimeoutPacketConn)
	if !ok {
		return conn
	}
	_ = timed.SetReadDeadline(time.Time{}) // that of its last read
	return N.UnwrapPacketReader(timed.PacketConn)
}

type singleReader struct {
	conn    N.PacketReader
	waiter  N.PacketReadWaiter // has a buffer only once there is a datagram
	buffer  *buf.Buffer
	one     [1][]byte
	address [1]M.Socksaddr
}

func (r *singleReader) ReadDatagrams() (datagrams [][]byte, addresses []M.Socksaddr, err error) {
	if r.waiter != nil {
		r.buffer.Release()
		r.buffer, r.address[0], err = r.waiter.WaitReadPacket()
	} else {
		if r.buffer == nil {
			r.buffer = buf.NewPacket()
		}
		r.buffer.Reset()
		r.address[0], err = r.conn.ReadPacket(r.buffer)
	}
	if err != nil {
		r.buffer.Release()
		r.buffer = nil
		return nil, nil, err
	}
	r.one[0] = r.buffer.Bytes()
	return r.one[:], r.address[:], nil
}

// NewWriter is conn, or what writes for it, if that is a Writer. Otherwise it
// writes one datagram at a time, or puts them together for a stream.
func NewWriter(conn N.PacketWriter) Writer {
	conn = N.UnwrapPacketWriter(conn)
	if timed, ok := conn.(*canceler.TimeoutPacketConn); ok {
		conn = timed.PacketConn
	}
	if writer, ok := conn.(Writer); ok {
		return writer
	}
	if stream, framing := framingOf(conn); framing != nil {
		return newStreamWriter(stream, framing)
	}
	return &singleWriter{conn: conn, front: N.CalculateFrontHeadroom(conn), rear: N.CalculateRearHeadroom(conn)}
}

type singleWriter struct {
	conn        N.PacketWriter
	front, rear int
}

func (w *singleWriter) WriteDatagrams(datagrams [][]byte, addresses []M.Socksaddr) error {
	for i, datagram := range datagrams {
		buffer := buf.NewSize(w.front + len(datagram) + w.rear)
		buffer.Resize(w.front, 0)
		buffer.Write(datagram)
		if err := w.conn.WritePacket(buffer, addresses[i]); err != nil {
			return err
		}
	}
	return nil
}

// Size is the sum of the lengths of datagrams.
func Size(datagrams [][]byte) (size int64) {
	for _, datagram := range datagrams {
		size += int64(len(datagram))
	}
	return size
}
