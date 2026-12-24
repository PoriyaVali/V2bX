package hysteria2

import (
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/quicvarint"
	"github.com/sagernet/sing-quic/hysteria2/internal/protocol"
	"github.com/sagernet/sing-quic/internal/datagram"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

var udpMessagePool = sync.Pool{
	New: func() interface{} {
		return new(udpMessage)
	},
}

func allocMessage() *udpMessage {
	message := udpMessagePool.Get().(*udpMessage)
	message.referenced = true
	return message
}

type udpMessage struct {
	sessionID     uint32
	packetID      uint16
	fragmentID    uint8
	fragmentTotal uint8
	destination   string
	data          *buf.Buffer
	referenced    bool
}

func (m *udpMessage) release() {
	if !m.referenced {
		return
	}
	*m = udpMessage{}
	udpMessagePool.Put(m)
}

func (m *udpMessage) releaseMessage() {
	m.data.Release()
	m.release()
}

type udpPacketConn struct {
	ctx             context.Context
	cancel          common.ContextCancelCauseFunc
	sessionID       uint32
	quicConn        *quic.Conn
	data            chan *udpMessage
	path            *datagram.Path
	packetId        atomic.Uint32
	closeOnce       sync.Once
	onDestroy       func()
	readWaitOptions N.ReadWaitOptions
	readDeadline    pipe.Deadline
	batch           *datagram.Batch
	lastName        string // of last, the destination of the datagram read last
	last            M.Socksaddr
}

func newUDPPacketConn(ctx context.Context, quicConn *quic.Conn, path *datagram.Path, onDestroy func()) *udpPacketConn {
	ctx, cancel := common.ContextWithCancelCause(ctx)
	return &udpPacketConn{
		ctx:          ctx,
		cancel:       cancel,
		quicConn:     quicConn,
		data:         make(chan *udpMessage, 64),
		path:         path,
		onDestroy:    onDestroy,
		readDeadline: pipe.MakeDeadline(),
	}
}

func (c *udpPacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	select {
	case p := <-c.data:
		_, err = buffer.Write(p.data.Bytes())
		destination = M.ParseSocksaddr(p.destination).Unwrap()
		p.releaseMessage()
		return
	case <-c.ctx.Done():
		return M.Socksaddr{}, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

// ReadDatagrams waits for datagrams and returns all that have come. They are
// the caller's until it reads again.
func (c *udpPacketConn) ReadDatagrams() (datagrams [][]byte, destinations []M.Socksaddr, err error) {
	c.batch.Release()
	c.batch = nil
	select {
	case message := <-c.data:
		c.batch = datagram.NewBatch()
		c.take(message)
	case <-c.ctx.Done():
		return nil, nil, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return nil, nil, os.ErrDeadlineExceeded
	}
	for range len(c.data) {
		c.take(<-c.data)
	}
	return c.batch.Datagrams, c.batch.Destinations, nil
}

func (c *udpPacketConn) take(message *udpMessage) {
	if message.destination != c.lastName {
		c.lastName, c.last = message.destination, M.ParseSocksaddr(message.destination).Unwrap()
	}
	c.batch.Add(message.data, c.last)
	message.release()
}

// WriteDatagrams sends datagrams, and keeps nothing of them. One the protocol
// has no room for is lost, as on any path.
func (c *udpPacketConn) WriteDatagrams(datagrams [][]byte, sources []M.Socksaddr) error {
	var source M.Socksaddr
	var name string
	for i, data := range datagrams {
		if name == "" || sources[i] != source {
			source, name = sources[i], sources[i].String()
		}
		err := c.writeDatagram(data, name)
		if err != nil && len(data) <= protocol.MaxUDPSize {
			return err
		}
	}
	return nil
}

func (c *udpPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	select {
	case pkt := <-c.data:
		n = copy(p, pkt.data.Bytes())
		destination := M.ParseSocksaddr(pkt.destination).Unwrap()
		if destination.IsFqdn() {
			addr = destination
		} else {
			addr = destination.UDPAddr()
		}
		pkt.releaseMessage()
		return n, addr, nil
	case <-c.ctx.Done():
		return 0, nil, io.ErrClosedPipe
	case <-c.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *udpPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	return c.writeDatagram(buffer.Bytes(), destination.String())
}

func (c *udpPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	err = c.writeDatagram(p, addr.String())
	if err != nil {
		return
	}
	return len(p), nil
}

func (c *udpPacketConn) writeDatagram(data []byte, destination string) error {
	select {
	case <-c.ctx.Done():
		return net.ErrClosed
	default:
	}
	if len(data) > protocol.MaxUDPSize {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: protocol.MaxUDPSize}
	}
	packetID := uint16(c.packetId.Add(1) % math.MaxUint16)
	return c.path.Send(data, func(message []byte, total, piece uint8, _ int) []byte {
		message = binary.BigEndian.AppendUint32(message, c.sessionID)
		message = binary.BigEndian.AppendUint16(message, packetID)
		message = append(message, piece, total)
		message = quicvarint.Append(message, uint64(len(destination)))
		return append(message, destination...)
	})
}

func (c *udpPacketConn) inputPacket(message *udpMessage) {
	select {
	case c.data <- message:
	default:
		message.releaseMessage()
	}
}

func (c *udpPacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeWithError(os.ErrClosed)
		c.onDestroy()
	})
	return nil
}

func (c *udpPacketConn) closeWithError(err error) {
	c.cancel(err)
}

func (c *udpPacketConn) LocalAddr() net.Addr {
	return c.quicConn.LocalAddr()
}

func (c *udpPacketConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *udpPacketConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *udpPacketConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *udpPacketConn) ReaderMTU() int {
	return protocol.MaxUDPSize
}

func (c *udpPacketConn) WriterMTU() int {
	return protocol.MaxUDPSize
}

// udpPieces are the datagrams of a connection that miss pieces.
type udpPieces struct {
	datagram.Pieces[string]
}

// join returns the message with its whole datagram, or nil while pieces of it
// are missing.
func (p *udpPieces) join(message *udpMessage) *udpMessage {
	if message.fragmentTotal <= 1 {
		return message
	}
	data, destination := p.Add(message.sessionID, message.packetID, message.fragmentTotal, message.fragmentID, message.destination, message.data)
	if data == nil {
		message.release()
		return nil
	}
	message.data, message.destination = data, destination
	return message
}

func decodeUDPMessage(message *udpMessage, data []byte) error {
	if len(data) < 8 {
		return io.ErrUnexpectedEOF
	}
	message.sessionID = binary.BigEndian.Uint32(data)
	message.packetID = binary.BigEndian.Uint16(data[4:])
	message.fragmentID = data[6]
	message.fragmentTotal = data[7]
	data = data[8:]
	length, n, err := quicvarint.Parse(data)
	if err != nil {
		return err
	}
	if length > protocol.MaxAddressLength {
		return E.New("invalid address length")
	}
	data = data[n:]
	if len(data) < int(length) {
		return io.ErrUnexpectedEOF
	}
	message.destination = string(data[:length])
	message.data = buf.As(data[length:])
	return nil
}
