package hysteria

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
	host          string
	port          uint16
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
		destination = M.ParseSocksaddrHostPort(p.host, p.port).Unwrap()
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
	c.batch.Add(message.data, M.ParseSocksaddrHostPort(message.host, message.port).Unwrap())
	message.release()
}

// WriteDatagrams sends datagrams, and keeps nothing of them.
func (c *udpPacketConn) WriteDatagrams(datagrams [][]byte, sources []M.Socksaddr) error {
	for i, data := range datagrams {
		if err := c.writeDatagram(data, sources[i]); err != nil {
			return err
		}
	}
	return nil
}

func (c *udpPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	select {
	case pkt := <-c.data:
		n = copy(p, pkt.data.Bytes())
		destination := M.ParseSocksaddrHostPort(pkt.host, pkt.port).Unwrap()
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
	return c.writeDatagram(buffer.Bytes(), destination)
}

func (c *udpPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	err = c.writeDatagram(p, M.SocksaddrFromNet(addr))
	if err != nil {
		return
	}
	return len(p), nil
}

func (c *udpPacketConn) writeDatagram(data []byte, destination M.Socksaddr) error {
	select {
	case <-c.ctx.Done():
		return net.ErrClosed
	default:
	}
	if len(data) > math.MaxUint16 {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: math.MaxUint16}
	}
	packetID := uint16(c.packetId.Add(1) % math.MaxUint16)
	host := destination.AddrString()
	return c.path.Send(data, func(message []byte, total, piece uint8, length int) []byte {
		message = binary.BigEndian.AppendUint32(message, c.sessionID)
		message = binary.BigEndian.AppendUint16(message, uint16(len(host)))
		message = append(message, host...)
		message = binary.BigEndian.AppendUint16(message, destination.Port)
		message = binary.BigEndian.AppendUint16(message, packetID)
		message = append(message, piece, total)
		return binary.BigEndian.AppendUint16(message, uint16(length))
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
	c.closeWithError(os.ErrClosed)
	return nil
}

func (c *udpPacketConn) closeWithError(err error) {
	c.closeOnce.Do(func() {
		c.cancel(err)
		c.onDestroy()
	})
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

type udpDestination struct {
	host string
	port uint16
}

// udpPieces are the datagrams of a connection that miss pieces.
type udpPieces struct {
	datagram.Pieces[udpDestination]
}

// join returns the message with its whole datagram, or nil while pieces of it
// are missing.
func (p *udpPieces) join(message *udpMessage) *udpMessage {
	if message.fragmentTotal <= 1 {
		return message
	}
	data, destination := p.Add(message.sessionID, message.packetID, message.fragmentTotal, message.fragmentID, udpDestination{message.host, message.port}, message.data)
	if data == nil {
		message.release()
		return nil
	}
	message.data, message.host, message.port = data, destination.host, destination.port
	return message
}

func decodeUDPMessage(message *udpMessage, data []byte) error {
	if len(data) < 6 {
		return io.ErrUnexpectedEOF
	}
	message.sessionID = binary.BigEndian.Uint32(data)
	length := int(binary.BigEndian.Uint16(data[4:]))
	data = data[6:]
	if len(data) < length+8 {
		return io.ErrUnexpectedEOF
	}
	message.host = string(data[:length])
	data = data[length:]
	message.port = binary.BigEndian.Uint16(data)
	message.packetID = binary.BigEndian.Uint16(data[2:])
	message.fragmentID = data[4]
	message.fragmentTotal = data[5]
	if len(data)-8 != int(binary.BigEndian.Uint16(data[6:])) {
		return E.New("invalid data length")
	}
	message.data = buf.As(data[8:])
	return nil
}
