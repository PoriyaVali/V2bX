package tuic

import (
	"bytes"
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
	sessionID     uint16
	packetID      uint16
	fragmentTotal uint8
	fragmentID    uint8
	destination   M.Socksaddr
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

var (
	_ N.NetPacketConn    = (*udpPacketConn)(nil)
	_ N.PacketReadWaiter = (*udpPacketConn)(nil)
)

type udpPacketConn struct {
	ctx             context.Context
	cancel          common.ContextCancelCauseFunc
	sessionID       uint16
	quicConn        *quic.Conn
	data            chan *udpMessage
	udpStream       bool
	path            *datagram.Path
	packetId        atomic.Uint32
	closeOnce       sync.Once
	isServer        bool
	onDestroy       func()
	readWaitOptions N.ReadWaitOptions
	readDeadline    pipe.Deadline
	batch           *datagram.Batch
}

func newUDPPacketConn(ctx context.Context, quicConn *quic.Conn, path *datagram.Path, udpStream bool, isServer bool, onDestroy func()) *udpPacketConn {
	ctx, cancel := common.ContextWithCancelCause(ctx)
	return &udpPacketConn{
		ctx:          ctx,
		cancel:       cancel,
		quicConn:     quicConn,
		data:         make(chan *udpMessage, 64),
		udpStream:    udpStream,
		isServer:     isServer,
		onDestroy:    onDestroy,
		path:         path,
		readDeadline: pipe.MakeDeadline(),
	}
}

func (c *udpPacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	select {
	case p := <-c.data:
		_, err = buffer.Write(p.data.Bytes())
		destination = p.destination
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
	c.batch.Add(message.data, message.destination)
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
		if pkt.destination.IsFqdn() {
			addr = pkt.destination
		} else {
			addr = pkt.destination.UDPAddr()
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
	if !destination.IsValid() || len(destination.Fqdn) > math.MaxUint8 {
		return E.New("invalid destination address")
	}
	packetID := uint16(c.packetId.Add(1) % math.MaxUint16)
	if c.udpStream {
		return c.writeStream(packetID, data, destination)
	}
	return c.path.Send(data, func(message []byte, total, piece uint8, length int) []byte {
		if piece > 0 { // only the first piece has the address
			return c.appendHeader(message, packetID, total, piece, length, M.Socksaddr{})
		}
		return c.appendHeader(message, packetID, total, piece, length, destination)
	})
}

func (c *udpPacketConn) appendHeader(message []byte, packetID uint16, total, piece uint8, length int, destination M.Socksaddr) []byte {
	message = append(message, Version, CommandPacket)
	message = binary.BigEndian.AppendUint16(message, c.sessionID)
	message = binary.BigEndian.AppendUint16(message, packetID)
	message = append(message, total, piece)
	message = binary.BigEndian.AppendUint16(message, uint16(length))
	switch {
	case !destination.IsValid():
		return append(message, addressNone)
	case destination.IsFqdn():
		message = append(message, addressFqdn, uint8(len(destination.Fqdn)))
		message = append(message, destination.Fqdn...)
	case destination.IsIPv4():
		address := destination.Addr.Unmap().As4()
		message = append(append(message, addressIPv4), address[:]...)
	default:
		address := destination.Addr.As16()
		message = append(append(message, addressIPv6), address[:]...)
	}
	return binary.BigEndian.AppendUint16(message, destination.Port)
}

func (c *udpPacketConn) writeStream(packetID uint16, data []byte, destination M.Socksaddr) error {
	stream, err := c.quicConn.OpenUniStream()
	if err != nil {
		return err
	}
	stopWatch := context.AfterFunc(c.ctx, func() {
		_ = stream.SetWriteDeadline(time.Now())
	})
	buffer := buf.NewSize(10 + M.MaxSocksaddrLength + len(data))
	message := c.appendHeader(buffer.FreeBytes()[:0], packetID, 1, 0, len(data), destination)
	_, err = stream.Write(append(message, data...))
	buffer.Release()
	stream.Close()
	stopWatch()
	return err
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
	if !c.isServer {
		buffer := buf.NewSize(4)
		defer buffer.Release()
		buffer.WriteByte(Version)
		buffer.WriteByte(CommandDissociate)
		binary.Write(buffer, binary.BigEndian, c.sessionID)
		sendStream, openErr := c.quicConn.OpenUniStream()
		if openErr != nil {
			return
		}
		defer sendStream.Close()
		sendStream.Write(buffer.Bytes())
	}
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

// udpPieces are the datagrams of a connection that miss pieces.
type udpPieces struct {
	datagram.Pieces[M.Socksaddr]
}

// join returns the message with its whole datagram, or nil while pieces of it
// are missing.
func (p *udpPieces) join(message *udpMessage) *udpMessage {
	if message.fragmentTotal <= 1 {
		return message
	}
	data, destination := p.Add(uint32(message.sessionID), message.packetID, message.fragmentTotal, message.fragmentID, message.destination, message.data)
	if data == nil {
		message.release()
		return nil
	}
	message.data, message.destination = data, destination
	return message
}

func readUDPMessage(message *udpMessage, reader io.Reader) error {
	err := binary.Read(reader, binary.BigEndian, &message.sessionID)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.packetID)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.fragmentTotal)
	if err != nil {
		return err
	}
	err = binary.Read(reader, binary.BigEndian, &message.fragmentID)
	if err != nil {
		return err
	}
	var dataLength uint16
	err = binary.Read(reader, binary.BigEndian, &dataLength)
	if err != nil {
		return err
	}
	message.destination, err = AddressSerializer.ReadAddrPort(reader)
	if err != nil {
		return err
	}
	message.data = buf.NewSize(int(dataLength))
	_, err = message.data.ReadFullFrom(reader, message.data.FreeLen())
	if err != nil {
		return err
	}
	return nil
}

func decodeUDPMessage(message *udpMessage, data []byte) error {
	if len(data) < 8 {
		return io.ErrUnexpectedEOF
	}
	message.sessionID = binary.BigEndian.Uint16(data)
	message.packetID = binary.BigEndian.Uint16(data[2:])
	message.fragmentTotal = data[4]
	message.fragmentID = data[5]
	length := int(binary.BigEndian.Uint16(data[6:]))
	reader := bytes.NewReader(data[8:])
	var err error
	message.destination, err = AddressSerializer.ReadAddrPort(reader)
	if err != nil {
		return err
	}
	if reader.Len() != length {
		return io.ErrUnexpectedEOF
	}
	message.data = buf.As(data[len(data)-length:])
	return nil
}
