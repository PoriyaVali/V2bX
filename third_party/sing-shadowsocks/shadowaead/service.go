package shadowaead

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/internal/udpnat"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/rw"
)

var ErrBadHeader = E.New("bad header")

var _ shadowsocks.Service = (*Service)(nil)

type Service struct {
	*Method
	password string
	handler  shadowsocks.Handler
	udpNat   *udpnat.Service[netip.AddrPort]
}

func NewService(method string, key []byte, password string, udpTimeout int64, handler shadowsocks.Handler) (*Service, error) {
	m, err := New(method, key, password)
	if err != nil {
		return nil, err
	}
	s := &Service{
		Method:  m,
		handler: handler,
		udpNat:  udpnat.New[netip.AddrPort](handler),
	}
	return s, nil
}

func (s *Service) Name() string {
	return s.name
}

func (s *Service) Password() string {
	return s.password
}

func (s *Service) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	err := s.newConnection(ctx, conn, metadata)
	if err != nil {
		err = &shadowsocks.ServerConnError{Conn: conn, Source: metadata.Source, Cause: err}
	}
	return err
}

func (s *Service) newConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	header := buf.NewSize(s.keySaltLength + PacketLengthBufferSize + Overhead)
	defer header.Release()

	_, err := header.ReadFullFrom(conn, header.FreeLen())
	if err != nil {
		return E.Cause(err, "read header")
	} else if !header.IsFull() {
		return ErrBadHeader
	}

	serverConn, destination, err := s.accept(conn, header.Bytes())
	if err != nil {
		return err
	}

	metadata.Protocol = "shadowsocks"
	metadata.Destination = destination

	return s.handler.NewConnection(ctx, serverConn, metadata)
}

// accept goes on with a connection of this user behind its salt and first
// length, up to where it wants to go.
func (m *Method) accept(conn net.Conn, start []byte) (*serverConn, M.Socksaddr, error) {
	readCipher, err := m.aead(start[:m.keySaltLength])
	if err != nil {
		return nil, M.Socksaddr{}, err
	}
	reader := NewReader(conn, readCipher, MaxPacketSize)
	err = reader.ReadWithLengthChunk(start[m.keySaltLength:])
	if err != nil {
		return nil, M.Socksaddr{}, err
	}
	destination, err := M.SocksaddrSerializer.ReadAddrPort(reader)
	if err != nil {
		return nil, M.Socksaddr{}, err
	}
	return &serverConn{Method: m, Conn: conn, reader: reader}, destination, nil
}

func (s *Service) NewError(ctx context.Context, err error) {
	s.handler.NewError(ctx, err)
}

type serverConn struct {
	*Method
	net.Conn
	access sync.Mutex
	reader *Reader
	writer *Writer
}

func (c *serverConn) writeResponse(payload []byte) (n int, err error) {
	writer, err := c.startWriting(c.Conn, payload)
	if err != nil {
		return
	}
	c.writer = writer
	return len(payload), nil
}

func (c *serverConn) Read(b []byte) (n int, err error) {
	return c.reader.Read(b)
}

func (c *serverConn) Write(p []byte) (n int, err error) {
	if c.writer != nil {
		return c.writer.Write(p)
	}
	c.access.Lock()
	if c.writer != nil {
		c.access.Unlock()
		return c.writer.Write(p)
	}
	defer c.access.Unlock()
	return c.writeResponse(p)
}

func (c *serverConn) WriteTo(w io.Writer) (n int64, err error) {
	return c.reader.WriteTo(w)
}

func (c *serverConn) NeedAdditionalReadDeadline() bool {
	return true
}

func (c *serverConn) Upstream() any {
	return c.Conn
}

func (c *serverConn) ReaderMTU() int {
	return MaxPacketSize
}

func (c *Service) WriteIsThreadUnsafe() {
}

func (s *Service) NewPacket(ctx context.Context, conn N.PacketConn, buffer *buf.Buffer, metadata M.Metadata) error {
	err := s.newPacket(ctx, conn, buffer, metadata)
	if err != nil {
		err = &shadowsocks.ServerPacketError{Source: metadata.Source, Cause: err}
	}
	return err
}

func (s *Service) newPacket(ctx context.Context, conn N.PacketConn, buffer *buf.Buffer, metadata M.Metadata) error {
	if buffer.Len() < s.keySaltLength {
		return io.ErrShortBuffer
	}
	readCipher, err := s.aead(buffer.To(s.keySaltLength))
	if err != nil {
		return err
	}
	packet, err := readCipher.Open(buffer.Index(s.keySaltLength), rw.ZeroBytes[:readCipher.NonceSize()], buffer.From(s.keySaltLength), nil)
	if err != nil {
		return err
	}
	buffer.Advance(s.keySaltLength)
	buffer.Truncate(len(packet))

	destination, err := M.SocksaddrSerializer.ReadAddrPort(buffer)
	if err != nil {
		return err
	}

	metadata.Protocol = "shadowsocks"
	metadata.Destination = destination
	s.udpNat.NewPacket(metadata.Source.AddrPort(), buffer, metadata, func(natConn *udpnat.Conn) (context.Context, N.PacketWriter) {
		return ctx, &serverPacketWriter{s.Method, conn, natConn}
	})
	return nil
}

type serverPacketWriter struct {
	*Method
	source N.PacketConn
	nat    *udpnat.Conn
}

func (w *serverPacketWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	header, _, trailer := w.Layout(buffer.Len(), destination)
	buffer.ExtendHeader(header)
	buffer.Extend(trailer)
	err := w.Seal(buffer.Bytes(), header, 0, destination)
	if err != nil {
		buffer.Release()
		return err
	}
	return w.source.WritePacket(buffer, w.nat.Client())
}

func (w *serverPacketWriter) WriteDatagrams(datagrams [][]byte, sources []M.Socksaddr) error {
	return udpnat.WriteSealed(w, w.source, w.nat.Client(), datagrams, sources)
}

// Layout implements udpnat.Sealer: a salt, and the source, which is encrypted
// with the datagram.
func (w *serverPacketWriter) Layout(length int, source M.Socksaddr) (header, padding, trailer int) {
	return w.keySaltLength + M.SocksaddrSerializer.AddrPortLen(source), 0, Overhead
}

func (w *serverPacketWriter) Seal(packet []byte, header, padding int, source M.Socksaddr) error {
	salt := packet[:w.keySaltLength]
	common.Must1(io.ReadFull(rand.Reader, salt))
	err := M.SocksaddrSerializer.WriteAddrPort(buf.With(packet[w.keySaltLength:header]), source)
	if err != nil {
		return err
	}
	writeCipher, err := w.aead(salt)
	if err != nil {
		return err
	}
	plain := packet[w.keySaltLength : len(packet)-Overhead]
	writeCipher.Seal(plain[:0], rw.ZeroBytes[:writeCipher.NonceSize()], plain, nil)
	return nil
}

func (w *serverPacketWriter) FrontHeadroom() int {
	return w.keySaltLength + M.MaxSocksaddrLength
}

func (w *serverPacketWriter) RearHeadroom() int {
	return Overhead
}

func (w *serverPacketWriter) WriterMTU() int {
	return MaxPacketSize
}

func (w *serverPacketWriter) Upstream() any {
	return w.source
}

func (w *serverPacketWriter) ReaderMTU() int {
	return MaxPacketSize
}

func (w *serverPacketWriter) WriteIsThreadUnsafe() {
}
