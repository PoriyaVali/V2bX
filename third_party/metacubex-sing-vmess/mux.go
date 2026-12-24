package vmess

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/bufio"
	E "github.com/metacubex/sing/common/exceptions"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

// The server side of mux.cool: one connection carries the frames of many
// streams. Few apps' TCP comes this way, but all UDP of a VLESS or VMess
// client does (XUDP: a connection of one stream), so most frames are one
// datagram.

const (
	// muxMaxMetadata is the longest metadata of a frame, as in Xray.
	muxMaxMetadata = 512
	// muxMaxWrite is the most that is put together for one write to the
	// connection: two TLS records.
	muxMaxWrite = 32 << 10
	// muxMaxEnds is how many ends of streams may wait for a client to read
	// them. One with more to read reads nothing.
	muxMaxEnds = 4096

	// What stands in front of a piece of a stream's data, and at least in front
	// of a datagram.
	muxDataHeader     = 8
	muxDatagramHeader = 9
)

// muxIdleTimeout is how long a connection without a stream stays, as on Xray's
// servers.
var muxIdleTimeout = time.Minute

var (
	errMuxStreamEnded = E.Cause(net.ErrClosed, "the client ended the stream")
	errMuxEnded       = E.Cause(net.ErrClosed, "mux connection closed")
)

// serveMux gives each stream of a connection to handle, in a goroutine of its
// own, until the connection ends.
func serveMux(ctx context.Context, conn net.Conn, handle func(ctx context.Context, stream *serverStream)) error {
	ctx, cancel := context.WithCancelCause(ctx)
	session := &serverSession{
		ctx:     ctx,
		conn:    conn,
		handle:  handle,
		reader:  muxReader{conn: conn},
		streams: make(map[uint16]*serverStream),
		writer:  bufio.NewExtendedWriter(conn),
	}
	// Before anything is written: what goes in front of the first write only is
	// counted in for the others as well.
	session.front = N.CalculateFrontHeadroom(session.writer)
	session.rear = N.CalculateRearHeadroom(session.writer)
	session.idle = time.AfterFunc(muxIdleTimeout, session.endIdle)
	stop := context.AfterFunc(ctx, func() {
		session.end()
		conn.Close()
	})
	err := session.recvLoop()
	// Whoever called closes the connection.
	stop()
	cancel(err)
	session.end()
	return E.Cause(err, "mux connection closed")
}

type serverSession struct {
	ctx    context.Context
	conn   net.Conn
	handle func(ctx context.Context, stream *serverStream)
	reader muxReader // of recvLoop alone

	streamAccess sync.Mutex
	streams      map[uint16]*serverStream
	ended        recentStreams // those this side has ended last
	ends         []uint16      // what the client is still to be told of them
	telling      bool          // tellEnds runs
	closed       bool
	idle         *time.Timer

	front, rear int // what the connection puts around a write
	writeAccess sync.Mutex
	writer      N.ExtendedWriter
	writeErr    error
}

func (c *serverSession) recvLoop() error {
	defer c.reader.release()
	for {
		if err := c.recv(); err != nil {
			return err
		}
	}
}

// end ends all streams.
func (c *serverSession) end() {
	c.streamAccess.Lock()
	streams := c.streams
	c.streams, c.closed = nil, true
	c.idle.Stop()
	c.streamAccess.Unlock()
	for _, stream := range streams {
		stream.end(errMuxEnded)
	}
}

func (c *serverSession) endIdle() {
	c.streamAccess.Lock()
	idle := len(c.streams) == 0 && !c.closed
	c.closed = c.closed || idle
	c.streamAccess.Unlock()
	if idle {
		c.conn.Close()
	}
}

func (c *serverSession) recv() error {
	b, err := c.reader.next(2)
	if err != nil {
		return E.Cause(err, "read frame header")
	}
	length := int(binary.BigEndian.Uint16(b))
	if length < 4 || length > muxMaxMetadata {
		return E.New("bad frame header length: ", length)
	}
	if b, err = c.reader.next(length); err != nil {
		return E.Cause(err, "read frame header")
	}
	id, status, option := binary.BigEndian.Uint16(b), b[2], b[3]
	b = b[4:]
	hasData := option&OptionData != 0

	var stream *serverStream
	var destination M.Socksaddr
	switch status {
	case StatusNew:
		if len(b) == 0 {
			return E.New("bad frame: no destination")
		}
		network := b[0]
		if network != NetworkTCP && network != NetworkUDP {
			return E.New("bad network: ", network)
		}
		// Behind the address, an XUDP client puts the ID of the flow.
		if destination, err = parseMuxAddress(b[1:]); err != nil {
			return err
		}
		stream = c.open(id, network, destination)
	case StatusKeep:
		if !hasData {
			break
		}
		if stream = c.stream(id); stream == nil || stream.network != NetworkUDP {
			break
		}
		destination = stream.destination
		if len(b) > 0 && b[0] == NetworkUDP {
			if destination, err = parseMuxAddress(b[1:]); err != nil {
				return err
			}
		}
	case StatusEnd:
		// The client has forgotten the stream: what still comes for it is
		// answered with another end. So this is the end of both directions.
		if stream := c.take(id); stream != nil {
			stream.end(errMuxStreamEnded)
		}
	case StatusKeepAlive:
	default:
		return E.New("bad session status: ", status)
	}

	if !hasData {
		return nil
	}
	if b, err = c.reader.next(2); err != nil {
		return err
	}
	length = int(binary.BigEndian.Uint16(b))
	if stream == nil {
		return c.reader.skip(length)
	}
	if stream.network == NetworkUDP {
		if length == 0 {
			return nil
		}
		if b, err = c.reader.next(length); err != nil {
			return err
		}
		stream.put(c.reader.chunk, b, destination)
		return nil
	}
	for length > 0 {
		if b, err = c.reader.some(length); err != nil {
			return err
		}
		length -= len(b)
		if !stream.put(c.reader.chunk, b, destination) {
			return c.reader.skip(length)
		}
	}
	return nil
}

// parseMuxAddress reads the destination at the start of b, as AddressSerializer
// would.
func parseMuxAddress(b []byte) (M.Socksaddr, error) {
	if len(b) < 4 {
		return M.Socksaddr{}, E.New("bad frame: short address")
	}
	port, family := binary.BigEndian.Uint16(b), b[2]
	b = b[3:]
	switch {
	case family == 1 && len(b) >= 4:
		return M.Socksaddr{Addr: netip.AddrFrom4([4]byte(b[:4])), Port: port}, nil
	case family == 3 && len(b) >= 16:
		return M.Socksaddr{Addr: netip.AddrFrom16([16]byte(b[:16])).Unmap(), Port: port}, nil
	case family == 2 && len(b) > int(b[0]):
		// A name that is an address counts as one.
		return M.ParseSocksaddrHostPort(string(b[1:1+int(b[0])]), port).Unwrap(), nil
	}
	return M.Socksaddr{}, E.New("bad frame: address family ", family, " with ", len(b), " bytes")
}

// open starts a stream; nil: the connection has ended.
func (c *serverSession) open(id uint16, network byte, destination M.Socksaddr) *serverStream {
	stream := &serverStream{session: c, id: id, network: network, destination: destination}
	stream.arrived.L, stream.room.L = &stream.access, &stream.access
	c.streamAccess.Lock()
	if c.closed {
		c.streamAccess.Unlock()
		return nil
	}
	previous := c.streams[id]
	c.streams[id] = stream
	c.ended.remove(id)
	c.idle.Stop()
	c.streamAccess.Unlock()
	if previous != nil {
		previous.end(errMuxStreamEnded)
	}
	go c.handle(c.ctx, stream)
	return stream
}

// stream is the stream a frame with data belongs to. A client that does not
// know yet that it is over is told, once.
func (c *serverSession) stream(id uint16) *serverStream {
	c.streamAccess.Lock()
	defer c.streamAccess.Unlock()
	stream := c.streams[id]
	if stream == nil && !c.ended.has(id) {
		c.tellEnd(id)
	}
	return stream
}

// take is what becomes of a stream the client ends.
func (c *serverSession) take(id uint16) *serverStream {
	c.streamAccess.Lock()
	defer c.streamAccess.Unlock()
	stream := c.streams[id]
	if stream != nil {
		c.removeLocked(id)
	}
	return stream
}

// drop is what becomes of a stream this side ends. The client is told, unless
// the end was its own.
func (c *serverSession) drop(stream *serverStream) {
	c.streamAccess.Lock()
	defer c.streamAccess.Unlock()
	if c.streams[stream.id] == stream {
		c.removeLocked(stream.id)
		c.tellEnd(stream.id)
	}
}

func (c *serverSession) removeLocked(id uint16) {
	delete(c.streams, id)
	if len(c.streams) == 0 {
		c.idle.Reset(muxIdleTimeout)
	}
}

// tellEnd has the client told that a stream is over. It does not wait for the
// connection: a client may be reading nothing, and whoever closes a stream may
// be removing its user. The caller holds streamAccess.
func (c *serverSession) tellEnd(id uint16) {
	if c.closed {
		return
	}
	if len(c.ends) == muxMaxEnds {
		c.closed = true
		go c.conn.Close()
		return
	}
	c.ended.add(id)
	c.ends = append(c.ends, id)
	if !c.telling {
		c.telling = true
		go c.tellEnds()
	}
}

func (c *serverSession) tellEnds() {
	for {
		c.streamAccess.Lock()
		ends := c.ends
		c.ends = nil
		if len(ends) == 0 {
			c.telling = false
			c.streamAccess.Unlock()
			return
		}
		c.streamAccess.Unlock()
		buffer := c.newBuffer(6 * len(ends))
		for _, id := range ends {
			frame := buffer.Extend(6)
			binary.BigEndian.PutUint16(frame, 4)
			binary.BigEndian.PutUint16(frame[2:], id)
			frame[4], frame[5] = StatusEnd, 0
		}
		if c.write(nil, buffer) != nil {
			return
		}
	}
}

// newBuffer is an empty buffer for size bytes, with room around them for the
// connection.
func (c *serverSession) newBuffer(size int) *buf.Buffer {
	buffer := buf.NewSize(c.front + size + c.rear)
	buffer.Resize(c.front, 0)
	return buffer
}

// write sends whole frames, of a stream if it is not nil. One write at a time:
// a frame may go to the connection in pieces, and the first write takes the
// response of the protocol under mux.cool along.
func (c *serverSession) write(stream *serverStream, buffer *buf.Buffer) error {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	return c.writeLocked(stream, buffer)
}

func (c *serverSession) writeLocked(stream *serverStream, buffer *buf.Buffer) error {
	err := c.writeErr
	if err == nil && stream != nil && stream.over.Load() {
		err = net.ErrClosed
	}
	if err != nil {
		buffer.Release()
		return err
	}
	if err = c.writer.WriteBuffer(buffer); err != nil {
		// Part of a frame may be out: nothing can follow it.
		c.writeErr = err
		c.conn.Close()
	}
	return err
}

func putMuxDataHeader(header []byte, id uint16, length int) {
	binary.BigEndian.PutUint16(header, 4)
	binary.BigEndian.PutUint16(header[2:], id)
	header[4], header[5] = StatusKeep, OptionData
	binary.BigEndian.PutUint16(header[6:], uint16(length))
}

// muxDatagramHeaderSize is what putMuxDatagramHeader takes.
func muxDatagramHeaderSize(source M.Socksaddr) int {
	if !source.IsValid() {
		return muxDataHeader
	}
	return muxDatagramHeader + AddressSerializer.AddrPortLen(source)
}

func putMuxDatagramHeader(header []byte, id uint16, source M.Socksaddr, length int) {
	if !source.IsValid() {
		// The client takes it for the destination of the stream.
		putMuxDataHeader(header, id, length)
		return
	}
	binary.BigEndian.PutUint16(header, uint16(len(header)-4))
	binary.BigEndian.PutUint16(header[2:], id)
	header[4], header[5], header[6] = StatusKeep, OptionData, NetworkUDP
	binary.BigEndian.PutUint16(header[7:], source.Port)
	address := header[9 : len(header)-2]
	switch {
	case source.IsIPv4():
		address[0] = 1
		ip := source.Addr.As4()
		copy(address[1:], ip[:])
	case source.IsIPv6():
		address[0] = 3
		ip := source.Addr.As16()
		copy(address[1:], ip[:])
	default:
		address[0], address[1] = 2, byte(len(source.Fqdn))
		copy(address[2:], source.Fqdn)
	}
	binary.BigEndian.PutUint16(header[len(header)-2:], uint16(length))
}

// recentStreams are the last few streams that this side has ended. For a while
// the client goes on sending to them.
type recentStreams struct {
	ids  [32]uint16
	used int
	next int
}

func (r *recentStreams) index(id uint16) int {
	for i, recent := range r.ids[:r.used] {
		if recent == id {
			return i
		}
	}
	return -1
}

func (r *recentStreams) has(id uint16) bool {
	return r.index(id) >= 0
}

func (r *recentStreams) add(id uint16) {
	if r.has(id) {
		return
	}
	if r.used < len(r.ids) {
		r.ids[r.used] = id
		r.used++
		return
	}
	r.ids[r.next] = id
	r.next = (r.next + 1) % len(r.ids)
}

func (r *recentStreams) remove(id uint16) {
	if i := r.index(id); i >= 0 {
		r.used--
		r.ids[i] = r.ids[r.used]
		r.next = 0
	}
}

// serverMuxConn is a TCP stream.
type serverMuxConn struct {
	*serverStream
}

func (c *serverMuxConn) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err = c.wait(); err != nil {
		return 0, err
	}
	return c.copyTo(p), nil
}

func (c *serverMuxConn) ReadBuffer(buffer *buf.Buffer) error {
	if buffer.IsFull() {
		return io.ErrShortBuffer
	}
	if err := c.wait(); err != nil {
		return err
	}
	buffer.Truncate(buffer.Len() + c.copyTo(buffer.FreeBytes()))
	return nil
}

func (c *serverMuxConn) Write(p []byte) (n int, err error) {
	for len(p) > 0 {
		part := p[:min(len(p), muxMaxWrite-muxDataHeader-c.session.front-c.session.rear)]
		buffer := c.session.newBuffer(muxDataHeader + len(part))
		putMuxDataHeader(buffer.Extend(muxDataHeader), c.id, len(part))
		buffer.Write(part)
		if err = c.session.write(c.serverStream, buffer); err != nil {
			return n, err
		}
		n += len(part)
		p = p[len(part):]
	}
	return n, nil
}

func (c *serverMuxConn) WriteBuffer(buffer *buf.Buffer) error {
	if buffer.IsEmpty() {
		buffer.Release()
		return nil
	}
	if buffer.Start() < c.FrontHeadroom() || buffer.FreeLen() < c.session.rear || buffer.Len() > 65535 {
		defer buffer.Release()
		_, err := c.Write(buffer.Bytes())
		return err
	}
	length := buffer.Len()
	putMuxDataHeader(buffer.ExtendHeader(muxDataHeader), c.id, length)
	return c.session.write(c.serverStream, buffer)
}

func (c *serverMuxConn) FrontHeadroom() int {
	return muxDataHeader + c.session.front
}

func (c *serverMuxConn) RearHeadroom() int {
	return c.session.rear
}

func (c *serverMuxConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

var _ PacketConn = (*serverMuxPacketConn)(nil)

// serverMuxPacketConn is a UDP stream.
type serverMuxPacketConn struct {
	*serverStream
}

func (c *serverMuxPacketConn) Read(p []byte) (n int, err error) {
	n, _, err = c.ReadFrom(p)
	return
}

func (c *serverMuxPacketConn) Write(p []byte) (n int, err error) {
	return c.WriteTo(p, c.destination)
}

func (c *serverMuxPacketConn) RemoteAddr() net.Addr {
	return c.destination.UDPAddr()
}

func (c *serverMuxPacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	buffer := buf.With(p)
	destination, err := c.ReadPacket(buffer)
	if err != nil {
		return 0, nil, err
	}
	if destination.IsFqdn() {
		return buffer.Len(), destination, nil
	}
	return buffer.Len(), destination.UDPAddr(), nil
}

func (c *serverMuxPacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	for fits := false; !fits; {
		if err = c.wait(); err != nil {
			return M.Socksaddr{}, err
		}
		var datagram []byte
		datagram, destination = c.reading.pieces[c.at], c.reading.destinations[c.at]
		// One the reader has no room for is lost, as UDP's are.
		if fits = len(datagram) <= buffer.FreeLen(); fits {
			buffer.Write(datagram)
		}
		c.advance()
	}
	return destination, nil
}

// ReadDatagrams waits for the client's next datagrams and returns all that
// have come. They are the caller's until it reads again.
func (c *serverMuxPacketConn) ReadDatagrams() (datagrams [][]byte, destinations []M.Socksaddr, err error) {
	if err = c.wait(); err != nil {
		return nil, nil, err
	}
	datagrams, destinations = c.reading.pieces[c.at:], c.reading.destinations[c.at:]
	c.at = len(c.reading.pieces)
	return
}

func (c *serverMuxPacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if err = c.WriteDatagrams([][]byte{p}, []M.Socksaddr{M.SocksaddrFromNet(addr)}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *serverMuxPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	destination = destination.Unwrap()
	size, length := muxDatagramHeaderSize(destination), buffer.Len()
	if buffer.Start() < size+c.session.front || buffer.FreeLen() < c.session.rear {
		defer buffer.Release()
		return c.WriteDatagrams([][]byte{buffer.Bytes()}, []M.Socksaddr{destination})
	}
	putMuxDatagramHeader(buffer.ExtendHeader(size), c.id, destination, length)
	return c.session.write(c.serverStream, buffer)
}

// WriteDatagrams sends datagrams to the client, as many to one write as fit.
// It keeps nothing of them.
func (c *serverMuxPacketConn) WriteDatagrams(datagrams [][]byte, sources []M.Socksaddr) error {
	s := c.session
	limit := muxMaxWrite - s.front - s.rear
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	for len(datagrams) > 0 {
		size, count := 0, 0
		for count < len(datagrams) {
			frame := muxDatagramHeaderSize(sources[count].Unwrap()) + len(datagrams[count])
			if count > 0 && size+frame > limit {
				break
			}
			size += frame
			count++
		}
		buffer := s.newBuffer(size)
		for i, datagram := range datagrams[:count] {
			source := sources[i].Unwrap()
			putMuxDatagramHeader(buffer.Extend(muxDatagramHeaderSize(source)), c.id, source, len(datagram))
			buffer.Write(datagram)
		}
		if err := s.writeLocked(c.serverStream, buffer); err != nil {
			return err
		}
		datagrams, sources = datagrams[count:], sources[count:]
	}
	return nil
}

func (c *serverMuxPacketConn) FrontHeadroom() int {
	return muxDatagramHeader + M.MaxSocksaddrLength + c.session.front
}

func (c *serverMuxPacketConn) RearHeadroom() int {
	return c.session.rear
}
