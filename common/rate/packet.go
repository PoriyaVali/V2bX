package rate

import (
	"context"
	"net"
	"sync"

	"github.com/PoriyaVali/V2bX/common/udprelay"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// PacketConn applies a user's speed limit to UDP, sharing the bucket their TCP
// connections draw from.
//
// UDP used to go unlimited: the hook built the bucket and then left the
// wrapping line commented out, so a subscriber on a speed-limited plan was
// held to it over TCP only - QUIC (YouTube, Instagram, Google) and voice/video
// calls ran at full speed.
//
// Control interfaces remain discoverable through Upstream, but the reader and
// writer are not replaceable: sing's copy loop must consult this limiter.
// The headroom the inner connection needs is still reported, so buffers are
// sized for it and nothing is copied to make room.
type PacketConn struct {
	N.PacketConn
	limiter Waiter
	ctx     context.Context
	cancel  context.CancelFunc
	cacheMu sync.Mutex
	cached  []*N.PacketBuffer
	taken   []*N.PacketBuffer // of cached, with whoever read them last
	reader  udprelay.Reader   // PacketConn's, for several datagrams at a time
	writer  udprelay.Writer
}

func (c *PacketConn) Upstream() any { return c.PacketConn }

func (c *PacketConn) ReaderReplaceable() bool { return false }

func (c *PacketConn) WriterReplaceable() bool { return false }

func NewPacketConnRateLimiter(c N.PacketConn, l Waiter) N.PacketConn {
	ctx, cancel := context.WithCancel(context.Background())
	conn := &PacketConn{PacketConn: c, limiter: l, ctx: ctx, cancel: cancel}
	reader := N.UnwrapPacketReader(c)
	for {
		cached, ok := reader.(N.CachedPacketReader)
		if !ok {
			break
		}
		packet := cached.ReadCachedPacket()
		if packet == nil {
			break
		}
		if packet.Buffer != nil {
			owned := N.NewPacketBuffer()
			*owned = N.PacketBuffer{Buffer: packet.Buffer.ToOwned(), Destination: packet.Destination}
			conn.cached = append(conn.cached, owned)
			packet.Buffer.Release()
		}
		N.PutPacketBuffer(packet)
		reader = N.UnwrapPacketReader(reader)
	}
	return conn
}

// ReadCachedPacket preserves sing's cached-packet copy path while charging the
// current bucket exactly once. Close cannot release a packet already returned.
func (c *PacketConn) ReadCachedPacket() *N.PacketBuffer {
	c.cacheMu.Lock()
	if len(c.cached) == 0 {
		c.cacheMu.Unlock()
		return nil
	}
	packet := c.cached[0]
	c.cached[0] = nil
	c.cached = c.cached[1:]
	c.cacheMu.Unlock()
	if err := waitWithContext(c.ctx, c.limiter, int64(packet.Buffer.Len())); err != nil {
		packet.Buffer.Release()
		N.PutPacketBuffer(packet)
		return nil
	}
	return packet
}

func (c *PacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if c.ctx.Err() != nil {
		return M.Socksaddr{}, net.ErrClosed
	}
	if packet := c.ReadCachedPacket(); packet != nil {
		destination := packet.Destination
		_, err := buffer.ReadOnceFrom(packet.Buffer)
		packet.Buffer.Release()
		N.PutPacketBuffer(packet)
		return destination, err
	}
	if c.ctx.Err() != nil {
		return M.Socksaddr{}, net.ErrClosed
	}
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err == nil && buffer.Len() > 0 {
		err = waitWithContext(c.ctx, c.limiter, int64(buffer.Len()))
	}
	return destination, err
}

func (c *PacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if err := waitWithContext(c.ctx, c.limiter, int64(buffer.Len())); err != nil {
		buffer.Release()
		return err
	}
	return c.PacketConn.WritePacket(buffer, destination)
}

// ReadDatagrams returns all datagrams there are, once the user may have them.
func (c *PacketConn) ReadDatagrams() (datagrams [][]byte, addresses []M.Socksaddr, err error) {
	if c.ctx.Err() != nil {
		return nil, nil, net.ErrClosed
	}
	N.ReleaseMultiPacketBuffer(c.taken)
	c.cacheMu.Lock()
	c.taken, c.cached = c.cached, nil
	c.cacheMu.Unlock()
	for _, packet := range c.taken {
		datagrams, addresses = append(datagrams, packet.Buffer.Bytes()), append(addresses, packet.Destination)
	}
	if len(datagrams) == 0 {
		if c.reader == nil {
			c.reader = udprelay.NewReader(c.PacketConn)
		}
		if datagrams, addresses, err = c.reader.ReadDatagrams(); err != nil {
			return nil, nil, err
		}
	}
	if err = waitWithContext(c.ctx, c.limiter, udprelay.Size(datagrams)); err != nil {
		return nil, nil, err
	}
	return datagrams, addresses, nil
}

func (c *PacketConn) WriteDatagrams(datagrams [][]byte, addresses []M.Socksaddr) error {
	if err := waitWithContext(c.ctx, c.limiter, udprelay.Size(datagrams)); err != nil {
		return err
	}
	if c.writer == nil {
		c.writer = udprelay.NewWriter(c.PacketConn)
	}
	return c.writer.WriteDatagrams(datagrams, addresses)
}

func (c *PacketConn) Close() error {
	c.cancel()
	c.cacheMu.Lock()
	N.ReleaseMultiPacketBuffer(c.cached)
	c.cached = nil
	c.cacheMu.Unlock()
	return c.PacketConn.Close()
}
