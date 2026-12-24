package vmess

import (
	"context"
	"net"

	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

func HandleMuxConnection(ctx context.Context, conn net.Conn, metadata M.Metadata, handler Handler) error {
	return serveMux(ctx, conn, func(ctx context.Context, stream *serverStream) {
		metadata, err := M.Metadata{Source: metadata.Source, Destination: stream.destination}, error(nil)
		if stream.network == NetworkTCP {
			err = handler.NewConnection(ctx, &serverMuxConn{stream}, metadata)
		} else {
			err = handler.NewPacketConnection(ctx, &serverMuxPacketConn{stream}, metadata)
		}
		if err != nil {
			handler.NewError(ctx, err)
		}
	})
}

var _ N.PacketReadWaitCreator = (*serverMuxPacketConn)(nil)

// CreateReadWaiter is for mihomo, which keeps a datagram until it is sent: in a
// buffer of its size, not in one for the largest there is.
func (c *serverMuxPacketConn) CreateReadWaiter() (N.PacketReadWaiter, bool) {
	return &muxReadWaiter{conn: c}, true
}

type muxReadWaiter struct {
	conn    *serverMuxPacketConn
	options N.ReadWaitOptions
}

func (w *muxReadWaiter) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	w.options = options
	return false
}

func (w *muxReadWaiter) WaitReadPacket() (buffer *buf.Buffer, destination M.Socksaddr, err error) {
	c := w.conn
	if err = c.wait(); err != nil {
		return nil, M.Socksaddr{}, err
	}
	datagram, destination := c.reading.pieces[c.at], c.reading.destinations[c.at]
	buffer = buf.NewSize(w.options.FrontHeadroom + len(datagram) + w.options.RearHeadroom)
	buffer.Resize(w.options.FrontHeadroom, 0)
	buffer.Write(datagram)
	c.advance()
	return buffer, destination, nil
}
