package vmess

import (
	"context"
	"net"

	M "github.com/sagernet/sing/common/metadata"
)

func HandleMuxConnection(ctx context.Context, conn net.Conn, source M.Socksaddr, handler Handler) error {
	return serveMux(ctx, conn, func(ctx context.Context, stream *serverStream) {
		if stream.network == NetworkTCP {
			handler.NewConnectionEx(ctx, &serverMuxConn{stream}, source, stream.destination, nil)
		} else {
			handler.NewPacketConnectionEx(ctx, &serverMuxPacketConn{stream}, source, stream.destination, nil)
		}
	})
}
