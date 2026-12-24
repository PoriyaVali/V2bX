package vmess

import (
	"context"
	"net"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// testHandler is a Handler of functions. Without one, a connection is left as
// it is.
type testHandler struct {
	connection       func(ctx context.Context, conn net.Conn, destination M.Socksaddr)
	packetConnection func(ctx context.Context, conn N.PacketConn, destination M.Socksaddr)
}

func (h testHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	if h.connection != nil {
		h.connection(ctx, conn, destination)
	}
}

func (h testHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, _, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	if h.packetConnection != nil {
		h.packetConnection(ctx, conn, destination)
	}
}

func serveTestConn(service *Service[int], conn net.Conn) error {
	return service.NewConnection(context.Background(), conn, M.Socksaddr{}, nil)
}

func serveTestMux(conn net.Conn, handler testHandler) error {
	return HandleMuxConnection(context.Background(), conn, M.Socksaddr{}, handler)
}
