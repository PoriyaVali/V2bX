package vmess

import (
	"context"
	"net"

	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

// testHandler is a Handler of functions. Without one, a connection is left as
// it is.
type testHandler struct {
	connection       func(ctx context.Context, conn net.Conn, destination M.Socksaddr)
	packetConnection func(ctx context.Context, conn N.PacketConn, destination M.Socksaddr)
}

func (h testHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	if h.connection != nil {
		h.connection(ctx, conn, metadata.Destination)
	}
	return nil
}

func (h testHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	if h.packetConnection != nil {
		h.packetConnection(ctx, conn, metadata.Destination)
	}
	return nil
}

func (h testHandler) NewError(context.Context, error) {}

func serveTestConn(service *Service[int], conn net.Conn) error {
	return service.NewConnection(context.Background(), conn, M.Metadata{})
}

func serveTestMux(conn net.Conn, handler testHandler) error {
	return HandleMuxConnection(context.Background(), conn, M.Metadata{}, handler)
}
