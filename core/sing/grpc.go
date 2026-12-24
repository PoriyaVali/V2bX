package sing

import (
	"context"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/PoriyaVali/V2bX/common/grpctunnel"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/v2ray"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	sHTTP "github.com/sagernet/sing/protocol/http"
	"golang.org/x/net/http2"
)

func init() { v2ray.GRPCServer = newGRPCServer }

// grpcServer is the gRPC transport of a node. See package grpctunnel.
type grpcServer struct{ grpctunnel.Server }

func newGRPCServer(ctx context.Context, _ logger.ContextLogger, options option.V2RayGRPCOptions, tlsConfig tls.ServerConfig, handler adapter.V2RayServerTransportHandler) (adapter.V2RayServerTransport, error) {
	s := &grpcServer{}
	s.Paths = []string{"/" + options.ServiceName + "/Tun"}
	s.PingAfter, s.PingTimeout = time.Duration(options.IdleTimeout), time.Duration(options.PingTimeout)
	if tlsConfig != nil {
		if !common.Contains(tlsConfig.NextProtos(), http2.NextProtoTLS) {
			tlsConfig.SetNextProtos(append([]string{http2.NextProtoTLS}, tlsConfig.NextProtos()...))
		}
		s.Handshake = func(ctx context.Context, conn net.Conn) (net.Conn, error) {
			return aTLS.ServerHandshake(ctx, conn, tlsConfig)
		}
	}
	s.Handle = func(conn *grpctunnel.Conn) {
		source := sHTTP.SourceAddress(&http.Request{RemoteAddr: conn.RemoteAddr().String(), Header: conn.Header()})
		handler.NewConnectionEx(log.ContextWithNewID(ctx), conn, source, M.Socksaddr{}, N.OnceClose(func(error) { _ = conn.Close() }))
	}
	return s, nil
}

func (s *grpcServer) Network() []string { return []string{N.NetworkTCP} }

func (s *grpcServer) ServePacket(net.PacketConn) error { return os.ErrInvalid }
