package xray

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/PoriyaVali/V2bX/common/grpctunnel"
	"github.com/PoriyaVali/V2bX/common/h2tunnel"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/protocol/http"
	"github.com/xtls/xray-core/transport/internet/grpc"
)

func init() { grpc.NewServer = newGRPCServer }

// grpcServer is the gRPC transport of a node. See package grpctunnel.
type grpcServer struct{ grpctunnel.Server }

func newGRPCServer(options grpc.ServerOptions) grpc.Server {
	s := &grpcServer{}
	s.Paths = options.Paths
	s.PingAfter, s.PingTimeout = options.Keepalive.Time, options.Keepalive.Timeout
	if options.TLS != nil {
		s.Handshake = func(ctx context.Context, c net.Conn) (net.Conn, error) {
			conn := tls.Server(c, options.TLS)
			return conn, conn.HandshakeContext(ctx)
		}
	}
	s.Handle = func(c *grpctunnel.Conn) {
		options.Handler(&grpcConn{c, http.ApplyTrustedXForwardedFor(c.Header(), options.TrustedXForwardedFor, c.RemoteAddr())})
	}
	return s
}

func (s *grpcServer) Stop() { _ = s.Close() }

// BelowREALITY returns the listener on which REALITY is to run, so that the
// records of several writes leave in one system call.
func (s *grpcServer) BelowREALITY(l net.Listener) net.Listener { return batchListener{l} }

type batchListener struct{ net.Listener }

func (l batchListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return h2tunnel.NewBatch(c), nil
}

// grpcConn moves data in Xray's buffers.
type grpcConn struct {
	*grpctunnel.Conn
	remote net.Addr
}

func (c *grpcConn) RemoteAddr() net.Addr { return c.remote }

// NetConn is where the dispatcher finds the socket to tune.
func (c *grpcConn) NetConn() net.Conn { return c.Carrier() }

// maxMulti is about what Xray reads from a destination at once.
const maxMulti = 64 << 10

func (c *grpcConn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb := make(buf.MultiBuffer, 0, maxMulti/buf.Size)
	for size := 0; size < maxMulti; {
		chunk, err := c.ReadChunk(size == 0)
		if err != nil && size == 0 {
			return nil, err
		}
		if chunk == nil {
			break
		}
		size += chunk.Len()
		mb = buf.MergeBytes(mb, chunk.Bytes())
		chunk.Release()
	}
	return mb, nil
}

func (c *grpcConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	var some [maxMulti / buf.Size][]byte
	parts, size := some[:0], 0
	for _, b := range mb {
		if len(parts) == len(some) || len(parts) > 0 && size+int(b.Len()) > maxMulti {
			if err := c.WriteParts(parts...); err != nil {
				return err
			}
			parts, size = parts[:0], 0
		}
		if b.Len() > maxMulti {
			if _, err := c.Write(b.Bytes()); err != nil {
				return err
			}
		} else if !b.IsEmpty() {
			parts, size = append(parts, b.Bytes()), size+int(b.Len())
		}
	}
	return c.WriteParts(parts...)
}
