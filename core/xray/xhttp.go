package xray

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"github.com/PoriyaVali/V2bX/common/h2tunnel"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

func init() { splithttp.NewServer = newXHTTPServer }

const (
	// A client has xhttpHandshake for TLS, and again to begin with a request.
	xhttpHandshake = 10 * time.Second
	// A connection without a request ends after xhttpIdleStranger, or after
	// xhttpIdleUser when it has made one that only a subscriber can make. That is
	// longer than Xray's client and CDNs keep one: whoever closes it first cannot
	// lose a request on it.
	xhttpIdleStranger = 75 * time.Second
	xhttpIdleUser     = 20 * time.Minute

	xhttpStreams = 250 // as net/http has it
	// Behind a CDN, one connection may have the uploads of many subscribers.
	xhttpBuffered = 64 << 20
)

// xhttpServer is the XHTTP transport of a node. What the requests mean, and all
// that is not HTTP/2, is left to Xray and net/http; net/http's HTTP/2 holds
// 100 KB for a client that does nothing, hands everything from one goroutine to
// another and sends 8 KB at a time.
type xhttpServer struct {
	h2tunnel.Acceptor
	tls *tls.Config
	h1  *h2tunnel.HTTP1
	h2  h2tunnel.Server
}

func newXHTTPServer(options splithttp.ServerOptions) splithttp.Server {
	handler := options.HTTP.Handler
	options.HTTP.IdleTimeout = xhttpIdleUser
	options.HTTP.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(xhttpChunked{w.(*h2tunnel.Chunked)}, r)
	})
	s := &xhttpServer{tls: options.TLS, h1: h2tunnel.NewHTTP1(options.HTTP), h2: h2tunnel.Server{
		Handle: func(s *h2tunnel.Stream) {
			s.Answer(func(w *h2tunnel.Response, r *http.Request) { handler.ServeHTTP(&xhttpStream{s, w}, r) })
		},
		Greeting:       h2tunnel.NetHTTP(options.HTTP.MaxHeaderBytes),
		MaxStreams:     xhttpStreams,
		MaxHeaderBytes: options.HTTP.MaxHeaderBytes,
		MaxBuffered:    xhttpBuffered,
		IdleTimeout:    xhttpIdleStranger,
	}}
	if s.tls == nil { // which is where the two of them agree on one
		s.h2.Fallback = s.h1.Serve
	}
	return s
}

// BelowREALITY is as for grpcServer.
func (s *xhttpServer) BelowREALITY(l net.Listener) net.Listener { return batchListener{l} }

func (s *xhttpServer) Serve(l net.Listener) error { return s.Acceptor.Serve(l, s.serve) }

func (s *xhttpServer) serve(c net.Conn) {
	if s.tls != nil {
		ctx, cancel := context.WithTimeout(context.Background(), xhttpHandshake)
		defer cancel()
		conn := tls.Server(h2tunnel.NewBatch(c), s.tls)
		if err := conn.HandshakeContext(ctx); err != nil {
			h2tunnel.ClientSentHTTP(err)
			return
		}
		if conn.ConnectionState().NegotiatedProtocol != "h2" {
			s.h1.Serve(conn)
			return
		}
		c = conn
	}
	_ = c.SetDeadline(time.Now().Add(xhttpHandshake))
	s.h2.Serve(c)
}

// xhttpChunked is an answer over HTTP/1.
type xhttpChunked struct{ *h2tunnel.Chunked }

func (w xhttpChunked) WriteMultiBuffer(mb buf.MultiBuffer) error { return writeMulti(mb, w.WriteParts) }

// xhttpStream is a request and its answer, see splithttp.Stream.
type xhttpStream struct {
	*h2tunnel.Stream
	response *h2tunnel.Response // until it is kept
}

var _ splithttp.Stream = (*xhttpStream)(nil)

func (s *xhttpStream) Header() http.Header { return s.response.Header() }

func (s *xhttpStream) WriteHeader(status int) {
	s.response.WriteHeader(status)
	// Whoever does not know the node is told something else, or how to ask.
	if status == http.StatusOK && s.Method != http.MethodOptions {
		s.Trust(xhttpIdleUser)
	}
}

func (s *xhttpStream) Flush() { s.response.Flush() }

func (s *xhttpStream) Keep() {
	s.Flush()
	s.response = nil
	s.Stream.Keep()
}

func (s *xhttpStream) Write(p []byte) (int, error) {
	if s.response != nil {
		return s.response.Write(p)
	}
	return s.Stream.Write(p)
}

func (s *xhttpStream) ReadMultiBuffer() (buf.MultiBuffer, error) { return readMulti(s.Stream) }

func (s *xhttpStream) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return writeMulti(mb, func(parts ...[]byte) error {
		_, err := s.Stream.WriteParts(parts...)
		return err
	})
}

// Close ends the answer as one that is complete, which is how net/http ends it.
func (s *xhttpStream) Close() error { return s.End() }

// NetConn is where the dispatcher finds the socket to tune.
func (s *xhttpStream) NetConn() net.Conn { return s.Conn() }
