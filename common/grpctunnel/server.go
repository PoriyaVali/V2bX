// Package grpctunnel serves V2Ray's gRPC transport: a streaming call whose
// messages, each a protobuf {bytes data = 1}, carry a connection.
//
// google.golang.org/grpc copies every message that it receives into memory of
// its own, which the garbage collector has to find again: a gigabyte for a
// gigabyte uploaded. It writes for all connections of a client on one goroutine,
// and holds 32 KB and more of buffers for a client that does nothing. Here a
// connection reads out of what was received, and sends on the goroutine of
// whoever writes to it.
package grpctunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PoriyaVali/V2bX/common/h2tunnel"
	"golang.org/x/net/http2/hpack"
)

const (
	// A client has handshakeTimeout for TLS, and again to begin with HTTP/2.
	handshakeTimeout = 10 * time.Second
	// A connection without a call ends after idleStranger, or after idleUser
	// when one of its calls was given something to read.
	idleStranger = 75 * time.Second
	idleUser     = 10 * time.Minute

	// A node behind another node, or behind a CDN, has all its users on a few
	// connections.
	maxStreams  = 1 << 16
	maxBuffered = 64 << 20
)

// Server serves the connections of one node.
type Server struct {
	// Paths are the calls that carry a connection, such as /GunService/Tun.
	Paths []string
	// Handle is given each connection, on a goroutine of its own. It may return
	// before the connection is over: that is when the connection is closed.
	Handle func(*Conn)
	// Handshake does TLS on a connection. Without it the listener has done so,
	// or nobody does.
	Handshake func(context.Context, net.Conn) (net.Conn, error)
	// PingAfter and PingTimeout are as in h2tunnel.Server.
	PingAfter, PingTimeout time.Duration

	mu     sync.Mutex
	closed bool
	open   map[io.Closer]struct{} // listeners and connections
}

// Serve serves what l accepts until either is closed.
func (s *Server) Serve(l net.Listener) error {
	if !s.track(l) {
		return net.ErrClosed
	}
	defer s.close(l)
	h2 := &h2tunnel.Server{
		Handle: s.handle, MaxStreams: maxStreams, MaxBuffered: maxBuffered, IdleTimeout: idleStranger,
		PingAfter: s.PingAfter, PingTimeout: s.PingTimeout,
	}
	var delay time.Duration
	for {
		c, err := l.Accept()
		if err == nil {
			delay = 0
			go s.serve(h2, c)
			continue
		}
		var temporary interface{ Temporary() bool }
		if errors.Is(err, net.ErrClosed) || s.isClosed() || !errors.As(err, &temporary) || !temporary.Temporary() {
			return err
		}
		delay = min(max(2*delay, 5*time.Millisecond), time.Second)
		time.Sleep(delay)
	}
}

func (s *Server) serve(h2 *h2tunnel.Server, c net.Conn) {
	if !s.track(c) {
		return
	}
	defer s.close(c)
	conn := c
	if s.Handshake != nil {
		ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
		defer cancel()
		var err error
		if conn, err = s.Handshake(ctx, h2tunnel.NewBatch(c)); err != nil {
			return
		}
		cancel()
	}
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	h2.Serve(conn)
}

// Close closes the listeners and all connections.
func (s *Server) Close() error {
	s.mu.Lock()
	open := s.open
	s.closed, s.open = true, nil
	s.mu.Unlock()
	for c := range open {
		_ = c.Close()
	}
	return nil
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// track has Close close c as well, or does so at once if it was called before.
func (s *Server) track(c io.Closer) bool {
	s.mu.Lock()
	closed := s.closed
	if !closed {
		if s.open == nil {
			s.open = map[io.Closer]struct{}{}
		}
		s.open[c] = struct{}{}
	}
	s.mu.Unlock()
	if closed {
		_ = c.Close()
	}
	return !closed
}

func (s *Server) close(c io.Closer) {
	s.mu.Lock()
	delete(s.open, c)
	s.mu.Unlock()
	_ = c.Close()
}

// Status codes of gRPC.
const (
	statusInvalidArgument = 3
	statusUnimplemented   = 12
	statusInternal        = 13
)

const contentType = "application/grpc"

var (
	answer = []hpack.HeaderField{{Name: "content-type", Value: contentType}}
	// The end of a call that went well, which is how a connection ends.
	success = []hpack.HeaderField{{Name: "grpc-status", Value: "0"}, {Name: "grpc-message", Value: ""}}
)

// handle answers a call. The refusals are those of google.golang.org/grpc to the
// letter: what is there for anybody to see is a server without the call they
// asked for.
func (s *Server) handle(stream *h2tunnel.Stream) {
	kind := stream.Header.Get("Content-Type")
	subtype, ok := strings.CutPrefix(kind, contentType)
	if !ok || subtype != "" && subtype[0] != '+' && subtype[0] != ';' {
		refuse(stream, http.StatusUnsupportedMediaType, answer, statusInvalidArgument, fmt.Sprintf("invalid gRPC request content-type %q", kind))
		return
	}
	header := answer
	if len(subtype) > 1 {
		header = []hpack.HeaderField{{Name: "content-type", Value: contentType + "+" + subtype[1:]}}
	}
	switch {
	case stream.Method != http.MethodPost:
		refuse(stream, http.StatusMethodNotAllowed, header, statusInternal, fmt.Sprintf("Received a HEADERS frame with :method %q which should be POST", stream.Method))
	case !s.offers(stream.Path):
		refuse(stream, http.StatusOK, header, statusUnimplemented, s.unknown(stream.Path))
	default:
		stream.Prepare(http.StatusOK, header, success)
		stream.Keep()
		s.Handle(&Conn{stream: stream})
	}
}

func refuse(stream *h2tunnel.Stream, status int, header []hpack.HeaderField, code int, message string) {
	stream.Prepare(status, header, []hpack.HeaderField{
		{Name: "grpc-status", Value: strconv.Itoa(code)}, {Name: "grpc-message", Value: encodeMessage(message)},
	})
	_ = stream.Close()
}

// offers tells whether path is one of Paths. Clients differ in which characters
// of a service's name they escape.
func (s *Server) offers(path string) bool {
	for _, known := range s.Paths {
		if path == known || unescape(path) == unescape(known) {
			return true
		}
	}
	return false
}

func unescape(path string) string {
	if plain, err := url.PathUnescape(path); err == nil {
		return plain
	}
	return path
}

func (s *Server) unknown(path string) string {
	name, ok := strings.CutPrefix(path, "/")
	slash := strings.LastIndexByte(name, '/')
	if !ok || slash < 0 {
		return fmt.Sprintf("malformed method name: %q", path)
	}
	service, method := name[:slash], name[slash+1:]
	for _, known := range s.Paths {
		if strings.HasPrefix(known, "/"+service+"/") {
			return fmt.Sprintf("unknown method %v for service %v", method, service)
		}
	}
	return fmt.Sprintf("unknown service %v", service)
}

// encodeMessage escapes what may not be in a grpc-message.
func encodeMessage(message string) string {
	var b strings.Builder
	for _, c := range []byte(message) {
		if c >= ' ' && c <= '~' && c != '%' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
