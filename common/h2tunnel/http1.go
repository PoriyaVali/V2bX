package h2tunnel

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
)

// HTTP1 serves clients that do not speak HTTP/2, by net/http.
type HTTP1 struct{ server *http.Server }

// NewHTTP1 makes s serve what Serve is given. Its handler gets a *Chunked for a
// ResponseWriter.
func NewHTTP1(s *http.Server) *HTTP1 {
	handler := s.Handler
	s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := r.Context().Value(connOfRequest{}).(*oneConn)
		handler.ServeHTTP(&Chunked{ResponseWriter: w, request: r, conn: c}, r)
	})
	s.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, connOfRequest{}, c.(interface{ one() *oneConn }).one())
	}
	return &HTTP1{s}
}

type connOfRequest struct{}

// Serve serves c, on which TLS was done if there is any, and returns when the
// connection is over.
func (h *HTTP1) Serve(c net.Conn) {
	_ = c.SetDeadline(time.Time{}) // the server sets its own
	one := &oneConn{Conn: c, over: make(chan struct{})}
	one.accepted = acceptedConn{one}
	if secure, ok := c.(secureConn); ok {
		// HTTP/2 without TLS is what the server might take it for otherwise.
		one.accepted = struct {
			acceptedConn
			secureConn
		}{acceptedConn{one}, secure}
	}
	_ = h.server.Serve(one)
}

type secureConn interface{ ConnectionState() tls.ConnectionState }

// oneConn is a connection, and a listener that accepts nothing else.
type oneConn struct {
	net.Conn
	accepted net.Conn // the same for who accepts it, until then
	once     sync.Once
	over     chan struct{}
}

func (c *oneConn) Accept() (net.Conn, error) {
	if accepted := c.accepted; accepted != nil {
		c.accepted = nil
		return accepted, nil
	}
	<-c.over
	return nil, net.ErrClosed
}

func (c *oneConn) Addr() net.Addr { return c.LocalAddr() }

func (c *oneConn) end() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.over) })
	return err
}

// tcp is the connection below if nothing in between changes what is written.
func (c *oneConn) tcp() *net.TCPConn {
	for conn := c.Conn; ; {
		switch below := conn.(type) {
		case *net.TCPConn:
			return below
		case *Batch:
			conn = below.Conn
		case *resumed:
			conn = below.Conn
		case interface{ Raw() net.Conn }: // said who it is from
			conn = below.Raw()
		default:
			return nil
		}
	}
}

type acceptedConn struct{ *oneConn }

func (c acceptedConn) one() *oneConn { return c.oneConn }
func (c acceptedConn) Close() error  { return c.end() }

// resumed is a connection of which something was read already.
type resumed struct {
	net.Conn
	begun []byte
	in    io.Reader
}

func (r *resumed) Read(p []byte) (int, error) {
	if len(r.begun) > 0 {
		n := copy(p, r.begun)
		r.begun = r.begun[n:]
		return n, nil
	}
	return r.in.Read(p)
}

// NetConn is where to find the socket.
func (r *resumed) NetConn() net.Conn { return r.Conn }

// Chunked answers a request over HTTP/1. Once the header was flushed, whatever
// is written leaves at once, as a chunk in one system call. net/http makes three
// of everything beyond 4 KB, the last for two bytes.
type Chunked struct {
	http.ResponseWriter
	request *http.Request
	conn    *oneConn
	status  int
	begun   bool     // the header is on its way, and says that chunks follow
	line    [20]byte // with the size of the chunk
	pieces  net.Buffers
}

func (w *Chunked) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// NetConn is the connection that the request came in on.
func (w *Chunked) NetConn() net.Conn { return w.conn.Conn }

func (w *Chunked) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *Chunked) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if !w.begun {
		return w.ResponseWriter.Write(p)
	}
	if err := w.WriteParts(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *Chunked) Flush() {
	if w.begun {
		return
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	// What net/http is going to say.
	begun := w.request.ProtoAtLeast(1, 1) && w.request.Method != http.MethodHead &&
		w.status != http.StatusNoContent && w.status != http.StatusNotModified &&
		w.Header().Get("Content-Length") == "" && w.Header().Get("Transfer-Encoding") == ""
	w.ResponseWriter.(http.Flusher).Flush()
	w.begun = begun
}

// WriteParts writes the parts as one, and flushes them.
func (w *Chunked) WriteParts(parts ...[]byte) error {
	size := 0
	for _, part := range parts {
		size += len(part)
	}
	if size == 0 {
		return nil
	}
	if !w.begun {
		for _, part := range parts {
			if _, err := w.Write(part); err != nil {
				return err
			}
		}
		w.Flush()
		return nil
	}
	line := append(strconv.AppendInt(w.line[:0], int64(size), 16), "\r\n"...)
	w.pieces = append(append(append(w.pieces[:0], line), parts...), crlf)
	var err error
	if tcp := w.conn.tcp(); tcp != nil {
		pieces := w.pieces // which are gone afterwards
		_, err = pieces.WriteTo(tcp)
	} else {
		err = w.writeRecords(w.pieces, len(line)+size+len(crlf))
	}
	clear(w.pieces)
	if err != nil {
		// Whatever followed the half of a chunk would be taken for the rest.
		_ = w.conn.end()
	}
	return err
}

var crlf = []byte("\r\n")

// writeRecords writes size bytes for TLS to put 16 KB into each record, all of
// which leave together.
func (w *Chunked) writeRecords(pieces [][]byte, size int) error {
	batch := batchBelow(w.conn.Conn)
	record := buf.NewSize(min(size, maxFrameSize))
	defer record.Release()
	batch.expect(true)
	for _, piece := range pieces {
		for len(piece) > 0 {
			n, _ := record.Write(piece)
			piece, size = piece[n:], size-n
			if !record.IsFull() && size > 0 {
				continue
			}
			if _, err := w.conn.Write(record.Bytes()); err != nil {
				_ = batch.flush()
				return err
			}
			record.Reset()
		}
	}
	return batch.flush()
}
