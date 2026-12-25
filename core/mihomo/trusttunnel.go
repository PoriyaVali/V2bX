package mihomo

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/PoriyaVali/V2bX/common/h2tunnel"
	mhttp "github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/tuic/common"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	mtls "github.com/metacubex/tls"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/netutil"
)

// trustTunnel is a TrustTunnel endpoint, as described in
// https://github.com/TrustTunnel/TrustTunnel/blob/master/PROTOCOL.md: a
// subscriber's connections are CONNECT requests on one HTTP/2 connection over
// TLS, or on one HTTP/3 connection, and all their datagrams share one more.
//
// The Mihomo library has a listener of its own, which only its own client can
// use. It does not negotiate HTTP/2, which TrustTunnel's own clients insist on,
// it answers datagrams without saying whom they are for, which those clients
// drop, and it says that a destination was reached before it has tried. It also
// has to disconnect everybody to change its users.
type trustTunnel struct {
	node   *node
	tunnel C.Tunnel
	auth   *liveAuth
	// strangers answers requests of whoever does not say who they are.
	strangers http.Handler

	tcp    net.Listener
	tls    *tls.Config
	h2     h2tunnel.Server
	h1     *http.Server
	probes *handover
	quic   *quic.EarlyListener
	h3     *http3.Server

	mu         sync.Mutex
	closed     bool
	datagrams  map[*datagramStream]struct{}
	lastStream atomic.Uint64
}

const (
	// A client has tunnelHandshake to complete TLS and to begin with HTTP/2.
	tunnelHandshake = 10 * time.Second
	// A connection without a request ends after tunnelIdleStranger, or after
	// tunnelIdleUser when it has shown a subscriber's credentials. TrustTunnel's
	// own endpoint keeps them for ten minutes; its clients open one ahead of
	// what they will need it for.
	tunnelIdleStranger = 75 * time.Second
	tunnelIdleUser     = 10 * time.Minute
	// tunnelIdleQUIC ends a QUIC connection from which nothing comes any more,
	// after about as long as TCP keep-alive takes to notice.
	tunnelIdleQUIC = 5 * time.Minute

	tunnelStreams = 1000

	datagramHeader  = 4 + 2*(16+2) // length, source, destination
	maxDatagram     = 65507
	maxDatagramWait = 256 << 10 // of answers that a client has not taken yet
)

func (n *node) startTrustTunnel(sockets *socketFactory, t C.Tunnel, auth *liveAuth, cert, key string) (*trustTunnel, error) {
	s := &trustTunnel{node: n, tunnel: t, auth: auth, strangers: n.site, datagrams: map[*datagramStream]struct{}{}}
	if s.strangers == nil {
		s.strangers = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Proxy-Authenticate", proxyRealm)
			w.WriteHeader(http.StatusProxyAuthRequired)
		})
	}
	pair, e := sockets.TLSKeyPairLoader(cert, key)
	if e != nil {
		return nil, e
	}
	// The panel says which of the two its subscribers are told to use. Another
	// program on the port of the other one is no reason to refuse them.
	address := net.JoinHostPort(n.options.ListenIP, n.port())
	prefersQUIC := n.info.TrustTunnel != nil && n.info.TrustTunnel.UpstreamProtocol == "http3"
	s.tcp, e = sockets.Listen(n.ctx, "tcp", address)
	if e != nil && !(prefersQUIC && errors.Is(e, syscall.EADDRINUSE)) {
		return nil, portInUse(e, "tcp "+address)
	}
	if e != nil {
		n.logFields().WithError(portInUse(e, "tcp "+address)).Warn("TrustTunnel is available over HTTP/3 only")
	}
	socket, e := sockets.ListenPacket(n.ctx, "udp", address)
	if e != nil && (prefersQUIC || !errors.Is(e, syscall.EADDRINUSE)) {
		s.closeTCP()
		return nil, portInUse(e, "udp "+address)
	}
	if e != nil {
		n.logFields().WithError(portInUse(e, "udp "+address)).Warn("TrustTunnel is available over HTTP/2 only")
	} else if e = s.startQUIC(socket, pair); e != nil {
		s.closeTCP()
		return nil, e
	}
	if s.tcp != nil {
		s.startTCP(sockets)
	}
	return s, nil
}

func (s *trustTunnel) startTCP(sockets *socketFactory) {
	s.tls = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}, GetCertificate: sockets.certificate.GetCertificate}
	s.h2 = h2tunnel.Server{Handle: s.serveH2, MaxStreams: tunnelStreams, IdleTimeout: tunnelIdleStranger}
	s.h1 = &http.Server{
		Handler: s.strangers, ErrorLog: stdlog.New(io.Discard, "", 0), MaxHeaderBytes: 32 << 10,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second,
	}
	s.probes = &handover{address: s.tcp.Addr(), conns: make(chan net.Conn, 16), done: make(chan struct{})}
	go func() { _ = s.h1.Serve(netutil.LimitListener(s.probes, 128)) }()
	go acceptLoop(s.tcp, s.serveTCP)
}

func (s *trustTunnel) startQUIC(socket net.PacketConn, pair func() (*mtls.Certificate, error)) error {
	config := http3.ConfigureTLSConfig(&mtls.Config{MinVersion: mtls.VersionTLS13, GetCertificate: func(*mtls.ClientHelloInfo) (*mtls.Certificate, error) { return pair() }})
	listener, e := quic.ListenEarly(socket, config, &quic.Config{
		Versions: []quic.Version{quic.Version1}, MaxIdleTimeout: tunnelIdleQUIC, MaxIncomingStreams: tunnelStreams, Allow0RTT: true,
		InitialStreamReceiveWindow: 1 << 20, InitialConnectionReceiveWindow: 4 << 20,
	})
	if e != nil {
		return e
	}
	s.quic = listener
	s.h3 = &http3.Server{Handler: mhttp.HandlerFunc(s.serveH3), IdleTimeout: tunnelIdleUser, MaxHeaderBytes: 16 << 10,
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			common.SetCongestionController(conn, "bbr", 0, "")
			session := &quicSession{conn: conn}
			timer := time.AfterFunc(tunnelIdleStranger, func() {
				if !session.known.Load() {
					_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
				}
			})
			context.AfterFunc(conn.Context(), func() { timer.Stop() })
			return context.WithValue(ctx, quicSessionKey{}, session)
		}}
	go func() { _ = s.h3.ServeListener(listener) }()
	return nil
}

func (s *trustTunnel) closeTCP() {
	if s.tcp != nil {
		_ = s.tcp.Close()
	}
}

// Close stops listening and ends the connections over QUIC; those over TCP end
// with the node's sockets.
func (s *trustTunnel) Close() error {
	s.closeTCP()
	if s.h1 != nil {
		_ = s.probes.Close()
		_ = s.h1.Close()
	}
	if s.quic != nil {
		_ = s.quic.Close()
		_ = s.h3.Close()
	}
	return nil
}

// update changes who may use the endpoint. The node closes the connections of
// the users it removes; the stream that their datagrams share is not one.
func (s *trustTunnel) update(users map[string]*user) {
	s.auth.set(users)
	s.mu.Lock()
	var removed []*datagramStream
	for d := range s.datagrams {
		if users[d.user] == nil {
			removed = append(removed, d)
		}
	}
	s.mu.Unlock()
	for _, d := range removed {
		_ = d.Close()
	}
}

func (s *trustTunnel) serveTCP(c net.Conn) {
	conn := tls.Server(h2tunnel.NewBatch(c), s.tls)
	_ = c.SetDeadline(time.Now().Add(tunnelHandshake))
	if conn.HandshakeContext(context.Background()) != nil {
		_ = c.Close()
		return
	}
	if conn.ConnectionState().NegotiatedProtocol == "h2" {
		s.h2.Serve(conn)
		return
	}
	s.probes.pass(conn)
}

func (s *trustTunnel) serveH2(stream *h2tunnel.Stream) {
	user, known := s.identify(stream.Method, stream.Header.Values("Proxy-Authorization"), stream.RemoteAddr())
	switch {
	case !known:
		stream.ServeHTTP(s.strangers)
	case user == "":
		_ = stream.Respond(http.StatusProxyAuthRequired, http.Header{"Proxy-Authenticate": {proxyRealm}}, true)
	default:
		stream.Trust(tunnelIdleUser)
		s.serve(stream, user, stream.Authority)
	}
}

func (s *trustTunnel) serveH3(w mhttp.ResponseWriter, r *mhttp.Request) {
	session := r.Context().Value(quicSessionKey{}).(*quicSession)
	user, known := s.identify(r.Method, r.Header.Values("Proxy-Authorization"), session.conn.RemoteAddr())
	switch {
	case !known:
		s.strangers.ServeHTTP(strangerWriter{w}, &http.Request{
			Method: r.Method, URL: r.URL, RequestURI: r.RequestURI, Host: r.Host, Header: http.Header(r.Header),
			Proto: r.Proto, ProtoMajor: r.ProtoMajor, ProtoMinor: r.ProtoMinor, Body: r.Body, ContentLength: r.ContentLength, RemoteAddr: r.RemoteAddr,
		})
	case user == "":
		w.Header().Set("Proxy-Authenticate", proxyRealm)
		w.WriteHeader(http.StatusProxyAuthRequired)
	default:
		session.known.Store(true)
		stream := &quicStream{writer: w, conn: session.conn}
		s.serve(stream, user, r.Host)
		if !stream.answered() {
			panic(mhttp.ErrAbortHandler) // which resets it; returning would answer 200
		}
	}
}

const proxyRealm = `Basic realm="Authorization Required"`

// identify returns who makes a request. Known is false for one that does not
// say, or that is not for a tunnel. The user is empty when the credentials are
// wrong: TrustTunnel's clients need the answer 407 to tell their user so, and
// nobody else sends any.
func (s *trustTunnel) identify(method string, credentials []string, from net.Addr) (user string, known bool) {
	if method != http.MethodConnect || len(credentials) == 0 {
		return "", false
	}
	name, password, ok := basicAuth(credentials[0])
	if ok && s.auth.Verify(name, password) {
		return name, true
	}
	source := from.String()
	if address, e := netip.ParseAddrPort(source); e == nil {
		source = address.Addr().Unmap().String()
	}
	s.node.logAdmission(refusedError{reason: "not a current user of this node"}, source, "tcp")
	return "", true
}

func basicAuth(value string) (name, password string, ok bool) {
	scheme, encoded, _ := strings.Cut(value, " ")
	if !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	decoded, e := base64.StdEncoding.DecodeString(encoded)
	if e != nil {
		return "", "", false
	}
	return strings.Cut(string(decoded), ":")
}

// tunnelStream is a request over either version of HTTP and, once it has been
// answered with 200, the connection that it asked for.
type tunnelStream interface {
	net.Conn
	CloseWrite() error
	Respond(status int, header http.Header, end bool) error
}

func (s *trustTunnel) serve(stream tunnelStream, user, authority string) {
	m := &C.Metadata{NetWork: C.TCP, Type: C.TRUSTTUNNEL, InName: s.node.tag, InUser: user}
	if source, e := netip.ParseAddrPort(stream.RemoteAddr().String()); e == nil {
		m.SrcIP, m.SrcPort = source.Addr().Unmap(), source.Port()
	}
	switch authority {
	case "_check": // whether the tunnel still works
		_ = stream.Respond(http.StatusOK, nil, true)
	case "_icmp":
		_ = stream.Respond(http.StatusNotImplemented, nil, true)
	case "_udp2":
		m.NetWork = C.UDP
		s.serveDatagrams(stream, m)
	default:
		if e := m.SetRemoteAddress(authority); e != nil || m.DstPort == 0 {
			_ = stream.Respond(http.StatusBadRequest, nil, true)
			return
		}
		s.tunnel.HandleTCPConn(&waitingConn{tunnelStream: stream}, m)
	}
}

// waitingConn is a client that sends nothing until it hears that its
// destination was reached, and that can tell its application why it was not.
type waitingConn struct {
	tunnelStream
	told atomic.Bool
}

func (c *waitingConn) connected() error {
	if c.told.Swap(true) {
		return nil
	}
	return c.Respond(http.StatusOK, nil, false)
}

// failed answers as TrustTunnel's own endpoint does. Its clients turn the
// warnings 301 and 302 into "unreachable" and "timed out", and every other
// failure into "refused".
func (c *waitingConn) failed(e error) {
	if c.told.Swap(true) {
		return
	}
	var refused refusedError
	var blocked blockedError
	var timeout net.Error
	switch {
	case errors.As(e, &refused):
		_ = c.Respond(http.StatusServiceUnavailable, nil, true)
	case errors.As(e, &blocked):
		_ = c.Respond(http.StatusForbidden, nil, true)
	default:
		warning := "300 - Connection failed for some reason"
		if errors.Is(e, syscall.EHOSTUNREACH) || errors.Is(e, syscall.ENETUNREACH) {
			warning = "301 - Destination host is unreachable"
		} else if errors.Is(e, context.DeadlineExceeded) || errors.As(e, &timeout) && timeout.Timeout() {
			warning = "302 - Connection timed out"
		}
		_ = c.Respond(http.StatusBadGateway, http.Header{"X-Warning": {warning}}, true)
	}
}

// datagramStream is the one stream that carries all datagrams of a client's
// connection. Whoever has an answer for the client leaves it here and goes on:
// what is there by the time that the stream can be written to is sent at once.
type datagramStream struct {
	tunnelStream
	ctx    context.Context // ends with the stream
	cancel context.CancelFunc
	user   string
	id     string

	mu      sync.Mutex
	closed  bool
	queue   []*buf.Buffer // each but the last is one full frame
	queued  int
	writing bool
}

func (s *trustTunnel) serveDatagrams(stream tunnelStream, m *C.Metadata) {
	d := &datagramStream{tunnelStream: stream, user: m.InUser, id: strconv.FormatUint(s.lastStream.Add(1), 36)}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	s.mu.Lock()
	s.datagrams[d] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.datagrams, d)
		s.mu.Unlock()
		_ = d.Close()
	}()
	if !s.auth.has(d.user) || stream.Respond(http.StatusOK, nil, false) != nil {
		return
	}
	sources := map[[18]byte]net.Addr{}
	to := *m
	in := bufio.NewReaderSize(stream, 4<<10)
	var header [datagramHeader + 1]byte
	for {
		if _, e := io.ReadFull(in, header[:]); e != nil {
			return
		}
		// A name of the application comes before the payload.
		name := int(header[datagramHeader])
		size := int64(binary.BigEndian.Uint32(header[:])) - int64(len(header)-4+name)
		if size < 0 || size > maxDatagram {
			return // and there is no telling where the next one begins
		}
		if _, e := in.Discard(name); e != nil {
			return
		}
		p := &tunnelPacket{stream: d, client: [18]byte(header[4:22])}
		if size > 0 {
			p.payload = buf.NewSize(int(size))
			if _, e := p.payload.ReadFullFrom(in, int(size)); e != nil {
				p.Drop()
				return
			}
		}
		if p.source = sources[p.client]; p.source == nil {
			if len(sources) >= 256 {
				clear(sources) // a new one is equal to the old
			}
			p.source = tunnelAddress(d.id + "/" + tunnelEndpoint(p.client).String())
			sources[p.client] = p.source
		}
		destination := tunnelEndpoint([18]byte(header[22:40]))
		to.DstIP, to.DstPort = destination.Addr(), destination.Port()
		s.tunnel.HandleUDPPacket(p, &to)
	}
}

// tunnelEndpoint reads an address, in which IPv4 follows twelve zero bytes, and
// a port.
func tunnelEndpoint(b [18]byte) netip.AddrPort {
	ip := netip.AddrFrom16([16]byte(b[:16]))
	if [12]byte(b[:12]) == [12]byte{} && ip != netip.IPv6Loopback() {
		ip = netip.AddrFrom4([4]byte(b[12:16]))
	}
	return netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(b[16:]))
}

// tunnelAddress tells the sources of datagrams apart: a client's streams may
// each have the same, and so may the devices behind it.
type tunnelAddress string

func (tunnelAddress) Network() string  { return "trusttunnel" }
func (a tunnelAddress) String() string { return string(a) }

// tunnelPacket is a datagram of a client, and answers it.
type tunnelPacket struct {
	stream  *datagramStream
	client  [18]byte // its address, as it came
	source  net.Addr // the same with the stream's name
	payload *buf.Buffer
}

func (p *tunnelPacket) Data() []byte {
	if p.payload == nil {
		return nil
	}
	return p.payload.Bytes()
}

func (p *tunnelPacket) Drop() {
	if p.payload != nil {
		p.payload.Release()
		p.payload = nil
	}
}

func (p *tunnelPacket) LocalAddr() net.Addr      { return p.source }
func (p *tunnelPacket) Context() context.Context { return p.stream.ctx }

// WriteBack sends an answer: from where it came to the client's address.
func (p *tunnelPacket) WriteBack(b []byte, from net.Addr) (int, error) {
	source := M.SocksaddrFromNet(from).Unwrap()
	var route [36]byte
	if source.IsIPv4() {
		ip := source.Addr.As4()
		copy(route[12:], ip[:])
	} else {
		ip := source.Addr.As16()
		copy(route[:], ip[:])
	}
	binary.BigEndian.PutUint16(route[16:], source.Port)
	copy(route[18:], p.client[:])
	return p.stream.send(&route, b)
}

// send queues a datagram for the client, or drops it as a full socket would.
func (d *datagramStream) send(route *[36]byte, payload []byte) (int, error) {
	var header [datagramHeader]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(route)+len(payload)))
	copy(header[4:], route[:])
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return 0, net.ErrClosed
	}
	size := len(header) + len(payload)
	if d.queued+size > maxDatagramWait {
		return 0, nil
	}
	d.queued += size
	for _, part := range [][]byte{header[:], payload} {
		for len(part) > 0 {
			if last := len(d.queue) - 1; last < 0 || d.queue[last].IsFull() {
				d.queue = append(d.queue, buf.NewSize(h2tunnel.MaxData))
			}
			n, _ := d.queue[len(d.queue)-1].Write(part)
			part = part[n:]
		}
	}
	if !d.writing {
		d.writing = true
		go d.flush()
	}
	return len(payload), nil
}

func (d *datagramStream) flush() {
	sent := 0
	for {
		d.mu.Lock()
		d.queued -= sent
		if len(d.queue) == 0 {
			d.queue, d.writing = nil, false
			d.mu.Unlock()
			return
		}
		frame := d.queue[0]
		d.queue[0] = nil
		d.queue = d.queue[1:]
		d.mu.Unlock()
		sent = frame.Len()
		_, e := d.Write(frame.Bytes())
		frame.Release()
		if e != nil {
			_ = d.Close()
		}
	}
}

func (d *datagramStream) Close() error {
	d.mu.Lock()
	d.closed = true
	for _, frame := range d.queue {
		d.queued -= frame.Len()
		frame.Release()
	}
	d.queue = nil
	d.mu.Unlock()
	d.cancel()
	return d.tunnelStream.Close()
}

type quicSessionKey struct{}

// quicSession is a client's QUIC connection, known once it has shown a
// subscriber's credentials.
type quicSession struct {
	conn  *quic.Conn
	known atomic.Bool
}

// quicStream is a request over HTTP/3 as a tunnelStream.
type quicStream struct {
	writer mhttp.ResponseWriter
	conn   *quic.Conn

	mu     sync.Mutex
	status int
	stream *http3.Stream // once answered with a tunnel
	ended  bool
	closed bool
}

func (s *quicStream) answered() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status != 0
}

func (s *quicStream) Respond(status int, header http.Header, end bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.status != 0 {
		return net.ErrClosed
	}
	s.status = status
	for name, values := range header {
		s.writer.Header()[name] = values
	}
	s.writer.WriteHeader(status)
	if !end { // otherwise the answer goes out when its handler returns
		s.stream = s.writer.(http3.HTTPStreamer).HTTPStream()
	}
	return nil
}

func (s *quicStream) open() (*http3.Stream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stream == nil {
		return nil, net.ErrClosed
	}
	return s.stream, nil
}

func (s *quicStream) Read(b []byte) (int, error) {
	stream, e := s.open()
	if e != nil {
		return 0, e
	}
	return stream.Read(b)
}

func (s *quicStream) Write(b []byte) (int, error) {
	stream, e := s.open()
	if e != nil {
		return 0, e
	}
	return stream.Write(b)
}

func (s *quicStream) CloseWrite() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stream == nil || s.closed {
		return net.ErrClosed
	}
	s.ended = true
	return s.stream.Close()
}

func (s *quicStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.stream == nil {
		return nil
	}
	code := quic.StreamErrorCode(http3.ErrCodeRequestCanceled)
	if s.ended {
		code = quic.StreamErrorCode(http3.ErrCodeNoError)
	} else {
		s.stream.CancelWrite(code)
	}
	s.stream.CancelRead(code)
	return nil
}

func (s *quicStream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *quicStream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

func (s *quicStream) SetDeadline(t time.Time) error {
	return errors.Join(s.SetReadDeadline(t), s.SetWriteDeadline(t))
}

func (s *quicStream) SetReadDeadline(t time.Time) error {
	stream, e := s.open()
	if e != nil {
		return os.ErrNoDeadline
	}
	return stream.SetReadDeadline(t)
}

func (s *quicStream) SetWriteDeadline(t time.Time) error {
	stream, e := s.open()
	if e != nil {
		return os.ErrNoDeadline
	}
	return stream.SetWriteDeadline(t)
}

// strangerWriter lets a handler of net/http answer over HTTP/3, whose library
// has its own copy of that package.
type strangerWriter struct{ mhttp.ResponseWriter }

func (w strangerWriter) Header() http.Header { return http.Header(w.ResponseWriter.Header()) }

// handover is a listener for connections that were accepted by another one.
type handover struct {
	address net.Addr
	conns   chan net.Conn
	done    chan struct{}
	once    sync.Once
}

func (h *handover) pass(c net.Conn) {
	select {
	case h.conns <- c:
	default:
		_ = c.Close()
	}
}

func (h *handover) Accept() (net.Conn, error) {
	select {
	case c := <-h.conns:
		return c, nil
	case <-h.done:
		return nil, net.ErrClosed
	}
}

func (h *handover) Close() error   { h.once.Do(func() { close(h.done) }); return nil }
func (h *handover) Addr() net.Addr { return h.address }
