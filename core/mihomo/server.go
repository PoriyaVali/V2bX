package mihomo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/sockopt"
	"github.com/PoriyaVali/V2bX/common/tlscert"
	"github.com/PoriyaVali/V2bX/conf"
	A "github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/auth"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	H "github.com/metacubex/mihomo/listener/http"
	I "github.com/metacubex/mihomo/listener/inbound"
	MTLS "github.com/metacubex/tls"
)

type managedServer struct {
	sockets *socketFactory
	inbound C.InboundListener
	start   func(C.Tunnel) (server, error)
	running server
	// update replaces the users of the running listener in place. It is nil
	// for protocols whose SDK authentication table is fixed when it starts.
	update func(map[string]*user) error
	// inner is the infrastructure the listener reaches on its own, keyed by
	// innerAddress: a ShadowTLS handshake server, a cover site.
	inner map[string]bool
	// leavesClients says that Close ends no connection of a client. The QUIC
	// library then leaves them to time out, which takes half a minute, and with
	// them whatever waits to be sent; only losing the socket ends them at once.
	leavesClients bool
}

// allowInner lets the listener reach address on its own.
func (s *managedServer) allowInner(address string) error {
	key, e := innerAddress(address)
	if e != nil {
		return e
	}
	if s.inner == nil {
		s.inner = map[string]bool{}
	}
	s.inner[key] = true
	return nil
}

func (s *managedServer) Listen(n *node) error {
	n.mu.Lock()
	t := &nodeTunnel{node: n, generation: n.generation, inner: s.inner}
	n.mu.Unlock()
	if s.inbound != nil {
		return s.inbound.Listen(t)
	}
	// Kept only when it started: an HTTP listener that could not bind comes
	// back as a typed nil, which Close would dereference.
	running, e := s.start(t)
	if e != nil {
		return e
	}
	s.running = running
	return nil
}
func (s *managedServer) Close() error {
	var e error
	if s.inbound != nil {
		e = s.inbound.Close()
	}
	if s.running != nil {
		e = s.running.Close()
	}
	s.sockets.Close()
	return e
}

// liveAuth authenticates HTTP and SOCKS clients against a table that membership
// changes replace while the listener runs. Every request and handshake reads
// the current table.
type liveAuth struct {
	table atomic.Pointer[map[string]string]
}

func newLiveAuth(users map[string]*user) *liveAuth { a := &liveAuth{}; a.set(users); return a }
func (a *liveAuth) set(users map[string]*user) {
	table := passwords(users)
	a.table.Store(&table)
}
func (a *liveAuth) Verify(u, p string) bool { v, ok := (*a.table.Load())[u]; return ok && v == p }
func (a *liveAuth) has(u string) bool       { _, ok := (*a.table.Load())[u]; return ok }
func (a *liveAuth) Users() []string {
	table := *a.table.Load()
	out := make([]string, 0, len(table))
	for k := range table {
		out = append(out, k)
	}
	return out
}
func passwords(users map[string]*user) map[string]string {
	out := make(map[string]string, len(users))
	for name, u := range users {
		out[name] = u.password
	}
	return out
}

type fixedStore struct{ a auth.Authenticator }

func (s *fixedStore) Authenticator() auth.Authenticator { return s.a }
func (*fixedStore) SetAuthenticator(auth.Authenticator) {
	panic("immutable server authentication store")
}

func (n *node) buildServer(users map[string]*user) (*managedServer, error) {
	sock := newSocketFactory()
	if n.info.SharesConnections() {
		sock.notSent = conf.DefaultSharedTCPNotSentLowat
	}
	s := &managedServer{sockets: sock}
	ip := n.options.ListenIP
	if ip == "" {
		ip = "::"
	}
	if net.ParseIP(ip) == nil {
		return nil, errors.New("ListenIP must be an IP address")
	}
	base := I.BaseOption{NameStr: n.tag, Listen: ip, Port: strconv.Itoa(n.info.Common.ServerPort), ListenConfigForAPI: sock}
	cert, key := "", ""
	if n.info.Security == 2 {
		return nil, errors.New("mihomo managed server does not yet translate panel REALITY settings")
	}
	if n.info.Security == 1 {
		if n.options.CertConfig == nil {
			return nil, errors.New("mihomo TLS server requires CertConfig")
		}
		certCfg := *n.options.CertConfig
		certCfg.ExpandPaths()
		switch certCfg.CertMode {
		case "none", "":
		case "file", "http", "dns", "self":
			cert, key = certCfg.CertFile, certCfg.KeyFile
			if cert == "" || key == "" {
				return nil, errors.New("mihomo TLS server requires server certificate and key paths")
			}
			loader, e := tlscert.NewForDomain(cert, key, certCfg.CertDomain, time.Second)
			if e != nil {
				return nil, fmt.Errorf("mihomo server certificate: %w", e)
			}
			sock.certificate = loader
		default:
			return nil, fmt.Errorf("unsupported TLS certificate mode %q", certCfg.CertMode)
		}
	}
	sock.certPath, sock.keyPath = cert, key
	// A validation-only listener is never bound. Nonempty placeholder users let
	// SDK validation run before the existing listener has to be closed.
	actual := users
	if len(actual) == 0 {
		actual = map[string]*user{"validation": {id: 1, uuid: "d7407d92-d2ec-4faa-94df-e93f715b7fbc", name: "validation", password: "validation"}}
	}
	protocol := n.info.Type
	if e := n.info.Mihomo.ValidateGateway(protocol); e != nil {
		return nil, e
	}
	if panel.GatewayType(protocol) != "" {
		if n.info.Security != panel.Tls || sock.certificate == nil {
			return nil, errors.New("gateway requires a TLS certificate")
		}
		protocol = "socks5"
	}
	switch protocol {
	case "http":
		addr := net.JoinHostPort(ip, base.Port)
		a := newLiveAuth(users)
		s.start = func(t C.Tunnel) (server, error) {
			return H.NewWithConfig(LC.AuthServer{Enable: true, Listen: addr, AuthStore: &fixedStore{a: a}, Certificate: cert, PrivateKey: key}, sock, t, A.WithInName(n.tag))
		}
		s.update = func(users map[string]*user) error { a.set(users); return nil }
	case "socks5":
		a := newLiveAuth(users)
		s.start = func(t C.Tunnel) (server, error) { return n.startSOCKS(sock, t, a, cert, key) }
		s.update = func(users map[string]*user) error { a.set(users); return nil }
	case "mieru":
		if n.info.Mihomo == nil {
			return nil, errors.New("missing mieru server settings")
		}
		if n.info.Security != 0 {
			return nil, errors.New("mieru does not use a TLS server certificate")
		}
		transport := n.info.Mihomo.Transport
		if transport == "" {
			transport = "TCP"
		}
		in, e := I.NewMieru(&I.MieruOption{BaseOption: base, Transport: transport, Users: passwords(actual), TrafficPattern: n.info.Mihomo.TrafficPattern})
		if e != nil {
			return nil, e
		}
		s.inbound = in
		s.update = func(users map[string]*user) error { return in.UpdateUsers(passwords(users)) }
	case "shadowquic":
		if n.info.Mihomo == nil {
			return nil, errors.New("missing shadowquic settings")
		}
		upstream, e := n.jlsUpstream()
		if e != nil {
			return nil, e
		}
		m := n.info.Mihomo
		in, e := I.NewShadowQuic(&I.ShadowQuicOption{BaseOption: base, Users: shadowQuicUsers(actual), PacketDialer: func(ctx context.Context, network, address string) (net.PacketConn, net.Addr, error) {
			return n.decoyDial(ctx, sock, network, address)
		}, JLSUpstream: upstream, ALPN: m.ALPN, QUICVersions: m.QUICVersions, ZeroRTT: m.ZeroRTT, CWND: m.CWND, BBRProfile: m.BBRProfile, ReceiveWindowConn: m.ReceiveWindowConn, ReceiveWindow: m.ReceiveWindow, DisableMTUDiscovery: m.DisableMTUDiscovery, MaxDatagramFrameSize: m.MaxDatagramFrameSize, CongestionController: m.CongestionController, Up: m.Up, Down: m.Down})
		if e != nil {
			return nil, e
		}
		s.inbound = in
		s.update = func(users map[string]*user) error { return in.UpdateUsers(shadowQuicUsers(users)) }
	case "sudoku":
		m := n.info.Mihomo
		if m == nil {
			return nil, errors.New("missing sudoku settings")
		}
		if n.info.Security != 0 {
			return nil, errors.New("sudoku does not use a TLS server certificate")
		}
		master, e := parseSudokuMaster(m.Key)
		if e != nil {
			return nil, e
		}
		option := I.SudokuOption{BaseOption: base, Key: master.public, AEADMethod: m.AEADMethod, PaddingMin: m.PaddingMin, PaddingMax: m.PaddingMax,
			TableType: m.TableType, EnablePureDownlink: m.EnablePureDownlink, CustomTable: m.CustomTable, CustomTables: m.CustomTables,
			DisableHTTPMask: m.HTTPMask != nil && !*m.HTTPMask, HTTPMaskMode: m.HTTPMaskMode, PathRoot: m.PathRoot, Users: master.users(actual)}
		if n.cover != nil {
			option.Fallback = n.cover.Addr()
			if e := s.allowInner(option.Fallback); e != nil {
				return nil, e
			}
		}
		in, e := I.NewSudoku(&option)
		if e != nil {
			return nil, e
		}
		s.inbound = in
		s.update = func(users map[string]*user) error { return in.UpdateUsers(master.users(users)) }
	case "snell":
		m := n.info.Mihomo
		if m == nil {
			return nil, errors.New("missing snell settings")
		}
		if n.info.Security != 0 {
			return nil, errors.New("snell does not use a TLS server certificate")
		}
		// Snell has no user identity; the ShadowTLS v3 handshake supplies it.
		o := m.ObfsOpts
		if o == nil || o.Mode != "shadow-tls" || o.Version != 3 || o.Host == "" {
			return nil, errors.New("a managed snell node needs obfs-opts mode shadow-tls, version 3 and a host")
		}
		dest := net.JoinHostPort(o.Host, "443")
		if opt := n.options.MihomoOptions; opt != nil && opt.ShadowTLSHandshake != "" {
			dest = opt.ShadowTLSHandshake
		}
		if _, _, e := net.SplitHostPort(dest); e != nil {
			return nil, fmt.Errorf("invalid ShadowTLS handshake server: %w", e)
		}
		if e := s.allowInner(dest); e != nil {
			return nil, e
		}
		version := m.Version
		if version == 0 {
			version = 4
		}
		in, e := I.NewSnell(&I.SnellOption{BaseOption: base, Version: version, UDP: version >= 3,
			ShadowTLS: I.ShadowTLS{Enable: true, Version: 3, StrictMode: true, Handshake: I.ShadowTLSHandshakeOptions{Dest: dest}},
			Users:     passwords(actual)})
		if e != nil {
			return nil, e
		}
		s.inbound = in
		s.update = func(users map[string]*user) error { return in.UpdateUsers(passwords(users)) }
	case "vmess", "vless":
		v := n.info.VAllss
		if v == nil {
			return nil, errors.New("missing VMess/VLESS settings")
		}
		path, service, e := transportOptions(v.Network, v.NetworkSettings)
		if e != nil {
			return nil, e
		}
		if v.TlsSettings.Ech != "" || v.Encryption != "" {
			return nil, errors.New("panel ECH/VLESS encryption translation is not supported by the mihomo core")
		}
		if n.info.Type == "vmess" {
			var u []I.VmessUser
			for name, v := range actual {
				u = append(u, I.VmessUser{Username: name, UUID: v.uuid})
			}
			s.inbound, e = I.NewVmess(&I.VmessOption{BaseOption: base, Users: u, Certificate: cert, PrivateKey: key, WsPath: path, GrpcServiceName: service})
		} else {
			var u []I.VlessUser
			for name, u0 := range actual {
				u = append(u, I.VlessUser{Username: name, UUID: u0.uuid, Flow: v.Flow})
			}
			s.inbound, e = I.NewVless(&I.VlessOption{BaseOption: base, AllowInsecure: n.info.Security == 0, Users: u, Certificate: cert, PrivateKey: key, WsPath: path, GrpcServiceName: service})
		}
		if e != nil {
			return nil, e
		}
	case "trojan":
		if n.info.Trojan == nil {
			return nil, errors.New("missing trojan settings")
		}
		path, service, e := transportOptions(n.info.Trojan.Network, n.info.Trojan.NetworkSettings)
		if e != nil {
			return nil, e
		}
		var u []I.TrojanUser
		for name, v := range actual {
			u = append(u, I.TrojanUser{Username: name, Password: v.password})
		}
		s.inbound, e = I.NewTrojan(&I.TrojanOption{BaseOption: base, Users: u, Certificate: cert, PrivateKey: key, WsPath: path, GrpcServiceName: service})
		if e != nil {
			return nil, e
		}
	case "anytls":
		if n.info.AnyTls == nil {
			return nil, errors.New("missing AnyTLS settings")
		}
		if n.info.AnyTls.TlsSettings.Ech != "" {
			return nil, errors.New("panel AnyTLS ECH translation is not supported")
		}
		u := map[string]string{}
		for name, v := range actual {
			u[name] = v.password
		}
		var e error
		s.inbound, e = I.NewAnyTLS(&I.AnyTLSOption{BaseOption: base, Users: u, Certificate: cert, PrivateKey: key, PaddingScheme: strings.Join(n.info.AnyTls.PaddingScheme, "\n")})
		if e != nil {
			return nil, e
		}
	case "hysteria2":
		v := n.info.Hysteria2
		if v == nil {
			return nil, errors.New("missing Hysteria2 settings")
		}
		u := map[string]string{}
		for name, v := range actual {
			u[name] = v.password
		}
		var e error
		s.leavesClients = true
		s.inbound, e = I.NewHysteria2(&I.Hysteria2Option{BaseOption: base, Users: u, Certificate: cert, PrivateKey: key, Obfs: v.ObfsType, ObfsPassword: v.ObfsPassword, IgnoreClientBandwidth: v.Ignore_Client_Bandwidth, Up: bandwidth(v.UpMbps), Down: bandwidth(v.DownMbps)})
		if e != nil {
			return nil, e
		}
	case "tuic":
		v := n.info.Tuic
		if v == nil {
			return nil, errors.New("missing TUIC settings")
		}
		u := map[string]string{}
		for _, v := range actual {
			u[v.uuid] = v.password
		}
		var e error
		s.leavesClients = true
		s.inbound, e = I.NewTuic(&I.TuicOption{BaseOption: base, Allow0RTT: &v.ZeroRTTHandshake, Users: u, Certificate: cert, PrivateKey: key, CongestionController: v.CongestionControl})
		if e != nil {
			return nil, e
		}
	case "trusttunnel":
		if sock.certificate == nil {
			return nil, errors.New("trusttunnel requires a TLS certificate")
		}
		a := newLiveAuth(users)
		var running *trustTunnel
		s.start = func(t C.Tunnel) (server, error) {
			var e error
			if running, e = n.startTrustTunnel(sock, t, a, cert, key); e != nil {
				return nil, e
			}
			return running, nil
		}
		s.update = func(users map[string]*user) error { running.update(users); return nil }
	default:
		return nil, errors.New("unsupported mihomo server protocol")
	}
	return s, nil
}
func shadowQuicUsers(users map[string]*user) []I.ShadowQuicUser {
	out := make([]I.ShadowQuicUser, 0, len(users))
	for name, v := range users {
		out = append(out, I.ShadowQuicUser{Username: name, Password: v.password})
	}
	return out
}
func bandwidth(mbps int) string {
	if mbps == 0 {
		return ""
	}
	return strconv.Itoa(mbps) + " mbps"
}
func transportOptions(network string, raw json.RawMessage) (path, service string, err error) {
	switch network {
	case "", "tcp":
		// The listeners have no HTTP header over TCP. The subscription's
		// clients send one, and the node would look up while refusing them all.
		if panel.TCPHeaderHTTP(raw) {
			err = errors.New("the mihomo core cannot serve TCP with an HTTP header; set Core to xray for this node")
		}
		return
	case "ws", "grpc":
		var v struct {
			Path    string `json:"path"`
			Service string `json:"serviceName"`
			Host    string `json:"host"`
		}
		if len(raw) > 0 {
			if err = json.Unmarshal(raw, &v); err != nil {
				return
			}
		}
		if network == "ws" {
			path = v.Path
			if path == "" {
				path = "/"
			}
		} else {
			service = v.Service
			if service == "" {
				err = errors.New("gRPC serviceName is required")
			}
		}
		return
	default:
		err = fmt.Errorf("mihomo managed server transport %q is unsupported", network)
		return
	}
}

// socketFactory owns accepted sockets as well as listening sockets, including
// clients still in a TLS/protocol handshake when the node is retired.
type socketFactory struct {
	certPath, keyPath string
	certificate       *tlscert.Loader
	notSent           int // what may queue unsent on a subscriber's connection
	mu                sync.Mutex
	closed            bool
	items             map[ioCloser]struct{}
}
type ioCloser interface{ Close() error }

func newSocketFactory() *socketFactory {
	return &socketFactory{notSent: conf.DefaultTCPNotSentLowat, items: map[ioCloser]struct{}{}}
}
func (s *socketFactory) add(c ioCloser) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = c.Close()
		return false
	}
	s.items[c] = struct{}{}
	s.mu.Unlock()
	return true
}

// drop closes the connections of the clients that gone names by their address.
func (s *socketFactory) drop(gone func(client netip.AddrPort) bool) {
	s.mu.Lock()
	var items []*trackedConn
	for c := range s.items {
		if conn, ok := c.(*trackedConn); ok && gone(clientAddress(conn.RemoteAddr())) {
			items = append(items, conn)
		}
	}
	s.mu.Unlock()
	for _, c := range items {
		_ = c.Close()
	}
}

// clientAddress is addr as a socket's address, or nothing if it is none.
func clientAddress(addr net.Addr) netip.AddrPort {
	if a, ok := addr.(interface{ AddrPort() netip.AddrPort }); ok {
		return netip.AddrPortFrom(a.AddrPort().Addr().Unmap(), a.AddrPort().Port())
	}
	return netip.AddrPort{}
}
func (s *socketFactory) remove(c ioCloser) { s.mu.Lock(); delete(s.items, c); s.mu.Unlock() }
func (s *socketFactory) Close() {
	s.mu.Lock()
	s.closed = true
	items := make([]ioCloser, 0, len(s.items))
	for c := range s.items {
		items = append(items, c)
	}
	s.mu.Unlock()
	for _, c := range items {
		_ = c.Close()
	}
}

// keepAlive and tuneTCP are what the sing and xray cores do to a node's
// connections: see DefaultTCPKeepAliveIdle, DefaultTCPNotSentLowat and
// TCPCongestionName in conf.
var keepAlive = net.KeepAliveConfig{Enable: true, Idle: conf.DefaultTCPKeepAliveIdle * time.Second, Interval: conf.DefaultTCPKeepAliveInterval * time.Second, Count: 8}

func tuneTCP(c net.Conn, notSent int) {
	sockopt.SetNotSentLowat(c, notSent)
	sockopt.SetCongestion(c, "bbr")
}

func (s *socketFactory) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	l, e := (&net.ListenConfig{KeepAliveConfig: keepAlive}).Listen(ctx, network, address)
	if e != nil {
		return nil, e
	}
	t := &trackedListener{Listener: l, owner: s}
	if !s.add(t) {
		return nil, net.ErrClosed
	}
	return t, nil
}
func (s *socketFactory) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	c, e := new(net.ListenConfig).ListenPacket(ctx, network, address)
	if e != nil {
		return nil, e
	}
	udp, ok := c.(*net.UDPConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("%s is not a UDP socket", network)
	}
	t := &trackedPacket{UDPConn: udp, owner: s}
	if !s.add(t) {
		return nil, net.ErrClosed
	}
	return t, nil
}

type trackedListener struct {
	net.Listener
	owner *socketFactory
}

func (l *trackedListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e != nil {
		return nil, e
	}
	tuneTCP(c, l.owner.notSent)
	t := &trackedConn{Conn: c, owner: l.owner}
	if !l.owner.add(t) {
		return nil, net.ErrClosed
	}
	return t, nil
}
func (l *trackedListener) Close() error { e := l.Listener.Close(); l.owner.remove(l); return e }

type trackedConn struct {
	net.Conn
	owner *socketFactory
}

func (c *trackedConn) Close() error  { e := c.Conn.Close(); c.owner.remove(c); return e }
func (c *trackedConn) Upstream() any { return c.Conn }

func (c *trackedConn) CloseWrite() error {
	if writer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return errors.ErrUnsupported
}

// trackedPacket keeps the methods of its UDP socket. The QUIC library looks for
// them: with them it hands the kernel a batch of packets at a time (GSO), reads
// in batches and enlarges the socket's buffers; behind a plain net.PacketConn it
// makes one system call for every packet of 1.2 KB, and a burst from a client
// overflows a buffer of 200 KB.
type trackedPacket struct {
	*net.UDPConn
	owner *socketFactory
}

func (c *trackedPacket) Close() error { e := c.UDPConn.Close(); c.owner.remove(c); return e }

// Decoy packets are node infrastructure, kept outside the user traffic ledger.
// Only the configured JLS endpoint can be reached through this callback.
// jlsUpstream is the real QUIC site a ShadowQUIC listener hands probers to:
// MihomoOptions.JLSUpstream when config.json sets it, otherwise the SNI the
// panel gives the clients, on port 443, as Snell's ShadowTLS uses its host.
// A node created in the panel used to refuse to start until the operator
// wrote an upstream into config.json by hand.
func (n *node) jlsUpstream() (I.ShadowQuicJLSUpstream, error) {
	if opt := n.options.MihomoOptions; opt != nil && opt.JLSUpstream.Addr != "" {
		if _, _, e := net.SplitHostPort(opt.JLSUpstream.Addr); e != nil {
			return I.ShadowQuicJLSUpstream{}, errors.New("invalid ShadowQUIC JLS upstream address")
		}
		return I.ShadowQuicJLSUpstream{Addr: opt.JLSUpstream.Addr, SNI: opt.JLSUpstream.SNI}, nil
	}
	host := ""
	if n.info.Mihomo != nil {
		host = strings.TrimSpace(n.info.Mihomo.ServerName)
	}
	if host == "" || net.ParseIP(host) != nil {
		return I.ShadowQuicJLSUpstream{}, errors.New("shadowquic needs a real QUIC site for probers: set the node's SNI to that site's domain in the panel, or MihomoOptions.JLSUpstream.Addr in config.json")
	}
	return I.ShadowQuicJLSUpstream{Addr: net.JoinHostPort(host, "443"), SNI: host}, nil
}

func (n *node) decoyDial(ctx context.Context, sockets *socketFactory, network, address string) (net.PacketConn, net.Addr, error) {
	if network != "udp" && network != "udp4" && network != "udp6" {
		return nil, nil, errors.New("JLS requires UDP")
	}
	if upstream, e := n.jlsUpstream(); e != nil || address != upstream.Addr {
		return nil, nil, errors.New("unexpected JLS endpoint")
	}
	m := &C.Metadata{}
	if e := m.SetRemoteAddress(address); e != nil {
		return nil, nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(n.config.DialTimeout)*time.Second)
	defer cancel()
	remote, e := n.destination(ctx, m)
	if e != nil {
		return nil, nil, e
	}
	addr, e := net.ResolveUDPAddr(network, remote)
	if e != nil {
		return nil, nil, e
	}
	local := n.options.SendIP
	if local == "" {
		if addr.IP.To4() != nil {
			local = "0.0.0.0"
		} else {
			local = "::"
		}
	}
	pc, e := sockets.ListenPacket(ctx, network, net.JoinHostPort(local, "0"))
	if e != nil {
		return nil, nil, e
	}
	return pc, addr, nil
}

// The host authorizes only its configured server key pair. Keep renewal scoped
// to this node and return immutable certificates to concurrent handshakes.
func (s *socketFactory) TLSKeyPairLoader(certPath, keyPath string) (func() (*MTLS.Certificate, error), error) {
	if certPath != s.certPath || keyPath != s.keyPath || certPath == "" || keyPath == "" || s.certificate == nil {
		return nil, errors.New("unconfigured server certificate path")
	}
	return func() (*MTLS.Certificate, error) {
		pair, e := s.certificate.GetCertificate(nil)
		if e != nil {
			return nil, e
		}
		return &MTLS.Certificate{Certificate: pair.Certificate, PrivateKey: pair.PrivateKey,
			OCSPStaple: pair.OCSPStaple, SignedCertificateTimestamps: pair.SignedCertificateTimestamps, Leaf: pair.Leaf}, nil
	}, nil
}
