package mihomo

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/PoriyaVali/V2bX/common/counter"
	"github.com/PoriyaVali/V2bX/common/format"
	"github.com/PoriyaVali/V2bX/common/rate"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/PoriyaVali/V2bX/limiter"
	C "github.com/metacubex/mihomo/constant"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type nodeTunnel struct {
	*node
	generation uint64
	// inner is the endpoints the listener may reach on its own (relayInner).
	inner map[string]bool
}

func (t *nodeTunnel) HandleTCPConn(c net.Conn, m *C.Metadata) {
	if m != nil && m.Type == C.INNER {
		t.relayInner(c, m)
		return
	}
	t.handleTCP(c, m, t.generation)
}
func (t *nodeTunnel) HandleUDPPacket(p C.UDPPacket, m *C.Metadata) {
	if m == nil {
		p.Drop()
		return
	}
	t.mu.Lock()
	stale := t.closed || t.reloading || t.generation != t.node.generation
	if stale {
		t.mu.Unlock()
		p.Drop()
		return
	}
	select {
	case t.packets <- udpJob{packet: p, metadata: *m, generation: t.generation}:
	default:
		p.Drop()
	}
	t.mu.Unlock()
}

var _ C.Tunnel = (*nodeTunnel)(nil)

func (n *node) admit(m *C.Metadata, generation uint64, source string) (*flow, *counter.TrafficStorage, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || n.reloading || generation != n.generation {
		return nil, nil, net.ErrClosed
	}
	u := n.users[m.InUser]
	if u == nil {
		return nil, nil, refusedError{reason: "not a current user of this node"}
	}
	userTag := format.UserTag(n.tag, u.uuid)
	if v, ok := n.limiter.UserLimitInfo.Load(userTag); ok {
		limit := v.(*limiter.UserLimitInfo).DeviceLimit.Load()
		if limit > 0 && u.sourceFlows[source] == 0 && int64(len(u.sourceFlows)) >= limit {
			return nil, nil, refusedError{uid: u.id, reason: deviceLimitReason(limit)}
		}
	}
	if n.limiter.MaxConns > 0 && u.activeConns >= n.limiter.MaxConns {
		return nil, nil, refusedError{uid: u.id, reason: "connection limit (" + strconv.Itoa(n.limiter.MaxConns) + ") reached"}
	}
	if _, reject := n.limiter.CheckLimit(userTag, source, m.NetWork == C.TCP, true); reject {
		return nil, nil, refusedError{uid: u.id, reason: "device limit reached on the user's other nodes"}
	}
	ctx, cancel := context.WithCancel(n.ctx)
	f := &flow{user: u, source: source, client: netip.AddrPortFrom(m.SrcIP.Unmap(), m.SrcPort), ctx: ctx, cancel: cancel, done: make(chan struct{})}
	n.flows[f] = struct{}{}
	u.activeConns++
	if u.sourceFlows == nil {
		u.sourceFlows = map[string]int{}
	}
	u.sourceFlows[source]++
	s := u.devices[source]
	if s == nil {
		s = &counter.TrafficStorage{}
		u.devices[source] = s
	}
	return f, s, nil
}
func (n *node) markControlFlow(f *flow) {
	n.mu.Lock()
	if !f.control {
		f.control = true
		if _, ok := n.flows[f]; ok && f.user.activeConns > 0 {
			f.user.activeConns--
		}
	}
	n.mu.Unlock()
}
func (n *node) finish(f *flow) {
	f.close()
	n.mu.Lock()
	if _, ok := n.flows[f]; ok {
		delete(n.flows, f)
		if !f.control && f.user.activeConns > 0 {
			f.user.activeConns--
		}
		if c := f.user.sourceFlows[f.source] - 1; c <= 0 {
			delete(f.user.sourceFlows, f.source)
		} else {
			f.user.sourceFlows[f.source] = c
		}
	}
	n.mu.Unlock()
	if f.onFinish != nil {
		f.onFinish()
	}
	close(f.done)
}
func (n *node) dialer(network string) (*net.Dialer, error) {
	d := &net.Dialer{Timeout: time.Duration(n.config.DialTimeout) * time.Second, KeepAliveConfig: keepAlive}
	if ip := n.options.SendIP; ip != "" {
		addr := net.ParseIP(ip)
		if addr == nil {
			return nil, errors.New("SendIP must be an IP address")
		}
		if network == "tcp" {
			d.LocalAddr = &net.TCPAddr{IP: addr}
		} else {
			d.LocalAddr = &net.UDPAddr{IP: addr}
		}
	}
	return d, nil
}

// destinations returns the permitted addresses of a flow's target, in resolver
// order. Callers dial these checked addresses, avoiding a second DNS
// lookup/rebinding gap.
func (n *node) destinations(ctx context.Context, m *C.Metadata) ([]netip.Addr, error) {
	if !m.Valid() || m.DstPort == 0 {
		return nil, errors.New("invalid destination")
	}
	host := m.String()
	if n.limiter.CheckDomainRule(host) {
		return nil, blockedError{"a panel rule blocks the domain"}
	}
	if blocked, _ := n.limiter.CheckDestinationRule(host, m.DstPort); blocked {
		return nil, blockedError{"a panel rule blocks the destination"}
	}
	var ips []netip.Addr
	if m.Host != "" {
		var e error
		ips, e = n.lookup(ctx, "ip", m.Host)
		if e != nil {
			return nil, e
		}
	} else {
		ips = []netip.Addr{m.DstIP}
	}
	var permitted []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if !n.config.AllowPrivateDestinations && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || !ip.IsGlobalUnicast()) {
			continue
		}
		if blocked, _ := n.limiter.CheckDestinationRule(ip.String(), m.DstPort); blocked {
			continue
		}
		permitted = append(permitted, ip)
	}
	if len(permitted) == 0 {
		// Every address was private (AllowPrivateDestinations is off) or
		// matched a rule.
		return nil, blockedError{"no permitted destination address (private addresses and panel rules)"}
	}
	return permitted, nil
}
func (n *node) destination(ctx context.Context, m *C.Metadata) (string, error) {
	ips, e := n.destinations(ctx, m)
	if e != nil {
		return "", e
	}
	return net.JoinHostPort(ips[0].String(), strconv.Itoa(int(m.DstPort))), nil
}

// dialTCP connects to the first reachable checked address. As net.Dialer does
// for a host name, an unreachable address family delays the other one by
// 300 ms instead of failing the connection.
func (n *node) dialTCP(ctx context.Context, ips []netip.Addr, port uint16) (net.Conn, error) {
	if n.gateway != nil {
		// Keep the address checked by destinations. Never fall back to a
		// direct connection (or resolve the original name a second time).
		for _, ip := range ips {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			c, e := n.gateway.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: ip, DstPort: port})
			if e == nil {
				return c, nil
			}
		}
		return nil, errGatewayDial
	}
	d, e := n.dialer("tcp")
	if e != nil {
		return nil, e
	}
	conn, e := N.DialParallel(ctx, checkedDialer{d}, N.NetworkTCP, M.SocksaddrFrom(ips[0], port), ips, ips[0].Is6(), 0)
	if e != nil {
		return nil, e
	}
	tuneTCP(conn, conf.DefaultTCPNotSentLowat)
	return conn, nil
}

// checkedDialer dials only addresses that destinations has already checked.
type checkedDialer struct{ *net.Dialer }

func (d checkedDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.Dialer.DialContext(ctx, network, destination.String())
}
func (checkedDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.ErrUnsupported
}
func sourceIP(m *C.Metadata, c net.Conn) (string, error) {
	if m.SrcIP.IsValid() {
		return m.SrcIP.Unmap().String(), nil
	}
	if c != nil {
		host, _, e := net.SplitHostPort(c.RemoteAddr().String())
		if e == nil {
			if ip, e := netip.ParseAddr(host); e == nil {
				return ip.Unmap().String(), nil
			}
		}
	}
	return "", errors.New("missing client source address")
}
func (n *node) handleTCP(client net.Conn, m *C.Metadata, generation uint64) {
	defer client.Close()
	if m == nil {
		return
	}
	// Of the protocols that tell the client whether its destination was
	// reached, the libraries say so before they hand over the connection, all
	// but TrustTunnel's.
	waiting, _ := client.(*waitingConn)
	failed := func(e error) {
		if waiting != nil {
			waiting.failed(e)
		}
	}
	source, e := sourceIP(m, client)
	if e != nil {
		return
	}
	f, device, e := n.admit(m, generation, source)
	if e != nil {
		failed(e)
		n.logAdmission(e, source, "tcp")
		return
	}
	defer n.finish(f)
	if waiting == nil {
		client = &closableConn{Conn: client}
	}
	if !f.attach(client) {
		return
	}
	client, refused := n.sniffTCP(client, m)
	if refused {
		n.logDestination(blockedError{"a panel rule blocks the sniffed protocol or domain"}, f.user.id, source, "tcp", m)
		return
	}
	ctx, cancel := context.WithTimeout(f.ctx, time.Duration(n.config.DialTimeout)*time.Second)
	defer cancel()
	ips, e := n.destinations(ctx, m)
	if e != nil {
		failed(e)
		n.logDestination(e, f.user.id, source, "tcp", m)
		return
	}
	remote, e := n.dialTCP(ctx, ips, m.DstPort)
	if e != nil {
		failed(e)
		n.logDestination(e, f.user.id, source, "tcp", m)
		return
	}
	if n.gateway != nil {
		remote = &closableConn{Conn: remote}
	}
	n.logAccepted(f.user.id, source, "tcp", m)
	if !f.attach(remote) || waiting != nil && waiting.connected() != nil {
		return
	}
	limited := rate.NewConnRateLimiter(client, n.limiter.RateLimiter(format.UserTag(n.tag, f.user.uuid)))
	if !f.attach(limited) {
		return
	}
	metered := counter.NewConnCounter(limited, &f.user.traffic, device)
	done := make(chan struct{})
	// sing's copy, as on the sing core: a connection with nothing to say waits
	// with one small buffer, and busy ones share a pool of large ones. io.Copy
	// makes two of 32 KB for every connection and keeps them until it is over.
	go func() {
		_, err := bufio.Copy(remote, metered)
		if err != nil || !closeWrite(remote) {
			f.close()
		}
		close(done)
	}()
	_, err := bufio.Copy(metered, remote)
	if err != nil || !closeWrite(client) {
		f.close()
	}
	<-done
}

// closableConn is a connection of the library that Close ends while something is
// written to it.
//
// A TCP connection lets go of a write when it is closed. Some of the library's do
// not: a QUIC stream of Hysteria2 forgets the write, which then never returns, not
// even when the client is gone, and its flow counted as a device for as long as
// the node ran; Snell waits for it before it closes. All of them give a write up
// at its deadline.
type closableConn struct {
	net.Conn
	writes atomic.Int32
	closed atomic.Bool
}

func (c *closableConn) Write(b []byte) (int, error) {
	c.writes.Add(1)
	defer c.writes.Add(-1)
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func (c *closableConn) Close() error {
	c.closed.Store(true)
	if c.writes.Load() > 0 {
		_ = c.Conn.SetWriteDeadline(time.Now())
	}
	return c.Conn.Close()
}

func (c *closableConn) CloseWrite() error {
	if writer, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return errors.ErrUnsupported
}

// A TCP FIN ends one direction. Keep the other direction alive for protocols
// that expose half-close, including servers that respond only after request EOF.
// Never unwrap a multiplexed connection to close its shared transport.
func closeWrite(c net.Conn) bool {
	if writer, ok := c.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite() == nil
	}
	return false
}

// packetAddress is one of a packet's addresses: that of a socket, or whatever
// a protocol tells its sessions apart by.
type packetAddress struct {
	socket        netip.AddrPort
	network, name string
}

func packetEndpoint(addr net.Addr) packetAddress {
	switch a := addr.(type) {
	case nil:
		return packetAddress{}
	case *net.UDPAddr:
		socket := a.AddrPort()
		return packetAddress{socket: netip.AddrPortFrom(socket.Addr().Unmap(), socket.Port())}
	}
	return packetAddress{network: addr.Network(), name: addr.String()}
}

// udpKey finds the flow of a packet.
type udpKey struct {
	generation      uint64
	user            string
	source, inbound packetAddress
	host            string // or else the address in destination
	destination     netip.AddrPort
}

type udpFlow struct {
	*flow
	key      udpKey
	metadata C.Metadata
	conn     net.Conn    // set by runUDP before it starts reading or writing
	packet   C.UDPPacket // the flow's first, dropped; it answers the client
	device   *counter.TrafficStorage
	limiter  *rate.LiveLimiter
	send     chan *buf.Buffer
	sniff    *packetSniff // while the first packets are sniffed; UDP worker only
}

func (n *node) udpWorker() {
	defer n.workers.Done()
	for {
		select {
		case <-n.ctx.Done():
			for {
				select {
				case j := <-n.packets:
					j.packet.Drop()
				default:
					return
				}
			}
		case j := <-n.packets:
			n.sendUDP(j)
		}
	}
}
func (n *node) sendUDP(j udpJob) {
	m, p := &j.metadata, j.packet
	size := int64(len(p.Data()))
	if n.queuedBytes.Add(size) > 16*1024*1024 {
		n.queuedBytes.Add(-size)
		p.Drop()
		return
	}
	owned := true
	payload := buf.NewSize(int(size))
	defer func() {
		if owned {
			n.queuedBytes.Add(-size)
			payload.Release()
		}
	}()
	_, _ = payload.Write(p.Data())
	// A dropped packet gives its buffer back and still answers its sender. A
	// flow keeps its first packet to answer with, so one dropped at the end
	// held 16 KB for every name a user had looked up in the last minutes.
	p.Drop()
	source, e := sourceIP(m, nil)
	if e != nil {
		return
	}
	// SDK packet addresses carry logical session IDs; the IP metadata alone
	// collapses separate UDP-over-stream connections into the same NAT entry.
	key := udpKey{generation: j.generation, user: m.InUser, source: packetEndpoint(p.LocalAddr()), host: m.Host, destination: netip.AddrPortFrom(m.DstIP, m.DstPort)}
	if m.Host != "" {
		key.destination = netip.AddrPortFrom(netip.Addr{}, m.DstPort)
	}
	if p.LocalAddr() == nil {
		key.source = packetAddress{socket: netip.AddrPortFrom(m.SrcIP, m.SrcPort)}
	}
	if inbound, ok := p.(C.UDPPacketInAddr); ok {
		key.inbound = packetEndpoint(inbound.InAddr())
	}
	n.mu.Lock()
	uf := n.udp[key]
	valid := !n.closed && !n.reloading && j.generation == n.generation
	n.mu.Unlock()
	if !valid {
		return
	}
	if uf == nil {
		f, device, e := n.admit(m, j.generation, source)
		if e != nil {
			n.logAdmission(e, source, "udp")
			return
		}
		uf = &udpFlow{flow: f, key: key, metadata: *m, packet: p, device: device, limiter: n.limiter.RateLimiter(format.UserTag(n.tag, f.user.uuid)), send: make(chan *buf.Buffer, 64)}
		// A "udp" protocol rule refuses every UDP flow, as on the sing core.
		if n.limiter.CheckProtocolRule("udp") {
			n.logDestination(blockedError{"a panel rule blocks UDP"}, f.user.id, source, "udp", m)
			n.finish(f)
			return
		}
		if n.sniffs(m) {
			uf.sniff = &packetSniff{}
			if n.sniffPacket(uf, payload.Bytes()) {
				n.logDestination(blockedError{"a panel rule blocks the sniffed protocol or domain"}, f.user.id, source, "udp", m)
				n.finish(f)
				return
			}
		}
		n.mu.Lock()
		if n.closed || n.reloading || j.generation != n.generation {
			n.mu.Unlock()
			n.finish(f)
			return
		}
		n.udp[key] = uf
		n.mu.Unlock()
		if owner, ok := p.(interface{ bindFlow(*flow) bool }); ok && !owner.bindFlow(f) {
			n.mu.Lock()
			delete(n.udp, key)
			n.mu.Unlock()
			n.finish(f)
			return
		}
		// The flow resolves and dials on its own goroutine. This worker carries
		// every packet of the node: a slow lookup here stalled all of them.
		go n.runUDP(uf)
	} else if uf.sniff != nil && n.sniffPacket(uf, payload.Bytes()) {
		// The rest of a split QUIC ClientHello named a refused domain.
		uf.close()
		return
	}
	uf.mu.Lock()
	if !uf.closed {
		select {
		case uf.send <- payload:
			owned = false
		default:
		}
	}
	uf.mu.Unlock()
}
func (n *node) runUDP(f *udpFlow) {
	if e := n.connectUDP(f); e != nil {
		n.logDestination(e, f.user.id, f.source, "udp", &f.metadata)
		f.close()
		n.endUDP(f)
		return
	}
	n.logAccepted(f.user.id, f.source, "udp", &f.metadata)
	readDone := make(chan struct{})
	go func() { n.readUDP(f); f.close(); close(readDone) }()
	for {
		select {
		case <-f.ctx.Done():
			f.close()
			<-readDone
			n.endUDP(f)
			return
		case payload := <-f.send:
			size := int64(payload.Len())
			e := f.limiter.WaitContext(f.ctx, size)
			if e == nil {
				var count int
				_ = f.conn.SetWriteDeadline(time.Now().Add(time.Duration(n.config.DialTimeout) * time.Second))
				count, e = f.conn.Write(payload.Bytes())
				f.user.traffic.UpCounter.Add(int64(count))
				f.device.UpCounter.Add(int64(count))
			}
			payload.Release()
			n.queuedBytes.Add(-size)
			if e != nil {
				f.close()
				continue
			}
			// Uploads keep the mapping alive as replies do. A flow that only
			// sent expired after UDPTimeout and returned from a new port.
			_ = f.conn.SetReadDeadline(time.Now().Add(time.Duration(n.config.UDPTimeout) * time.Second))
		}
	}
}

// connectUDP resolves and dials a new flow's destination. Its packets wait in
// f.send meanwhile; closing the flow cancels the lookup.
func (n *node) connectUDP(f *udpFlow) error {
	ctx, cancel := context.WithTimeout(f.ctx, time.Duration(n.config.DialTimeout)*time.Second)
	defer cancel()
	addr, e := n.destination(ctx, &f.metadata)
	if e != nil {
		return e
	}
	c, e := n.dialUDP(ctx, addr)
	if e != nil {
		return e
	}
	if !f.attach(c) {
		return net.ErrClosed
	}
	f.conn = c
	return nil
}

// endUDP releases a closed flow once nothing can queue to it or read for it.
func (n *node) endUDP(f *udpFlow) {
	for draining := true; draining; {
		select {
		case payload := <-f.send:
			n.queuedBytes.Add(-int64(payload.Len()))
			payload.Release()
		default:
			draining = false
		}
	}
	n.mu.Lock()
	if n.udp[f.key] == f {
		delete(n.udp, f.key)
	}
	n.mu.Unlock()
	n.finish(f.flow)
}

// datagrams returns how to wait for a socket's next datagram, of up to 64 KB,
// and its sender. The buffer for it is taken once it is there: a flow stays for
// UDPTimeout after its last one, each name a user looks up is a flow of its own,
// and most SOCKS associations are silent. The caller releases it.
func datagrams(udp *net.UDPConn) func() (*buf.Buffer, M.Socksaddr, error) {
	conn := bufio.NewPacketConn(udp)
	if waiter, ok := bufio.CreatePacketReadWaiter(conn); ok && !waiter.InitializeReadWaiter(N.ReadWaitOptions{IncreaseBuffer: true}) {
		return waiter.WaitReadPacket
	}
	return func() (*buf.Buffer, M.Socksaddr, error) {
		b := buf.NewSize(65535)
		source, e := conn.ReadPacket(b)
		if e != nil {
			b.Release()
			return nil, M.Socksaddr{}, e
		}
		return b, source, nil
	}
}

// replies is datagrams for a flow's connection, which behind a gateway is not a
// socket.
func replies(conn net.Conn) func() (*buf.Buffer, error) {
	if udp, ok := conn.(*net.UDPConn); ok {
		next := datagrams(udp)
		return func() (*buf.Buffer, error) {
			b, _, e := next()
			return b, e
		}
	}
	return func() (*buf.Buffer, error) {
		b := buf.NewSize(65535)
		count, e := conn.Read(b.FreeBytes())
		if e != nil {
			b.Release()
			return nil, e
		}
		b.Truncate(count)
		return b, nil
	}
}

func (n *node) readUDP(f *udpFlow) {
	next := replies(f.conn)
	for {
		_ = f.conn.SetReadDeadline(time.Now().Add(time.Duration(n.config.UDPTimeout) * time.Second))
		b, e := next()
		if e != nil {
			return
		}
		count := b.Len()
		if e = f.limiter.WaitContext(f.ctx, int64(count)); e != nil {
			b.Release()
			return
		}
		wrote, e := f.packet.WriteBack(b.Bytes(), f.conn.RemoteAddr())
		b.Release()
		if e != nil {
			return
		}
		// WriteBack may return framed byte counts. Billing is application payload.
		if wrote > count {
			wrote = count
		}
		f.user.traffic.DownCounter.Add(int64(wrote))
		f.device.DownCounter.Add(int64(wrote))
	}
}
