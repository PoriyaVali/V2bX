package mihomo

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PoriyaVali/V2bX/common/counter"
	"github.com/PoriyaVali/V2bX/common/format"
	"github.com/PoriyaVali/V2bX/common/rate"
	"github.com/PoriyaVali/V2bX/common/udprelay"
	C "github.com/metacubex/mihomo/constant"
	metaM "github.com/metacubex/sing/common/metadata"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	// maxWaiting is how many datagrams of an association wait for the lookup of
	// a name or for the user's speed limit, and maxQueuedBytes what those of a
	// whole node may take up. The rest is dropped.
	maxWaiting     = 64
	maxQueuedBytes = 16 << 20
	// maxLookups is how many names an association has looked up at a time.
	maxLookups = 32
	// maxRoutes is how many destinations an association remembers at least: one
	// that belongs to a peer-to-peer network talks to thousands.
	maxRoutes = 512

	// A destination that a rule refuses, or that was not found, is not looked at
	// again for this long.
	blockedAgain = 10 * time.Second
	failedAgain  = time.Second

	// Who has asked name servers only is done soon after they have answered.
	dnsPort    = 53
	dnsTimeout = 10 * time.Second
)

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
	case *net.TCPAddr:
		return packetAddress{socket: a.AddrPort(), network: "tcp"}
	}
	return packetAddress{network: addr.Network(), name: addr.String()}
}

// target is what a client sends a datagram to: a name or an address.
type target struct {
	host string
	ip   netip.Addr
	port uint16
}

func targetOf(m *C.Metadata) target {
	if m.Host != "" {
		return target{host: m.Host, port: m.DstPort}
	}
	return target{ip: m.DstIP.Unmap(), port: m.DstPort}
}

func (t target) metadata() *C.Metadata {
	return &C.Metadata{NetWork: C.UDP, Host: t.host, DstIP: t.ip, DstPort: t.port}
}
func (t target) RemoteAddress() string { return t.metadata().RemoteAddress() }

// udpKey finds the association of a packet.
type udpKey struct {
	user            string
	source, inbound packetAddress
	to              target // behind a gateway only, whose ways lead to one destination each
}

// association is what the node keeps for a UDP association of a client: one
// socket for all that comes through it, wherever that goes, as a home router
// keeps one port for it. Games, calls and everything else that talks to its
// peers directly learns its address from a server and is then reached there by
// others. With a socket for each destination that never worked, and whoever
// talked to a thousand peers had a thousand sockets.
type association struct {
	*flow
	node   *node
	key    udpKey
	packet C.UDPPacket // the first, dropped; it answers the client
	device *counter.TrafficStorage
	speed  *rate.LiveLimiter
	unwind func() bool // gives up waiting for the client's end

	started time.Time
	active  atomic.Int64 // how long after started the last datagram went
	onlyDNS atomic.Bool

	upload  sync.Mutex // for what follows; held no longer than a socket takes to send
	holders int        // whoever looks after the association; the last one ends it
	socket  udprelay.ReadSender
	idle    *time.Timer
	recent  map[target]*route
	older   map[target]*route // not used since recent was last empty
	lookups int
	waiting int
	queue   []outgoing // what the speed limit holds back
	pumping bool       // somebody sends the queue
	payload [1][]byte  // of the one datagram that a call of socket sends
	address [1]M.Socksaddr

	// names has who the client talks to under more than an address, as it last
	// did. Only holders of upload change it.
	names   map[netip.AddrPort]*route
	namesMu sync.RWMutex
}

// route is where the datagrams of an association to one target go.
type route struct {
	to        M.Socksaddr   // not valid until that is known
	name      net.Addr      // that answers from there bear instead, if any
	refused   time.Duration // until then
	looking   bool
	waiting   []*buf.Buffer // for the lookup
	sniff     *packetSniff  // while the first ones are sniffed
	forgotten bool          // by its association
}

type outgoing struct {
	payload *buf.Buffer
	to      M.Socksaddr
	owed    int64 // what the speed limit has yet to grant
}

// HandleUDPPacket never waits for a lookup, a speed limit or a gateway: the
// library may call it from the one goroutine that reads all of a client's
// datagrams.
func (t *nodeTunnel) HandleUDPPacket(p C.UDPPacket, m *C.Metadata) {
	if m != nil {
		t.sendUDP(p, m, t.generation)
	}
	// A dropped packet gives its buffer back and still answers its sender.
	p.Drop()
}

func (n *node) sendUDP(p C.UDPPacket, m *C.Metadata, generation uint64) {
	to := targetOf(m)
	// The addresses of the library's packets are names of the association. The
	// client's own is the same for all that it has.
	key := udpKey{user: m.InUser, source: packetEndpoint(p.LocalAddr())}
	if p.LocalAddr() == nil {
		key.source.socket = netip.AddrPortFrom(m.SrcIP.Unmap(), m.SrcPort)
	}
	if inbound, ok := p.(C.UDPPacketInAddr); ok {
		key.inbound = packetEndpoint(inbound.InAddr())
	}
	if n.gateway != nil {
		key.to = to
	}
	n.mu.Lock()
	valid, a := n.servesLocked(generation), n.udp[key]
	n.mu.Unlock()
	if !valid {
		return
	}
	if a == nil || a.ctx.Err() != nil {
		if a = n.associate(p, m, key, generation); a == nil {
			return
		}
		defer a.leave()
	}
	a.send(to, p.Data())
}

// servesLocked is whether the listener of generation is the node's, and not on
// its way out.
func (n *node) servesLocked(generation uint64) bool {
	return !n.closed && !n.reloading && generation == n.generation
}

// associate makes the association for key, or returns the one that another
// packet has made in the meantime. The caller has to leave it.
func (n *node) associate(p C.UDPPacket, m *C.Metadata, key udpKey, generation uint64) *association {
	source, e := sourceIP(m, nil)
	if e != nil {
		return nil
	}
	f, device, e := n.admit(m, generation, source)
	if e != nil {
		n.logAdmission(e, source, "udp")
		return nil
	}
	// A "udp" protocol rule refuses all UDP, as on the sing core.
	if n.limiter.CheckProtocolRule("udp") {
		n.logDestination(blockedError{"a panel rule blocks UDP"}, f.user.id, source, "udp", m)
		n.finish(f)
		return nil
	}
	a := &association{flow: f, node: n, key: key, packet: p, device: device, speed: n.limiter.RateLimiter(format.UserTag(n.tag, f.user.uuid)), started: time.Now(), holders: 1, recent: map[target]*route{}}
	a.onlyDNS.Store(true)
	n.mu.Lock()
	valid, other := n.servesLocked(generation), n.udp[key]
	if valid && (other == nil || other.ctx.Err() != nil) {
		n.udp[key] = a
		n.mu.Unlock()
		// It ends with the client's end of it, if the library tells.
		if client, ok := p.(C.UDPPacketContext); ok {
			a.unwind = context.AfterFunc(client.Context(), a.close)
		}
		return a
	}
	n.mu.Unlock()
	n.finish(f)
	if !valid || !other.hold() {
		return nil
	}
	return other
}

// hold keeps the association until leave, unless it is over.
func (a *association) hold() bool {
	a.upload.Lock()
	defer a.upload.Unlock()
	if a.holders == 0 {
		return false
	}
	a.holders++
	return true
}

func (a *association) leave() {
	a.upload.Lock()
	a.holders--
	over := a.holders == 0
	if over {
		for _, next := range a.queue {
			a.release(next.payload)
		}
		a.queue = nil
		if a.idle != nil {
			a.idle.Stop()
		}
	}
	a.upload.Unlock()
	if !over {
		return
	}
	n := a.node
	n.mu.Lock()
	if n.udp[a.key] == a {
		delete(n.udp, a.key)
	}
	n.mu.Unlock()
	if a.unwind != nil {
		a.unwind()
	}
	n.finish(a.flow)
}

func (a *association) now() time.Duration { return time.Since(a.started) }
func (a *association) touch()             { a.active.Store(int64(a.now())) }
func (a *association) patience() time.Duration {
	timeout := time.Duration(a.node.config.UDPTimeout) * time.Second
	if a.onlyDNS.Load() {
		timeout = min(timeout, dnsTimeout)
	}
	return timeout
}

// checkIdle ends an association that nothing goes through. One timer looks
// after it, however many datagrams there are.
func (a *association) checkIdle() {
	a.upload.Lock()
	quiet, patience := a.now()-time.Duration(a.active.Load()), a.patience()
	if quiet < patience && a.holders > 0 {
		a.idle.Reset(patience - quiet)
	}
	a.upload.Unlock()
	if quiet >= patience {
		a.close()
	}
}

// send carries a datagram of the client, or drops it as any router may.
func (a *association) send(to target, payload []byte) {
	a.upload.Lock()
	defer a.upload.Unlock()
	if a.holders == 0 || a.ctx.Err() != nil {
		return
	}
	n, r := a.node, a.route(to)
	if r.refused > a.now() {
		return
	}
	unknown := !r.looking && !r.to.IsValid()
	if unknown && n.sniffs(to.metadata()) {
		r.sniff = &packetSniff{}
	}
	if r.sniff != nil && n.sniffPacket(r, to.metadata(), payload) {
		// The next one may be the first of another connection.
		a.forget(to, r)
		n.logDestination(blockedError{"a panel rule blocks the sniffed protocol or domain"}, a.user.id, a.source, "udp", to)
		return
	}
	switch {
	case !unknown:
	case to.host != "" || n.gateway != nil:
		if a.lookups == maxLookups {
			return
		}
		r.looking = true
		a.lookups++
		a.holders++
		go a.look(to, r)
	default:
		address, e := n.address(a.ctx, to)
		if e == nil {
			e = a.open(to, r, address, nil)
		}
		if e != nil {
			a.refuse(to, r, e)
			return
		}
	}
	if !r.looking {
		a.call(r)
		a.transmit(payload, r.to)
	} else if b := a.keep(payload); b != nil {
		r.waiting = append(r.waiting, b)
	}
}

// route is what the association knows of a destination. It forgets those that
// have not been used for long.
func (a *association) route(to target) *route {
	r := a.recent[to]
	if r != nil {
		return r
	}
	if r = a.older[to]; r == nil {
		r = &route{}
	}
	delete(a.older, to)
	if len(a.recent) == maxRoutes {
		for to, r := range a.older {
			a.forget(to, r)
		}
		a.older, a.recent = a.recent, map[target]*route{}
	}
	a.recent[to] = r
	return r
}

func (a *association) forget(to target, r *route) {
	r.forgotten = true
	for _, b := range r.waiting {
		a.release(b)
	}
	r.waiting = nil
	delete(a.recent, to)
	delete(a.older, to)
	if address := r.to.AddrPort(); r.name != nil && a.names[address] == r {
		a.namesMu.Lock()
		delete(a.names, address)
		a.namesMu.Unlock()
	}
}

// address is where to send what goes to a destination, if the rules let it.
func (n *node) address(ctx context.Context, to target) (netip.Addr, error) {
	addresses, e := n.destinations(ctx, to.metadata())
	if e != nil {
		return netip.Addr{}, e
	}
	if from, e := netip.ParseAddr(n.options.SendIP); e == nil {
		for _, address := range addresses {
			if address.Is4() == from.Unmap().Is4() {
				return address, nil
			}
		}
	} else if n.gateway == nil && addresses[0].Is6() {
		// A connection falls back to the other family, a datagram is lost. So
		// it goes by IPv4, as on the other cores, unless the server has none.
		for _, address := range addresses {
			if address.Is4() && routed(address) {
				return address, nil
			}
		}
	}
	return addresses[0], nil
}

// routed is whether the server has a way to an address. It sends nothing there.
func routed(address netip.Addr) bool {
	conn, e := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, dnsPort)))
	if e != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// look finds the address behind a name, and the way there behind a gateway, for
// the datagrams that wait for it.
func (a *association) look(to target, r *route) {
	defer a.leave()
	n := a.node
	ctx, cancel := context.WithTimeout(a.ctx, time.Duration(n.config.DialTimeout)*time.Second)
	defer cancel()
	address, e := n.address(ctx, to)
	var way *gatewaySocket
	if e == nil && n.gateway != nil {
		way, e = n.gatewayPacket(ctx, netip.AddrPortFrom(address, to.port))
	}
	a.upload.Lock()
	defer a.upload.Unlock()
	a.lookups--
	r.looking = false
	if r.forgotten {
		if way != nil {
			_ = way.Close()
		}
		return
	}
	if e == nil {
		e = a.open(to, r, address, way)
	}
	if e != nil {
		a.refuse(to, r, e)
	}
	waiting := r.waiting
	r.waiting = nil
	if e == nil {
		a.call(r)
	}
	for _, b := range waiting {
		if e == nil {
			a.waiting-- // for one that takes its place
			a.transmit(b.Bytes(), r.to)
			a.waiting++
		}
		a.release(b)
	}
}

// refuse has the association drop what goes to a destination for a while.
func (a *association) refuse(to target, r *route, e error) {
	if a.ctx.Err() != nil {
		return
	}
	r.sniff, r.refused = nil, a.now()+failedAgain
	var blocked blockedError
	if errors.As(e, &blocked) {
		r.refused = a.now() + blockedAgain
	}
	a.node.logDestination(e, a.user.id, a.source, "udp", to)
}

// open has the association send what goes to a destination to address, from its
// socket or on the way that a gateway has given.
func (a *association) open(to target, r *route, address netip.Addr, way *gatewaySocket) error {
	if to.port != dnsPort {
		a.onlyDNS.Store(false)
	}
	if a.socket == nil {
		if e := a.openSocket(way); e != nil {
			return e
		}
	}
	r.to = M.SocksaddrFrom(address, to.port)
	if to.host != "" && a.node.namesInAnswers() {
		// Whoever maps names to addresses of its own, as FakeIP does, knows a
		// destination by the name it asked for, and by nothing else.
		r.name = metaM.Socksaddr{Fqdn: to.host, Port: to.port}
	}
	a.node.logAccepted(a.user.id, a.source, "udp", to)
	return nil
}

// namesInAnswers is whether the clients of the node's protocol take a name where
// an answer says whom it is from. Snell has no room for one. Those of the others,
// SOCKS5 in front of a gateway included, drop such an answer or even end the
// association for it.
func (n *node) namesInAnswers() bool {
	switch n.info.Type {
	case "trojan", "vless", "vmess", "anytls", "hysteria2", "tuic", "shadowquic":
		return true
	}
	return false
}

// call has answers from a destination bear the name that the client calls it by.
// It may use several for one address, or that itself. The last one counts.
func (a *association) call(r *route) {
	if r.name == nil && len(a.names) == 0 {
		return
	}
	address := r.to.AddrPort()
	last := a.names[address]
	if last == r || last == nil && r.name == nil {
		return
	}
	a.namesMu.Lock()
	defer a.namesMu.Unlock()
	if r.name == nil {
		delete(a.names, address)
		return
	}
	if a.names == nil {
		a.names = map[netip.AddrPort]*route{}
	}
	a.names[address] = r
}

func (a *association) openSocket(way *gatewaySocket) error {
	if way != nil {
		if !a.attach(way) {
			return net.ErrClosed
		}
		a.socket = way
	} else {
		conn, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(a.node.options.SendIP)})
		if e != nil {
			return e
		}
		if !a.attach(conn) {
			return net.ErrClosed
		}
		a.socket = udprelay.Open(conn)
	}
	a.touch()
	a.idle = time.AfterFunc(a.patience(), a.checkIdle)
	a.holders++
	go a.receive()
	return nil
}

// transmit sends a datagram at once if the user's speed limit lets it. The rest
// waits for that, with all that comes after it. So does what goes to a gateway,
// which may take its time.
func (a *association) transmit(payload []byte, to M.Socksaddr) {
	owed := int64(len(payload))
	if !a.pumping {
		owed = a.speed.Take(owed)
		if owed == 0 && a.node.gateway == nil {
			a.payload[0], a.address[0] = payload, to
			_, e := a.socket.SendDatagrams(a.payload[:], a.address[:])
			a.payload[0] = nil
			a.sent(len(payload), to, e)
			return
		}
	}
	b := a.keep(payload)
	if b == nil {
		return
	}
	a.queue = append(a.queue, outgoing{payload: b, to: to, owed: owed})
	if !a.pumping {
		a.pumping = true
		a.holders++
		go a.pump()
	}
}

func (a *association) pump() {
	defer a.leave()
	payload, address := make([][]byte, 1), make([]M.Socksaddr, 1)
	for {
		a.upload.Lock()
		if len(a.queue) == 0 || a.ctx.Err() != nil {
			a.pumping = false
			a.upload.Unlock()
			return
		}
		next := a.queue[0]
		a.queue[0] = outgoing{}
		a.queue = a.queue[1:]
		a.upload.Unlock()
		if a.speed.WaitContext(a.ctx, next.owed) == nil {
			payload[0], address[0] = next.payload.Bytes(), next.to
			_, e := a.socket.SendDatagrams(payload, address)
			a.sent(next.payload.Len(), next.to, e)
		}
		a.upload.Lock()
		a.release(next.payload)
		a.upload.Unlock()
	}
}

// sent counts a datagram, unless it could not leave: there is no way to its
// address, or it is too large, or the node's firewall refuses it. The
// association has others to talk to.
func (a *association) sent(size int, to M.Socksaddr, e error) {
	if e != nil {
		if a.ctx.Err() == nil {
			a.node.logDestination(e, a.user.id, a.source, "udp", target{ip: to.Addr, port: to.Port})
		}
		return
	}
	a.user.traffic.UpCounter.Add(int64(size))
	a.device.UpCounter.Add(int64(size))
	a.touch()
}

// keep copies a datagram that has to wait, if there is room for it.
func (a *association) keep(payload []byte) *buf.Buffer {
	size := int64(len(payload))
	if a.waiting == maxWaiting {
		return nil
	}
	if a.node.queuedBytes.Add(size) > maxQueuedBytes {
		a.node.queuedBytes.Add(-size)
		return nil
	}
	a.waiting++
	b := buf.NewSize(len(payload))
	_, _ = b.Write(payload)
	return b
}

func (a *association) release(b *buf.Buffer) {
	a.waiting--
	a.node.queuedBytes.Add(-int64(b.Len()))
	b.Release()
}

// receive carries what comes for the client, whomever it is from.
func (a *association) receive() {
	defer a.leave()
	defer a.close()
	var last M.Socksaddr
	var address net.Addr // of last
	for {
		datagrams, sources, e := a.socket.ReadDatagrams()
		if e != nil {
			return
		}
		for i, datagram := range datagrams {
			if a.speed.WaitContext(a.ctx, int64(len(datagram))) != nil {
				return
			}
			if address == nil || sources[i] != last {
				last, address = sources[i], sources[i].UDPAddr()
			}
			from := address
			a.namesMu.RLock()
			if r := a.names[last.AddrPort()]; r != nil {
				from = r.name
			}
			a.namesMu.RUnlock()
			count, e := a.packet.WriteBack(datagram, from)
			if errors.Is(e, net.ErrClosed) {
				return
			}
			if e != nil {
				continue // it may be too large for the protocol
			}
			// WriteBack may return framed byte counts. Billing is application payload.
			size := int64(min(count, len(datagram)))
			a.user.traffic.DownCounter.Add(size)
			a.device.DownCounter.Add(size)
			a.touch()
		}
	}
}
