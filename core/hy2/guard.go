package hy2

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/PoriyaVali/V2bX/common/udprelay"
	"github.com/PoriyaVali/V2bX/limiter"
	"github.com/apernet/hysteria/extras/v2/outbounds"
	M "github.com/sagernet/sing/common/metadata"
	"go.uber.org/zap"
)

// destinationGuard holds a node's users to the destinations the other cores
// allow theirs.
//
// Unless Hysteria2ConfigPath set an ACL, a node's outbound was a bare direct
// dial. A user could reach anything the node can reach: 127.0.0.1 (the node's
// own services, such as the TrustTunnel endpoint's metrics port, which serves
// and resets every user's traffic counters), the hosting provider's private
// network and its metadata address. The panel's audit rules were not read
// at all, so a domain, address, port or UDP the panel blocks went through
// as well. The sing, Mihomo and Xray cores refuse all of these.
//
// The guard sits in front of the node's outbound. For a name, it resolves it
// once and leaves the answer on the request, so the outbound dials what was
// checked rather than looking the name up again. It checks each TCP
// connection, the first packet of each UDP session, and each later UDP
// destination: hysteria asks CheckUDP once per address, and every datagram's
// resolved address is checked again before it is sent. The names among the UDP
// destinations are guardedUDPConn's to look up.
type destinationGuard struct {
	tag          string
	allowPrivate bool
	next         outbounds.PluggableOutbound
	logger       *zap.Logger
}

type refusedError struct{ reason string }

func (e refusedError) Error() string { return "destination refused: " + e.reason }

func newDestinationGuard(tag string, allowPrivate bool, next outbounds.PluggableOutbound, logger *zap.Logger) outbounds.PluggableOutbound {
	return &destinationGuard{tag: tag, allowPrivate: allowPrivate, next: next, logger: logger}
}

// privateAddress is what the Mihomo core refuses: loopback, private,
// link-local and every address that is not global unicast.
func privateAddress(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || !a.IsGlobalUnicast()
}

// resolve fills in the request's addresses as hysteria's own resolvers do:
// the first IPv4 and the first IPv6 answer.
func resolve(ctx context.Context, addr *outbounds.AddrEx) {
	if ip := net.ParseIP(addr.Host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			addr.ResolveInfo = &outbounds.ResolveInfo{IPv4: ip4}
		} else {
			addr.ResolveInfo = &outbounds.ResolveInfo{IPv6: ip}
		}
		return
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, addr.Host)
	if err != nil {
		addr.ResolveInfo = &outbounds.ResolveInfo{Err: err}
		return
	}
	info := &outbounds.ResolveInfo{}
	for _, ip := range ips {
		if ip4 := ip.IP.To4(); ip4 != nil {
			if info.IPv4 == nil {
				info.IPv4 = ip4
			}
		} else if info.IPv6 == nil {
			info.IPv6 = ip.IP
		}
	}
	addr.ResolveInfo = info
}

// rules is the node's limiter, which holds the panel's audit rules; nil
// while the node is being torn down.
func (g *destinationGuard) rules() *limiter.Limiter {
	l, err := limiter.GetLimiter(g.tag)
	if err != nil {
		return nil
	}
	return l
}

// panelRefusal is the panel's verdict on one resolved address: why its rules
// refuse it, or "".
func panelRefusal(l *limiter.Limiter, ip net.IP, port uint16) string {
	if l == nil {
		return ""
	}
	if reject, kind := l.CheckDestinationRule(ip.String(), port); reject {
		return "a panel " + kind + " rule"
	}
	return ""
}

// permitAddresses drops the request's resolved addresses that the guard
// refuses, and refuses the request if none is left. A failed lookup is left
// to the outbound, which reports it. panel gives the panel's verdict on an
// address.
func (g *destinationGuard) permitAddresses(addr *outbounds.AddrEx, panel func(ip net.IP) string) error {
	if addr.ResolveInfo == nil {
		resolve(context.Background(), addr)
	}
	r := addr.ResolveInfo
	if r.IPv4 == nil && r.IPv6 == nil {
		return nil
	}
	reason := ""
	permitted := func(ip net.IP) bool {
		if ip == nil {
			return false
		}
		if !g.allowPrivate && privateAddress(ip) {
			reason = "a private address (AllowPrivateDestinations is off)"
			return false
		}
		if refusal := panel(ip); refusal != "" {
			reason = refusal
			return false
		}
		return true
	}
	ip4, ip6 := r.IPv4, r.IPv6
	keep4, keep6 := permitted(ip4), permitted(ip6)
	if !keep4 && !keep6 {
		return refusedError{reason}
	}
	// A copy: the resolver's answer is not the guard's to change.
	next := &outbounds.ResolveInfo{Err: r.Err}
	if keep4 {
		next.IPv4 = ip4
	}
	if keep6 {
		next.IPv6 = ip6
	}
	addr.ResolveInfo = next
	return nil
}

// check applies the panel's rules for the requested name or address, then
// the address checks. A name that UDP goes to is still to be looked up.
func (g *destinationGuard) check(addr *outbounds.AddrEx, udp bool) error {
	l := g.rules()
	if l != nil {
		if udp && l.CheckProtocolRule("udp") {
			return refusedError{"a panel rule blocks UDP"}
		}
		if reject, kind := l.CheckDestinationRule(addr.Host, addr.Port); reject {
			return refusedError{"a panel " + kind + " rule"}
		}
	}
	if udp && toLookUp(addr) {
		return nil
	}
	return g.permitAddresses(addr, func(ip net.IP) string { return panelRefusal(l, ip, addr.Port) })
}

func (g *destinationGuard) refused(network string, addr *outbounds.AddrEx, err error) {
	if g.logger != nil {
		g.logger.Info("refused a destination", zap.String("tag", g.tag), zap.String("network", network), zap.String("reqAddr", addr.String()), zap.Error(err))
	}
}

func (g *destinationGuard) TCP(addr *outbounds.AddrEx) (net.Conn, error) {
	if err := g.check(addr, false); err != nil {
		g.refused("tcp", addr, err)
		return nil, err
	}
	return g.next.TCP(addr)
}

func (g *destinationGuard) UDP(addr *outbounds.AddrEx) (outbounds.UDPConn, error) {
	if err := g.check(addr, true); err != nil {
		g.refused("udp", addr, err)
		return nil, err
	}
	c := &guardedUDPConn{guard: g, limiter: g.rules(), opened: make(chan struct{}), checked: make(map[netip.AddrPort]string)}
	c.names.Look, c.names.Send = c.look, func(datagram []byte, to *outbounds.AddrEx) {
		if conn := c.conn(); conn != nil {
			_, _ = conn.WriteTo(datagram, to)
		}
	}
	if !toLookUp(addr) {
		if err := c.open(addr); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (g *destinationGuard) CheckUDP(addr *outbounds.AddrEx) error {
	if err := g.check(addr, true); err != nil {
		g.refused("udp", addr, err)
		return err
	}
	if toLookUp(addr) {
		return nil
	}
	return g.next.CheckUDP(addr)
}

// maxCheckedDestinations bounds what a UDP session remembers of the panel's
// verdicts; past it, the record starts over.
const maxCheckedDestinations = 64

// guardedUDPConn is a UDP session. It checks each datagram's resolved address:
// both the private-address block and the panel's address and port rules apply.
//
// It also looks up the names that datagrams go to, unless a resolver in front of
// it has. The outbound did that again for every datagram, and could be sent
// wherever the name led next. hysteria has one goroutine for all that a client
// sends, so that nothing else of it moved meanwhile. Now each name is looked up
// once for the session, whose other datagrams go on.
type guardedUDPConn struct {
	guard   *destinationGuard
	limiter *limiter.Limiter // the node's rules when the session opened
	names   udprelay.Names[*outbounds.AddrEx]
	named   atomic.Bool // there are any

	// The outbound's part of the session, which it opens for a destination that
	// is known.
	opening sync.Mutex
	opened  chan struct{} // closed once one of these is set
	next    outbounds.UDPConn
	over    bool

	last    outbounds.AddrEx // where the last datagram went, permitted
	mu      sync.Mutex
	checked map[netip.AddrPort]string // the panel's verdict per address
}

// toLookUp is whether addr is a name that nobody has looked up.
func toLookUp(addr *outbounds.AddrEx) bool {
	return addr.ResolveInfo == nil && net.ParseIP(addr.Host) == nil
}

func (c *guardedUDPConn) open(addr *outbounds.AddrEx) error {
	c.opening.Lock()
	defer c.opening.Unlock()
	if c.over {
		return net.ErrClosed
	}
	if c.next != nil {
		return nil
	}
	conn, err := c.guard.next.UDP(addr)
	if err == nil {
		c.next = conn
		close(c.opened)
	}
	return err
}

// conn is the outbound's part of the session, nil while there is none.
func (c *guardedUDPConn) conn() outbounds.UDPConn {
	select {
	case <-c.opened:
		return c.next
	default:
		return nil
	}
}

func (c *guardedUDPConn) Close() error {
	c.names.Close()
	c.opening.Lock()
	defer c.opening.Unlock()
	if c.over {
		return nil
	}
	c.over = true
	if c.next != nil {
		return c.next.Close()
	}
	close(c.opened)
	return nil
}

func (c *guardedUDPConn) permit(addr *outbounds.AddrEx) error {
	return c.guard.permitAddresses(addr, func(ip net.IP) string { return c.panelRefusal(ip, addr.Port) })
}

// look finds where a name leads, on a goroutine of its own.
func (c *guardedUDPConn) look(ctx context.Context, name M.Socksaddr) (*outbounds.AddrEx, []netip.Addr, error) {
	to := &outbounds.AddrEx{Host: name.Fqdn, Port: name.Port}
	resolve(ctx, to)
	if to.ResolveInfo.Err != nil {
		return nil, nil, to.ResolveInfo.Err
	}
	err := c.permit(to)
	if err == nil {
		// An ACL may change what it is given.
		if asked := *to; c.conn() != nil {
			err = c.guard.next.CheckUDP(&asked)
		} else {
			err = c.open(&asked)
		}
	}
	if err != nil {
		if ctx.Err() == nil {
			c.guard.refused("udp", to, err)
		}
		return nil, nil, err
	}
	return to, addressesOf(to), nil
}

func addressesOf(addr *outbounds.AddrEx) (addresses []netip.Addr) {
	for _, ip := range []net.IP{addr.ResolveInfo.IPv4, addr.ResolveInfo.IPv6} {
		if address, ok := netip.AddrFromSlice(ip); ok {
			addresses = append(addresses, address.Unmap())
		}
	}
	return addresses
}

// WriteTo is hysteria's to call, from one goroutine.
func (c *guardedUDPConn) WriteTo(b []byte, addr *outbounds.AddrEx) (int, error) {
	if addr.ResolveInfo == nil && c.last.ResolveInfo != nil && addr.Port == c.last.Port && addr.Host == c.last.Host && !c.named.Load() {
		return c.next.WriteTo(b, &c.last)
	}
	if toLookUp(addr) {
		c.named.Store(true)
		to, known := c.names.Way(M.Socksaddr{Fqdn: addr.Host, Port: addr.Port}, b)
		if !known {
			return len(b), nil
		}
		return c.next.WriteTo(b, to)
	}
	if err := c.permit(addr); err != nil {
		return 0, err
	}
	conn := c.conn()
	if conn == nil {
		// The name that the session began with is still being looked up.
		opening := *addr
		if err := c.open(&opening); err != nil {
			return 0, err
		}
		conn = c.next
	}
	if called := M.ParseSocksaddrHostPort(addr.Host, addr.Port); called.IsDomain() || c.named.Load() {
		c.named.Store(true)
		for _, address := range addressesOf(addr) {
			c.names.Call(M.Socksaddr{Addr: address, Port: addr.Port}, called)
		}
	}
	if net.ParseIP(addr.Host) != nil {
		c.last = *addr
	}
	return conn.WriteTo(b, addr)
}

// ReadFrom returns the name that an answer is to bear, if the client has one for
// whom it is from.
func (c *guardedUDPConn) ReadFrom(b []byte) (int, *outbounds.AddrEx, error) {
	<-c.opened
	if c.next == nil {
		return 0, nil, net.ErrClosed
	}
	n, addr, err := c.next.ReadFrom(b)
	if addr != nil && c.named.Load() {
		from := [1]M.Socksaddr{M.ParseSocksaddrHostPort(addr.Host, addr.Port)}
		c.names.Called(from[:])
		if from[0].IsDomain() {
			return n, &outbounds.AddrEx{Host: from[0].Fqdn, Port: from[0].Port}, err
		}
	}
	return n, addr, err
}

// panelRefusal is the panel's verdict on a datagram's address, remembered
// for the session: the rules match names and addresses by pattern, which is
// not worth doing again for every datagram.
func (c *guardedUDPConn) panelRefusal(ip net.IP, port uint16) string {
	if c.limiter == nil {
		return ""
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return panelRefusal(c.limiter, ip, port)
	}
	key := netip.AddrPortFrom(a.Unmap(), port)
	c.mu.Lock()
	defer c.mu.Unlock()
	if reason, ok := c.checked[key]; ok {
		return reason
	}
	reason := panelRefusal(c.limiter, ip, port)
	if len(c.checked) >= maxCheckedDestinations {
		clear(c.checked)
	}
	c.checked[key] = reason
	return reason
}
