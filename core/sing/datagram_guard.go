package sing

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/PoriyaVali/V2bX/limiter"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// maxCheckedDestinations bounds what a UDP session remembers of the
// destinations it has checked; past it, the record starts over.
const maxCheckedDestinations = 64

// datagramGuard applies the private-address block and the panel's rules to
// each datagram of a UDP session, not only to the session's first
// destination.
//
// A full-cone session names each datagram's destination, and sing-box sends
// it there: XUDP (which VLESS and VMess clients use for UDP), Trojan,
// Shadowsocks, Hysteria, Hysteria2, TUIC and AnyTLS's UDP over TCP. The route
// rules, the private-address ones among them, and the checks in
// RoutedPacketConnection judged the destination the session opened with. A
// user reached a blocked port or address, or the node's own services on
// 127.0.0.1 and its private network, by sending one datagram somewhere
// allowed first. A refused datagram is dropped, and the session goes on.
//
// sing-box has looked up the name a session opened with, and the route rules
// have checked its addresses. Where another name leads, the relay asks resolve.
type datagramGuard struct {
	limiter       *limiter.Limiter
	dns           adapter.DNSRouter // nil: no other name leads anywhere
	allowPrivate  bool
	inbound, user string
	first         M.Socksaddr
	checked       map[M.Socksaddr]bool
}

func newDatagramGuard(l *limiter.Limiter, dns adapter.DNSRouter, allowPrivate bool, inbound, user string, first M.Socksaddr) *datagramGuard {
	return &datagramGuard{limiter: l, dns: dns, allowPrivate: allowPrivate, inbound: inbound, user: user,
		first: first, checked: make(map[M.Socksaddr]bool)}
}

// permits is whether a datagram to destination may go on. A name that its rules
// let pass is still to be looked up: resolved says whether whoever sends the
// datagram has that from resolve. Only the reading goroutine of the session
// calls it.
func (g *datagramGuard) permits(destination M.Socksaddr, resolved bool) bool {
	if destination == g.first {
		return true
	}
	if permitted, ok := g.checked[destination]; ok {
		return permitted
	}
	reason := g.refusal(destination)
	if reason == "" && destination.IsDomain() && !g.allowPrivate && !resolved {
		reason = "the private-address rule (a name the session did not open with)"
	}
	if reason != "" {
		g.report(destination, reason)
	}
	if len(g.checked) >= maxCheckedDestinations {
		clear(g.checked)
	}
	g.checked[destination] = reason == ""
	return reason == ""
}

func (g *datagramGuard) report(destination M.Socksaddr, reason string) {
	if logEvery("udp|"+g.inbound+"|"+g.user+"|"+destination.String(), time.Minute) {
		log.Error(fmt.Sprintf("User %s access udp %s reject by %s", g.user, destination, reason))
	}
}

const refusedPrivate = "the private-address rule"

// refusal says why a datagram to destination is refused, or "" if it is not.
func (g *datagramGuard) refusal(destination M.Socksaddr) string {
	if destination.IsDomain() {
		if reject, kind := g.limiter.CheckDestinationRule(destination.Fqdn, destination.Port); reject {
			return kind + " rule"
		}
		return ""
	}
	addr := destination.Addr.Unmap()
	if !g.allowPrivate && !N.IsPublicAddr(addr) {
		return refusedPrivate
	}
	if reject, kind := g.limiter.CheckDestinationRule(addr.String(), destination.Port); reject {
		return kind + " rule"
	}
	return ""
}

// resolve looks up a name as sing-box does the one a session opens with, and
// holds what it finds against the rules: a name with a private address is
// refused as a whole, as the route rules do it.
func (g *datagramGuard) resolve(ctx context.Context, name M.Socksaddr) ([]netip.Addr, error) {
	if g.dns == nil {
		return nil, errors.New("no DNS")
	}
	addresses, err := g.dns.Lookup(adapter.WithContext(ctx, &adapter.InboundContext{
		Inbound: g.inbound, User: g.user, Network: N.NetworkUDP, Destination: name,
	}), name.Fqdn, adapter.DNSQueryOptions{})
	if err != nil {
		return nil, err // which sing-box has logged
	}
	reason := ""
	permitted := slices.DeleteFunc(slices.Clone(addresses), func(address netip.Addr) bool {
		refusal := g.refusal(M.SocksaddrFrom(address, name.Port))
		if refusal != "" && reason != refusedPrivate {
			reason = refusal
		}
		return refusal != ""
	})
	if reason != "" && (len(permitted) == 0 || reason == refusedPrivate) {
		g.report(name, reason)
		return nil, errors.New("refused by " + reason)
	}
	return permitted, nil
}
