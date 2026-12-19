package shield

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// The kernel side: one nftables table, touching only the nodes' own ports.
//
// Two hooks, both before any NAT so a port means the port the client dialled:
//
//   - raw (priority -300, before connection tracking): allowed networks pass,
//     banned addresses and impossible TCP flag combinations are dropped. A
//     flood from banned addresses never creates a conntrack entry, so it
//     cannot fill the table and cut off every other service, SSH included.
//   - guard (priority -150, after connection tracking): broken packets are
//     dropped; a NEW connection from an address no user has signed in from
//     is rate limited (past the limit: banned) and capped in number, and in
//     lockdown refused unless the address is known.
//
// Established connections are never touched, and loopback never is.

const table = "v2bx_shield"

// busyPackets is how many packets from the client make a connection's
// address busy (see the check chain).
const busyPackets = 2000

// params is everything one rendering depends on.
type params struct {
	TCPPorts, UDPPorts, Exempt []int
	Allow                      []netip.Prefix
	Rate, Burst, MaxConn       int
	BanSeconds                 int
	// Ban is false while warming up: an address over the rate only loses
	// the excess, so the users behind a relay can sign in (and make it
	// trusted) after a restart before anything is banned.
	Ban      bool
	Lockdown bool
	// Firewall closes every other incoming port: open stay OpenTCP and
	// OpenUDP (the node ports among them).
	Firewall         bool
	OpenTCP, OpenUDP []portRange
	// NoConnCap leaves out the per-address connection cap, for kernels and
	// nft versions that refuse a ct count in a set.
	NoConnCap bool
	// Trap bans scanners: an address that knocks on scanDistinct+1 distinct
	// ports where nothing listens (LitTCP and LitUDP hold where something
	// does), outside the Ephemeral range, within a day, or that sends a TCP
	// packet no real stack sends. A scanner may open no new connection to
	// any port but SSH for ScanSeconds.
	Trap           bool
	LitTCP, LitUDP []portRange
	SSH            []portRange
	Ephemeral      portRange
	ScanSeconds    int
	// Untrack are the MDNS nodes' UDP ports, whose queries and answers skip
	// connection tracking (untrackNotrack) or are tracked briefly
	// (untrackTimeout); see untrack.go.
	Untrack     []int
	UntrackMode int
	// BlockSMTP drops outbound NEW TCP connections to port 25 to public
	// addresses to protect server IP reputation from SMTP spam abuse.
	BlockSMTP bool
	// BlockAbusePorts drops outbound NEW connections to worm/telnet/UDP
	// amplification ports on public addresses.
	BlockAbusePorts bool
	// OutboundScanGuard rate-limits targeted outbound non-web TCP bursts to
	// any single external destination to prevent outbound port-scan blacklisting.
	OutboundScanGuard bool
	// StealthPing suppresses ICMP/ICMPv6 echo-request replies to strangers
	// when Firewall is active.
	StealthPing bool
}

// scanDistinct dark ports a day are forgiven (a mistyped port, a client
// retrying another); the next one marks a scanner.
const scanDistinct = 3

// v6Key is how an IPv6 address is counted, banned and trusted: by its /64,
// which one subscriber holds (a home line, a phone). A single address would
// let anyone with a /64 change address on every attempt and never be banned.
// The allow list alone matches whole addresses.
const v6Key = "ip6 saddr & ffff:ffff:ffff:ffff::"

type portRange struct{ from, to uint16 }

func (r portRange) String() string {
	if r.from == r.to {
		return fmt.Sprint(r.from)
	}
	return fmt.Sprintf("%d-%d", r.from, r.to)
}

// mergeRanges sorts ranges and joins the overlapping and adjacent ones:
// an interval set refuses overlapping elements.
func mergeRanges(in []portRange) []portRange {
	rs := slices.Clone(in)
	slices.SortFunc(rs, func(a, b portRange) int { return int(a.from) - int(b.from) })
	var out []portRange
	for _, r := range rs {
		if n := len(out); n > 0 && int(r.from) <= int(out[n-1].to)+1 {
			out[n-1].to = max(out[n-1].to, r.to)
			continue
		}
		out = append(out, r)
	}
	return out
}

// mergePrefixes normalizes, deduplicates, drops prefixes covered by wider ones,
// and coalesces adjacent sibling CIDRs so interval sets (allow4/allow6) never
// receive duplicate or overlapping elements.
func mergePrefixes(in []netip.Prefix) []netip.Prefix {
	var v4, v6 []netip.Prefix
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return append(mergePrefixFamily(v4), mergePrefixFamily(v6)...)
}

func mergePrefixFamily(ps []netip.Prefix) []netip.Prefix {
	if len(ps) <= 1 {
		return ps
	}
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Overlaps(p) {
			continue
		}
		out = append(out, p)
		for len(out) >= 2 {
			a, b := out[len(out)-2], out[len(out)-1]
			if a.Bits() != b.Bits() || a.Bits() == 0 {
				break
			}
			parent := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
			if parent.Addr() != a.Addr() || !parent.Contains(b.Addr()) {
				break
			}
			out[len(out)-2] = parent
			out = out[:len(out)-1]
		}
	}
	return out
}

var setDefs = []string{
	"ban4 { type ipv4_addr; flags timeout; size 262144; }",
	"ban6 { type ipv6_addr; flags timeout; size 262144; }",
	"trust4 { type ipv4_addr; flags timeout; size 262144; }",
	"trust6 { type ipv6_addr; flags timeout; size 262144; }",
	"known4 { type ipv4_addr; flags timeout; size 262144; }",
	"known6 { type ipv6_addr; flags timeout; size 262144; }",
	"busy4 { type ipv4_addr; flags dynamic,timeout; timeout 6h; size 65536; }",
	"busy6 { type ipv6_addr; flags dynamic,timeout; timeout 6h; size 65536; }",
	"allow4 { type ipv4_addr; flags interval; }",
	"allow6 { type ipv6_addr; flags interval; }",
	"tports { type inet_service; }",
	"uports { type inet_service; }",
	"exempt { type inet_service; }",
	"flood4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 131072; }",
	"flood6 { type ipv6_addr; flags dynamic,timeout; timeout 1m; size 131072; }",
	"conn4 { type ipv4_addr; flags dynamic; size 131072; }",
	"conn6 { type ipv6_addr; flags dynamic; size 131072; }",
	"scan4 { type ipv4_addr; flags timeout; size 262144; }",
	"scan6 { type ipv6_addr; flags timeout; size 262144; }",
	"seen4 { type ipv4_addr . inet_proto . inet_service; flags dynamic,timeout; timeout 1d; size 262144; }",
	"seen6 { type ipv6_addr . inet_proto . inet_service; flags dynamic,timeout; timeout 1d; size 262144; }",
	"hits4 { type ipv4_addr; flags dynamic,timeout; timeout 1d; size 131072; }",
	"hits6 { type ipv6_addr; flags dynamic,timeout; timeout 1d; size 131072; }",
	"lit_tcp { type inet_service; flags interval; }",
	"lit_udp { type inet_service; flags interval; }",
	"sshports { type inet_service; flags interval; }",
	"open_tcp { type inet_service; flags interval; }",
	"open_udp { type inet_service; flags interval; }",
	"untrack_udp { type inet_service; }",
	"outflood4 { type ipv4_addr; flags dynamic,timeout; timeout 1m; size 65536; }",
	"outflood6 { type ipv6_addr; flags dynamic,timeout; timeout 1m; size 65536; }",
}

var counters = []string{"banned", "invalid", "new", "flood", "conncap", "lockdown", "closed", "scan", "scanned", "outbound_abuse"}

// Sets refilled on every rendering. The ban, trust and known sets are not:
// they carry state the rendering must not lose.
var refilled = []string{"tports", "uports", "exempt", "allow4", "allow6", "flood4", "flood6", "conn4", "conn6", "open_tcp", "open_udp", "lit_tcp", "lit_udp", "sshports", "untrack_udp", "outflood4", "outflood6"}

func elements(ports []int) string {
	ports = slices.Clone(ports)
	slices.Sort(ports)
	ports = slices.Compact(ports)
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = fmt.Sprint(p)
	}
	return strings.Join(parts, ", ")
}

// render is one atomic nft transaction that creates the table if needed and
// replaces its rules and configuration sets, keeping bans and trust.
func render(p params) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("add table inet %s", table)
	for _, d := range setDefs {
		w("add set inet %s %s", table, d)
	}
	for _, c := range counters {
		w("add counter inet %s %s", table, c)
	}
	w("add chain inet %s raw { type filter hook prerouting priority -300; policy accept; }", table)
	w("add chain inet %s guard { type filter hook prerouting priority -150; policy accept; }", table)
	w("add chain inet %s input { type filter hook input priority 10; policy accept; }", table)
	// Before every filter chain (ufw's and iptables' sit at 0, firewalld's at
	// 10): one that drops a probe first would hide it from the trap.
	w("add chain inet %s watch { type filter hook input priority -10; policy accept; }", table)
	w("add chain inet %s rawcheck", table)
	w("add chain inet %s check", table)
	w("add chain inet %s tcpcheck", table)
	w("add chain inet %s badflags", table)
	w("add chain inet %s scanner", table)
	// The answers to untracked queries leave untracked too.
	w("add chain inet %s rawout { type filter hook output priority -300; policy accept; }", table)
	// Outbound IP-reputation guard (blocks raw SMTP spam on port 25 to public
	// destinations across every core).
	w("add chain inet %s outguard { type filter hook output priority 0; policy accept; }", table)
	for _, c := range []string{"raw", "guard", "input", "watch", "rawcheck", "check", "tcpcheck", "badflags", "scanner", "rawout", "outguard"} {
		w("flush chain inet %s %s", table, c)
	}
	for _, s := range refilled {
		w("flush set inet %s %s", table, s)
	}
	untrack := p.Untrack
	if p.UntrackMode == untrackOff {
		untrack = nil
	}
	if p.UntrackMode == untrackTimeout && len(untrack) > 0 {
		for _, f := range [][2]string{{"4", "ip"}, {"6", "ip6"}} {
			w("add ct timeout inet %s mdns%s { protocol udp; l3proto %s; policy = { unreplied: %d, replied: %d }; }",
				table, f[0], f[1], untrackTimeoutSeconds, untrackTimeoutSeconds)
		}
	}
	for name, ports := range map[string][]int{"tports": p.TCPPorts, "uports": p.UDPPorts, "exempt": p.Exempt, "untrack_udp": untrack} {
		if len(ports) > 0 {
			w("add element inet %s %s { %s }", table, name, elements(ports))
		}
	}
	var v4, v6 []string
	for _, prefix := range mergePrefixes(p.Allow) {
		if prefix.Addr().Is4() {
			v4 = append(v4, prefix.String())
		} else {
			v6 = append(v6, prefix.String())
		}
	}
	for name, ranges := range map[string][]portRange{"open_tcp": p.OpenTCP, "open_udp": p.OpenUDP, "lit_tcp": p.LitTCP, "lit_udp": p.LitUDP, "sshports": p.SSH} {
		if merged := mergeRanges(ranges); len(merged) > 0 {
			parts := make([]string, len(merged))
			for i, r := range merged {
				parts[i] = r.String()
			}
			w("add element inet %s %s { %s }", table, name, strings.Join(parts, ", "))
		}
	}
	if len(v4) > 0 {
		w("add element inet %s allow4 { %s }", table, strings.Join(v4, ", "))
	}
	if len(v6) > 0 {
		w("add element inet %s allow6 { %s }", table, strings.Join(v6, ", "))
	}
	rule := func(chain, body string) { w("add rule inet %s %s %s", table, chain, body) }
	rule("raw", `iifname "lo" return`)
	rule("raw", "meta l4proto tcp jump tcpcheck")
	rule("guard", `iifname "lo" return`)
	if len(untrack) > 0 && p.UntrackMode == untrackTimeout {
		// After conntrack: the kernel sets a timeout only on the entry of a
		// brand-new connection, which does not exist yet in the raw hook.
		rule("guard", `meta nfproto ipv4 udp dport @untrack_udp fib daddr type local ct timeout set "mdns4"`)
		rule("guard", `meta nfproto ipv6 udp dport @untrack_udp fib daddr type local ct timeout set "mdns6"`)
	}
	trusted := func(chain string) {
		rule(chain, "ip saddr @allow4 return")
		rule(chain, "ip6 saddr @allow6 return")
		for _, set := range []string{"trust", "known", "busy"} {
			rule(chain, "ip saddr @"+set+"4 return")
			rule(chain, "ip6 saddr & ffff:ffff:ffff:ffff:: @"+set+"6 return")
		}
	}
	if p.Trap {
		// A scanner opens nothing new but an SSH session (so an admin who
		// scanned their own server keeps a way in) and gets no answer to a
		// ping. Replies to the server's own connections are established and
		// pass: a wrong ban never cuts traffic already flowing. A user who
		// shares the address (carrier NAT) and is known still gets in.
		// Untracked: an MDNS query is never "new", yet a scanner's still
		// counts as one.
		rule("guard", "ct state { new, untracked } ip saddr @scan4 jump scanner")
		rule("guard", "ct state { new, untracked } ip6 saddr & ffff:ffff:ffff:ffff:: @scan6 jump scanner")
		trusted("scanner")
		rule("scanner", "meta l4proto { tcp, udp } th dport @sshports return")
		rule("scanner", `meta l4proto { tcp, udp } counter name "scanned" drop`)
		rule("scanner", `icmp type echo-request counter name "scanned" drop`)
		rule("scanner", `icmpv6 type echo-request counter name "scanned" drop`)
	}
	for _, pair := range [][2]string{{"raw", "rawcheck"}, {"guard", "check"}} {
		rule(pair[0], "tcp dport @tports jump "+pair[1])
		rule(pair[0], "udp dport @uports jump "+pair[1])
	}
	for _, chain := range []string{"rawcheck", "check"} {
		rule(chain, "ip saddr @allow4 return")
		rule(chain, "ip6 saddr @allow6 return")
	}
	rule("rawcheck", `ip saddr @ban4 counter name "banned" drop`)
	rule("rawcheck", `ip6 saddr & ffff:ffff:ffff:ffff:: @ban6 counter name "banned" drop`)
	// After the ban check, so a banned address stays dropped.
	switch {
	case len(untrack) == 0:
	case p.UntrackMode == untrackNotrack:
		// Only queries to this machine: a container's or a VPN client's own
		// DNS query passing through to port 53 elsewhere needs its entry
		// for masquerade.
		rule("raw", "udp dport @untrack_udp fib daddr type local notrack")
		rule("rawout", `oifname != "lo" udp sport @untrack_udp notrack`)
	}

	// Probes no real stack sends, on every port: nmap's NULL, FIN and Xmas
	// scans, SYN with FIN or RST. Their sender is a scanner. Nearly every
	// packet carries ACK and leaves after the first rule.
	rule("tcpcheck", "tcp flags & ack == ack return")
	rule("tcpcheck", "ip saddr @allow4 return")
	rule("tcpcheck", "ip6 saddr @allow6 return")
	for _, f := range []string{
		"tcp flags & (fin|syn) == (fin|syn)",
		"tcp flags & (syn|rst) == (syn|rst)",
		"tcp flags & (syn|urg) == (syn|urg)",
		"tcp flags & (syn|psh) == (syn|psh)",
		"tcp flags & (fin|rst) == (fin|rst)",
		"tcp flags & (rst|urg) == (rst|urg)",
		"tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0",
		"tcp flags & (fin|ack) == fin",
	} {
		rule("tcpcheck", f+" goto badflags")
	}
	// Dropped from everyone; marked a scanner unless a user vouches for it.
	for _, set := range []string{"trust", "known", "busy"} {
		rule("badflags", "ip saddr @"+set+`4 counter name "invalid" drop`)
		rule("badflags", "ip6 saddr & ffff:ffff:ffff:ffff:: @"+set+`6 counter name "invalid" drop`)
	}
	if p.Trap {
		rule("badflags", fmt.Sprintf(`meta nfproto ipv4 add @scan4 { ip saddr timeout %ds } counter name "invalid" drop`, p.ScanSeconds))
		rule("badflags", fmt.Sprintf(`meta nfproto ipv6 add @scan6 { ip6 saddr & ffff:ffff:ffff:ffff:: timeout %ds } counter name "invalid" drop`, p.ScanSeconds))
	}
	rule("badflags", `counter name "invalid" drop`)

	// The trap: knocking on ports where nothing listens. Only unicast NEW
	// tcp/udp from strangers counts; never the ephemeral range (a late reply
	// to the server's own expired flow lands there), traceroute or DHCP.
	if p.Trap {
		rule("watch", `iifname "lo" return`)
		rule("watch", "ct state != new return")
		rule("watch", "meta pkttype != host return")
		rule("watch", "meta l4proto != { tcp, udp } return")
		trusted("watch")
		rule("watch", "tcp dport @lit_tcp return")
		rule("watch", "udp dport @lit_udp return")
		rule("watch", fmt.Sprintf("th dport %d-%d return", p.Ephemeral.from, p.Ephemeral.to))
		rule("watch", "udp dport 33434-33534 return")
		rule("watch", "udp sport 67 udp dport 68 return")
		rule("watch", "udp sport 547 udp dport 546 return")
		for _, f := range [][2]string{{"4", "ip saddr"}, {"6", v6Key}} {
			rule("watch", fmt.Sprintf("%s . meta l4proto . th dport @seen%s return", f[1], f[0]))
			rule("watch", fmt.Sprintf("add @seen%s { %s . meta l4proto . th dport }", f[0], f[1]))
			rule("watch", fmt.Sprintf(`add @hits%s { %s limit rate over %d/day burst %d packets } add @scan%s { %s timeout %ds } counter name "scan"`,
				f[0], f[1], scanDistinct, scanDistinct, f[0], f[1], p.ScanSeconds))
		}
	}

	rule("check", `ct state invalid counter name "invalid" drop`)
	// A connection that has carried real traffic (2000 packets from the
	// client: megabytes) marks its address busy: a CDN's or a relay's edge,
	// whose users the core sees by their forwarded address and so can never
	// vouch for the edge itself. Matches once per connection.
	rule("check", fmt.Sprintf("ct state established ct original packets %d update @busy4 { ip saddr }", busyPackets))
	rule("check", fmt.Sprintf("ct state established ct original packets %d update @busy6 { ip6 saddr & ffff:ffff:ffff:ffff:: }", busyPackets))
	rule("check", "ct state != new return")
	rule("check", `counter name "new"`)
	rule("check", "ip saddr @trust4 return")
	rule("check", "ip6 saddr & ffff:ffff:ffff:ffff:: @trust6 return")
	rule("check", "ip saddr @busy4 return")
	rule("check", "ip6 saddr & ffff:ffff:ffff:ffff:: @busy6 return")
	// MDNS ports receive the public resolvers' queries: many, from few
	// addresses, every one a new flow. Limiting them would cut every user.
	rule("check", "th dport @exempt return")
	if p.Lockdown {
		rule("check", "ip saddr @known4 return")
		rule("check", "ip6 saddr & ffff:ffff:ffff:ffff:: @known6 return")
		rule("check", `counter name "lockdown" drop`)
	}
	for _, f := range [][2]string{{"4", "ip saddr"}, {"6", v6Key}} {
		limit := fmt.Sprintf("add @flood%s { %s limit rate over %d/second burst %d packets }", f[0], f[1], p.Rate, p.Burst)
		if p.Ban {
			rule("check", fmt.Sprintf(`%s add @ban%s { %s timeout %ds } counter name "flood" drop`, limit, f[0], f[1], p.BanSeconds))
		} else {
			rule("check", limit+` counter name "flood" drop`)
		}
	}
	for _, f := range [][2]string{{"4", "ip saddr"}, {"6", v6Key}} {
		if !p.NoConnCap {
			rule("check", fmt.Sprintf(`add @conn%s { %s ct count over %d } counter name "conncap" drop`, f[0], f[1], p.MaxConn))
		}
	}
	if p.Firewall {
		// Only NEW connections to closed ports are dropped: replies to what
		// the server itself opened (the panel, users' destinations, DNS)
		// are established, and loopback, private networks and the ICMP that
		// keeps paths working always pass.
		rule("input", `iifname "lo" return`)
		rule("input", "ct state established,related return")
		rule("input", "ip saddr @allow4 return")
		rule("input", "ip6 saddr @allow6 return")
		if p.StealthPing {
			for _, set := range []string{"trust", "known"} {
				rule("input", "icmp type echo-request ip saddr @"+set+"4 return")
				rule("input", "icmpv6 type echo-request ip6 saddr & ffff:ffff:ffff:ffff:: @"+set+"6 return")
			}
			rule("input", "icmp type echo-request drop")
			rule("input", "icmpv6 type echo-request drop")
		} else {
			rule("input", "icmp type echo-request limit rate 10/second burst 20 packets return")
			rule("input", "icmp type echo-request drop")
			rule("input", "icmpv6 type echo-request limit rate 10/second burst 20 packets return")
			rule("input", "icmpv6 type echo-request drop")
		}
		rule("input", "meta l4proto icmp return")
		rule("input", "meta l4proto ipv6-icmp return")
		rule("input", "udp sport 67 udp dport 68 return")
		rule("input", "udp sport 547 udp dport 546 return")
		rule("input", "tcp dport @open_tcp return")
		rule("input", "udp dport @open_udp return")
		rule("input", `meta l4proto { tcp, udp } counter name "closed" drop`)
	}
	if p.BlockSMTP || p.BlockAbusePorts || p.OutboundScanGuard {
		// Outbound IP-reputation guard across every core: loopback, private
		// networks and AllowList are always exempt; only NEW outbound flows are
		// inspected so established traffic pays zero cost.
		rule("outguard", `oifname "lo" return`)
		rule("outguard", "ct state != new return")
		rule("outguard", "ip daddr @allow4 return")
		rule("outguard", "ip6 daddr @allow6 return")
		if p.BlockSMTP {
			// Prevent compromised/abusive subscribers from sending raw SMTP spam
			// on port 25 and getting the server IP blacklisted (Spamhaus, hosting
			// abuse desks). Authenticated mail submission (465/587) stays open.
			rule("outguard", `tcp dport 25 counter name "outbound_abuse" drop`)
		}
		if p.BlockAbusePorts {
			// Block classic worm, telnet brute-force and UDP amplification ports
			// on public destinations (Telnet 23, MSRPC 135, NetBIOS 137-139,
			// SMB 445, QOTD 17, Chargen 19, SSDP 1900, Memcached 11211).
			rule("outguard", `tcp dport { 23, 135, 137-139, 445 } counter name "outbound_abuse" drop`)
			rule("outguard", `udp dport { 17, 19, 135, 137-139, 445, 1900, 11211 } counter name "outbound_abuse" drop`)
		}
		if p.OutboundScanGuard {
			// Dampen targeted outbound port-scans / SYN floods against a single
			// external host on non-web/non-DNS ports without touching normal
			// HTTP/HTTPS/DNS/CDN traffic.
			rule("outguard", `tcp dport != { 53, 80, 443, 8080, 8443 } add @outflood4 { ip daddr limit rate over 40/second burst 80 packets } counter name "outbound_abuse" drop`)
			rule("outguard", `tcp dport != { 53, 80, 443, 8080, 8443 } add @outflood6 { ip6 daddr & ffff:ffff:ffff:ffff:: limit rate over 40/second burst 80 packets } counter name "outbound_abuse" drop`)
		}
	}
	return b.String()
}

// key is what the sets hold for an address: itself for IPv4, its /64 for
// IPv6. One IPv6 subscriber gets a whole /64 and can rotate through it, so a
// limit or a ban per address would never hold.
func key(a netip.Addr) netip.Addr {
	if a.Is6() && !a.Is4In6() {
		p, _ := a.Prefix(64)
		return p.Addr()
	}
	return a
}

func setFor(base string, a netip.Addr) string {
	if a.Is4() {
		return base + "4"
	}
	return base + "6"
}

// refresh (re)sets each address's timeout in a set, present or not: add
// makes sure it exists, delete then add replaces its timeout. Inside one
// transaction, so an element that expires meanwhile cannot fail it.
func refresh(base string, addrs []netip.Addr, seconds int) string {
	var b strings.Builder
	for _, a := range addrs {
		a = key(a)
		set := setFor(base, a)
		fmt.Fprintf(&b, "add element inet %s %s { %s }\n", table, set, a)
		fmt.Fprintf(&b, "delete element inet %s %s { %s }\n", table, set, a)
		fmt.Fprintf(&b, "add element inet %s %s { %s timeout %ds }\n", table, set, a, seconds)
	}
	return b.String()
}

// remove takes addresses out of a set, present or not.
func remove(base string, addrs []netip.Addr) string {
	var b strings.Builder
	for _, a := range addrs {
		a = key(a)
		set := setFor(base, a)
		fmt.Fprintf(&b, "add element inet %s %s { %s }\n", table, set, a)
		fmt.Fprintf(&b, "delete element inet %s %s { %s }\n", table, set, a)
	}
	return b.String()
}
