package shield

import (
	"bufio"
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// listener is a socket waiting for connections from outside.
type listener struct {
	udp     bool
	port    uint16
	program string // the owning process's name; "" for V2bX itself or the kernel
	kernel  bool   // no process owns it: WireGuard, VXLAN
}

// keptPrograms stay reachable when the firewall closes ports: remote
// access, web servers (a panel may share the machine), and other proxy and
// VPN programs an operator runs beside V2bX. Matched by prefix against the
// process name (the kernel cuts it to 15 characters).
var keptPrograms = []string{
	"sshd", "dropbear", "nginx", "caddy", "apache2", "httpd", "haproxy", "traefik",
	"lighttpd", "openresty", "envoy", "xray", "v2ray", "sing-box", "hysteria", "x-ui",
	"3x-ui", "trojan", "tuic", "naive", "gost", "trusttunnel", "V2bX", "v2bx",
	"openvpn", "ocserv", "wg-quick", "tailscaled",
}

func keptProgram(name string) bool {
	if name == "" {
		return true // V2bX itself, or the kernel (WireGuard, VXLAN)
	}
	for _, p := range keptPrograms {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

type procSocket struct {
	inode uint64 // 0 for the kernel's own sockets
	port  uint16
}

// parseProcNet reads /proc/net/{tcp,tcp6,udp,udp6}: the sockets waiting for
// connections on an address the internet can reach.
func parseProcNet(text string, udp bool) []procSocket {
	var out []procSocket
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		state := f[3]
		if (!udp && state != "0A") || (udp && state != "07") {
			continue
		}
		if udp && !strings.HasSuffix(f[2], ":0000") {
			continue // a connected UDP socket is a client
		}
		host, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(portHex, 16, 16)
		if err != nil || port == 0 {
			continue
		}
		addr, ok := procAddr(host)
		if !ok || !addr.IsUnspecified() && !public(addr) {
			continue // loopback or a private network: never closed anyway
		}
		inode, err := strconv.ParseUint(f[9], 10, 64)
		if err != nil {
			continue
		}
		out = append(out, procSocket{inode, uint16(port)})
	}
	return out
}

// procAddr decodes the kernel's hex address: 32-bit words in host (little
// endian) order.
func procAddr(h string) (netip.Addr, bool) {
	raw, err := hex.DecodeString(h)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.Addr{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	if len(raw) == 4 {
		return netip.AddrFrom4([4]byte(raw)), true
	}
	return netip.AddrFrom16([16]byte(raw)).Unmap(), true
}

// parseSSHPorts reads Port lines of an sshd configuration.
func parseSSHPorts(text string) []uint16 {
	var out []uint16
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(strings.SplitN(line, "#", 2)[0])
		if len(f) == 2 && strings.EqualFold(f[0], "port") {
			if p, err := strconv.ParseUint(f[1], 10, 16); err == nil && p > 0 {
				out = append(out, uint16(p))
			}
		}
	}
	return out
}

// portPolicy decides which ports stay open. always is opened whatever
// listens (SSH, the nodes' ports, OpenPorts). Of what listens: the kernel's
// sockets, the programs in keptPrograms, and sockets no visible process
// owns stay open; everything else is closed and listed in closed. An
// unowned socket is V2bX's own, or a host program's when V2bX runs in a
// container with the host's network: kept either way.
//
// A UDP socket in the kernel's ephemeral port range is a client's (V2bX's
// cores open one per relayed UDP flow), not a listener, unless its program
// listens on that TCP port too: it is neither opened nor reported. A UDP
// service on such a port is opened by the node ports or OpenPorts.
func portPolicy(ls []listener, always []portRangeProto, ephemeral portRange) (tcp, udp []portRange, closed []string) {
	for _, r := range always {
		if r.tcp {
			tcp = append(tcp, r.portRange)
		}
		if r.udp {
			udp = append(udp, r.portRange)
		}
	}
	tcpOf := map[string]map[uint16]bool{}
	for _, l := range ls {
		if !l.udp {
			if tcpOf[l.program] == nil {
				tcpOf[l.program] = map[uint16]bool{}
			}
			tcpOf[l.program][l.port] = true
		}
	}
	one := func(p uint16) portRange { return portRange{p, p} }
	var shut []listener
	for _, l := range ls {
		ephemeralUDP := l.udp && l.port >= ephemeral.from && l.port <= ephemeral.to && !tcpOf[l.program][l.port]
		switch {
		case l.kernel:
		case l.program == "", keptProgram(l.program):
			if ephemeralUDP {
				continue
			}
		default:
			if !ephemeralUDP {
				shut = append(shut, l)
			}
			continue
		}
		if l.udp {
			udp = append(udp, one(l.port))
		} else {
			tcp = append(tcp, one(l.port))
		}
	}
	tcp, udp = mergeRanges(tcp), mergeRanges(udp)
	seen := map[string]bool{}
	for _, l := range shut {
		open, proto := tcp, "tcp"
		if l.udp {
			open, proto = udp, "udp"
		}
		if inRanges(open, l.port) {
			continue
		}
		item := fmt.Sprintf("%d/%s (%s)", l.port, proto, l.program)
		if !seen[item] {
			seen[item] = true
			closed = append(closed, item)
		}
	}
	slices.Sort(closed)
	return tcp, udp, closed
}

type portRangeProto struct {
	portRange
	tcp, udp bool
}

func inRanges(rs []portRange, p uint16) bool {
	for _, r := range rs {
		if p >= r.from && p <= r.to {
			return true
		}
	}
	return false
}

// parseEphemeral reads ip_local_port_range ("32768\t60999").
func parseEphemeral(text string) portRange {
	f := strings.Fields(text)
	if len(f) == 2 {
		a, errA := strconv.ParseUint(f[0], 10, 16)
		b, errB := strconv.ParseUint(f[1], 10, 16)
		if errA == nil && errB == nil && a > 0 && b >= a {
			return portRange{uint16(a), uint16(b)}
		}
	}
	return portRange{32768, 60999}
}

// otherFirewall names a firewall already filtering incoming connections, in
// the output of nft -j list chains: a chain on the input hook that drops by
// default, or firewalld's table. "" when there is none.
func otherFirewall(data []byte) string {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return ""
	}
	for _, obj := range doc.Nftables {
		raw, ok := obj["chain"]
		if !ok {
			continue
		}
		var c struct {
			Table  string `json:"table"`
			Name   string `json:"name"`
			Hook   string `json:"hook"`
			Policy string `json:"policy"`
		}
		if json.Unmarshal(raw, &c) != nil || c.Table == table {
			continue
		}
		if c.Table == "firewalld" {
			return "firewalld"
		}
		if c.Hook == "input" && c.Policy == "drop" {
			return c.Table + " " + c.Name
		}
	}
	return ""
}

// litPorts is where something listens, whatever it is, plus always: the
// ports a knock on is not a scan. A UDP socket in the ephemeral range is left
// out (the trap never counts that range, and V2bX opens one per relayed flow).
func litPorts(ls []listener, always []portRangeProto, ephemeral portRange) (tcp, udp []portRange) {
	for _, r := range always {
		if r.tcp {
			tcp = append(tcp, r.portRange)
		}
		if r.udp {
			udp = append(udp, r.portRange)
		}
	}
	for _, l := range ls {
		if !l.udp {
			tcp = append(tcp, portRange{l.port, l.port})
		} else if l.port < ephemeral.from || l.port > ephemeral.to {
			udp = append(udp, portRange{l.port, l.port})
		}
	}
	return mergeRanges(tcp), mergeRanges(udp)
}

// sshPortsOf: 22, sshd_config's ports, and wherever sshd or dropbear
// listens. A banned scanner may still open these.
func sshPortsOf(ls []listener, configured []uint16) []portRange {
	out := []portRange{{22, 22}}
	for _, p := range configured {
		out = append(out, portRange{p, p})
	}
	for _, l := range ls {
		if !l.udp && (strings.HasPrefix(l.program, "sshd") || strings.HasPrefix(l.program, "dropbear")) {
			out = append(out, portRange{l.port, l.port})
		}
	}
	return mergeRanges(out)
}

// ufwBlocked lists the node sockets ufw drops: "443/udp". ufw keeps its
// rules as "### tuple ### allow udp 443 0.0.0.0/0 any 0.0.0.0/0 in" lines in
// user.rules; an allow (or limit) from anywhere opens the port, any other
// rule does not. A default incoming policy of ACCEPT opens everything.
func ufwBlocked(rules, defaults string, ls []listener, nodePorts map[int]bool) []string {
	for _, line := range strings.Split(defaults, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && k == "DEFAULT_INPUT_POLICY" && strings.EqualFold(strings.Trim(v, `"' `), "ACCEPT") {
			return nil
		}
	}
	type rule struct {
		proto  string
		ranges []portRange
	}
	var allowed []rule
	for _, line := range strings.Split(rules, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "### tuple ###")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 6 || (f[0] != "allow" && f[0] != "limit") || (f[5] != "0.0.0.0/0" && f[5] != "::/0") {
			continue
		}
		if f[len(f)-1] == "out" {
			continue
		}
		r := rule{proto: f[1]}
		if f[2] == "any" {
			r.ranges = []portRange{{1, 65535}}
		}
		for _, part := range strings.Split(f[2], ",") {
			lo, hi, _ := strings.Cut(part, ":")
			a, err1 := strconv.ParseUint(lo, 10, 16)
			b, err2 := strconv.ParseUint(cmp.Or(hi, lo), 10, 16)
			if err1 == nil && err2 == nil && a <= b {
				r.ranges = append(r.ranges, portRange{uint16(a), uint16(b)})
			}
		}
		allowed = append(allowed, r)
	}
	open := func(port uint16, proto string) bool {
		for _, r := range allowed {
			if r.proto != "any" && r.proto != proto {
				continue
			}
			for _, pr := range r.ranges {
				if port >= pr.from && port <= pr.to {
					return true
				}
			}
		}
		return false
	}
	var out []string
	for _, l := range ls {
		proto := "tcp"
		if l.udp {
			proto = "udp"
		}
		if nodePorts[int(l.port)] && !open(l.port, proto) {
			out = append(out, fmt.Sprintf("%d/%s", l.port, proto))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
