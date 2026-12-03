package shield

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// MDNS and connection tracking.
//
// An MDNS node's port receives the public resolvers' queries: hundreds a
// second, each from a fresh source port, so each one a new connection
// tracking entry that lives nf_conntrack_udp_timeout (30 s) for one question
// and one answer. On a small server those entries alone filled the table,
// the shield took the full table for an attack, and lockdown shut every other
// node to new users. The entries buy nothing: MDNS ports are never limited
// (they are exempt), and a DNS exchange needs no state.
//
// So the queries and their answers skip connection tracking (notrack, in the
// raw hooks, before conntrack sees them). That is safe unless something
// needs the entries: a NAT rule that rewrites the port (Docker publishing it,
// a redirect to another port), or another firewall that accepts only
// connections it tracked as new. Then the entries are kept but live 5
// seconds instead of 30 (a ct timeout policy): six times fewer. And if the
// kernel refuses either rule, the shield runs without it, as before.
const (
	untrackOff     = iota // tracked as before
	untrackTimeout        // tracked, 5 s
	untrackNotrack        // not tracked
)

var untrackNames = []string{"off", "short timeout", "untracked"}

// untrackTimeoutSeconds is how long a tracked MDNS exchange is kept when it
// cannot skip tracking: a resolver's answer comes in milliseconds.
const untrackTimeoutSeconds = 5

// natRewrites reports why a NAT rule in the ruleset may rewrite one of
// ports ("" when none can). data is `nft -j list table` output of tables
// other than the shield's. A dnat or redirect rule in a table with a NAT
// chain counts when it matches one of ports, or sends traffic to one of them
// (5353 redirected to 53: the reply leaves from 53 and must be translated
// back). A rule whose ports come from a named set or a map counts too
// (unknown). iptables-nft's DNAT and REDIRECT targets (Docker's) show no
// destination in JSON; xtTo has it from the text listing, by rule handle
// (xtTargets), and a target missing there counts as unknown.
func natRewrites(data []byte, xtTo map[int]string, ports []int) string {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return ""
	}
	natTables := map[string]bool{}
	for _, obj := range doc.Nftables {
		var c struct {
			Family, Table, Type string
		}
		if raw, ok := obj["chain"]; ok && json.Unmarshal(raw, &c) == nil && c.Type == "nat" {
			natTables[c.Family+" "+c.Table] = true
		}
	}
	for _, obj := range doc.Nftables {
		raw, ok := obj["rule"]
		if !ok {
			continue
		}
		var r struct {
			Family, Table, Chain string
			Handle               int
			Expr                 []map[string]json.RawMessage
		}
		if json.Unmarshal(raw, &r) != nil || !natTables[r.Family+" "+r.Table] {
			continue
		}
		rewrites, matched, unknown := false, []int(nil), false
		dportSeen := false
		var targets []int
		targetUnknown := false
		for _, e := range r.Expr {
			for _, kind := range []string{"dnat", "redirect"} {
				raw, ok := e[kind]
				if !ok {
					continue
				}
				rewrites = true
				var to struct{ Port json.RawMessage }
				if json.Unmarshal(raw, &to) != nil {
					targetUnknown = true
				} else if len(to.Port) > 0 {
					got, ok := portValues(to.Port, ports)
					targetUnknown = targetUnknown || !ok
					targets = append(targets, got...)
				}
			}
			if x, ok := e["xt"]; ok {
				var xt struct{ Type, Name string }
				if json.Unmarshal(x, &xt) == nil && xt.Type == "target" && (xt.Name == "DNAT" || xt.Name == "REDIRECT") {
					rewrites = true
					dest, listed := xtTo[r.Handle]
					from, to, has, ok := targetPort(dest)
					switch {
					case !listed || !ok:
						targetUnknown = true
					case has:
						targets = append(targets, within(ports, from, to)...)
					}
				}
			}
			if m, ok := e["match"]; ok {
				var mt struct {
					Op    string
					Left  map[string]json.RawMessage
					Right json.RawMessage
				}
				if json.Unmarshal(m, &mt) != nil {
					continue
				}
				var pl struct{ Field string }
				if p, ok := mt.Left["payload"]; !ok || json.Unmarshal(p, &pl) != nil || pl.Field != "dport" {
					continue
				}
				dportSeen = true
				got, ok := portValues(mt.Right, ports)
				if !ok || mt.Op == "!=" {
					unknown = true
				}
				matched = append(matched, got...)
			}
		}
		if !rewrites {
			continue
		}
		where := fmt.Sprintf("%s %s %s", r.Family, r.Table, r.Chain)
		switch {
		case targetUnknown:
			return "a NAT rule in " + where + " sends traffic to a port nft does not show"
		case len(targets) > 0:
			return fmt.Sprintf("a NAT rule in %s sends traffic to port %d", where, targets[0])
		case !dportSeen:
			return "a NAT rule in " + where + " rewrites every port"
		case unknown:
			return "a NAT rule in " + where + " rewrites ports it names indirectly"
		case len(matched) > 0:
			return fmt.Sprintf("a NAT rule in %s rewrites port %d", where, matched[0])
		}
	}
	return ""
}

// xtTargets reads `nft -a list table` text: the destination of each dnat
// and redirect rule ("172.17.0.2:53", ":53"), by rule handle.
func xtTargets(text string) map[int]string {
	out := map[int]string{}
	for _, line := range strings.Split(text, "\n") {
		_, h, ok := strings.Cut(line, "# handle ")
		if !ok {
			continue
		}
		handle, err := strconv.Atoi(strings.TrimSpace(h))
		if err != nil {
			continue
		}
		f := strings.Fields(line)
		for i, word := range f {
			if word != "dnat" && word != "redirect" {
				continue
			}
			to := "" // "redirect" alone keeps the port
			for j := i + 1; j < len(f); j++ {
				if f[j] == "ip" || f[j] == "ip6" {
					continue // dnat ip to …
				}
				if f[j] == "to" && j+1 < len(f) {
					to = f[j+1]
				}
				break
			}
			out[handle] = to
			break
		}
	}
	return out
}

// targetPort reads the port of a NAT destination: "172.17.0.2:53",
// "[2001:db8::1]:53", ":53-60". has is false when it names no port (the
// port is kept); ok is false when it cannot be read.
func targetPort(to string) (from, upto int, has, ok bool) {
	if to == "" {
		return 0, 0, false, true
	}
	if strings.HasPrefix(to, "[") {
		_, rest, found := strings.Cut(to, "]")
		if !found {
			return 0, 0, false, false
		}
		to = rest
	} else if strings.Count(to, ":") > 1 {
		return 0, 0, false, true // a bare IPv6 address: no port
	}
	i := strings.LastIndex(to, ":")
	if i < 0 {
		return 0, 0, false, !strings.ContainsAny(to, "@{$") // an address alone, or a map
	}
	lo, hi, isRange := strings.Cut(to[i+1:], "-")
	a, err1 := strconv.Atoi(lo)
	b, err2 := a, error(nil)
	if isRange {
		b, err2 = strconv.Atoi(hi)
	}
	if err1 != nil || err2 != nil {
		return 0, 0, false, false
	}
	return a, b, true, true
}

// portValues is which of ports a match's right side holds: a number, a
// range or an anonymous set of them. ok is false for anything else (a named
// set, a map).
func portValues(raw json.RawMessage, ports []int) (hits []int, ok bool) {
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return within(ports, n, n), true
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return nil, false
	}
	if r, has := obj["range"]; has {
		var ab [2]int
		if json.Unmarshal(r, &ab) != nil {
			return nil, false
		}
		return within(ports, ab[0], ab[1]), true
	}
	if s, has := obj["set"]; has {
		var items []json.RawMessage
		if json.Unmarshal(s, &items) != nil {
			return nil, false
		}
		for _, it := range items {
			got, ok := portValues(it, ports)
			if !ok {
				return nil, false
			}
			hits = append(hits, got...)
		}
		return hits, true
	}
	return nil, false
}

func within(ports []int, from, to int) []int {
	var out []int
	for _, p := range ports {
		if p >= from && p <= to {
			out = append(out, p)
		}
	}
	return out
}

// ufwTable reports whether a table holds ufw's chains (ufw on iptables-nft):
// its rules are read from ufw's own files instead.
func ufwTable(data []byte) bool {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return false
	}
	for _, obj := range doc.Nftables {
		var c struct{ Name string }
		if raw, ok := obj["chain"]; ok && json.Unmarshal(raw, &c) == nil && strings.HasPrefix(c.Name, "ufw-") {
			return true
		}
	}
	return false
}

// ufwLimits reports whether a ufw rule rate-limits one of ports: "limit"
// rules count only connections conntrack saw as new, so an untracked query
// would fall through to the default drop.
func ufwLimits(rules string, ports []int) bool {
	for _, line := range strings.Split(rules, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "### tuple ###")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 3 || f[0] != "limit" || f[1] == "tcp" {
			continue
		}
		if f[2] == "any" {
			return true
		}
		for _, part := range strings.Split(f[2], ",") {
			lo, hi, _ := strings.Cut(part, ":")
			a, err1 := strconv.Atoi(lo)
			b, err2 := strconv.Atoi(hi)
			if err2 != nil {
				b, err2 = a, err1
			}
			if err1 == nil && err2 == nil && len(within(ports, a, b)) > 0 {
				return true
			}
		}
	}
	return false
}

// conntrackTop reads /proc/net/nf_conntrack and says which destination
// ports hold most of the table, for the lockdown message: "97% udp/53
// (mdns:13), 2% tcp/2053 (trusttunnel:7)". At most limit lines are read.
func conntrackTop(r io.Reader, labels map[int]string, limit int) string {
	counts := map[string]int{}
	total := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<16)
	for total < limit && sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		proto := f[2]
		key := proto
		for _, x := range f[4:] {
			if v, ok := strings.CutPrefix(x, "dport="); ok {
				key = proto + "/" + v
				break
			}
		}
		counts[key]++
		total++
	}
	if total == 0 {
		return ""
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if counts[keys[i]] != counts[keys[j]] {
			return counts[keys[i]] > counts[keys[j]]
		}
		return keys[i] < keys[j]
	})
	var parts []string
	for _, k := range keys[:min(3, len(keys))] {
		part := fmt.Sprintf("%d%% %s", counts[k]*100/total, k)
		if _, port, ok := strings.Cut(k, "/"); ok {
			if n, err := strconv.Atoi(port); err == nil && labels[n] != "" {
				part += " (" + labels[n] + ")"
			}
		}
		parts = append(parts, part)
	}
	return fmt.Sprintf("%s of %d entries", strings.Join(parts, ", "), total)
}

// Conntrack hash buckets. The kernel sizes the hash table at boot from the
// RAM (a few thousand buckets on a small server) and does not grow it when
// nf_conntrack_max is raised, so a full table of 65536 entries hangs 16 or
// more in each bucket and every packet walks that chain. A quarter of the
// table's size keeps the chains about 4 long for 8 bytes a bucket: 128 KB for
// a 65536-entry table. The table's size itself is left to the RAM rule in
// harden: a bigger one only gives a flood more memory to fill, and MDNS, what
// filled it, no longer enters it.
const (
	bucketsPath   = "/proc/sys/net/netfilter/nf_conntrack_buckets"
	hashsizePath  = "/sys/module/nf_conntrack/parameters/hashsize"
	maxPath       = "/proc/sys/net/netfilter/nf_conntrack_max"
	bucketsLimit  = 262144 // 2 MB of buckets
	bucketsFactor = 4
)

// raiseBuckets raises the conntrack hash to a quarter of nf_conntrack_max,
// never lowering it. read returns 0 for a file it cannot read. The sysctl is
// writable only in the host's network namespace on some kernels; the module
// parameter is the older way. When neither takes the value, warning gives the
// command an operator can run.
func raiseBuckets(read func(string) uint64, write func(string, uint64) error) (change, warning string) {
	limit := read(maxPath)
	have := read(bucketsPath)
	if have == 0 {
		have = read(hashsizePath)
	}
	if limit == 0 || have == 0 {
		return "", "" // no conntrack, or nothing readable: nothing to do
	}
	want := min(limit/bucketsFactor, bucketsLimit)
	if have >= want {
		return "", ""
	}
	for _, path := range []string{bucketsPath, hashsizePath} {
		if write(path, want) == nil && max(read(bucketsPath), read(hashsizePath)) >= want {
			return fmt.Sprintf("raised the connection tracking hash from %d to %d buckets: a full table of %d entries is searched quickly", have, want, limit), ""
		}
	}
	return "", fmt.Sprintf("the connection tracking hash has %d buckets for a table of %d entries, so a full table is searched slowly; raise it with: echo %d > %s", have, limit, want, hashsizePath)
}
