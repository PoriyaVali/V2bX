package shield

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/conf"
	log "github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
)

func TestRenderUntrackModes(t *testing.T) {
	base := params{Rate: 1, Burst: 1, MaxConn: 1, UDPPorts: []int{53, 2053}, Exempt: []int{53}, Untrack: []int{53}}
	p := base
	p.UntrackMode = untrackNotrack
	s := render(p)
	for _, want := range []string{
		"add element inet v2bx_shield untrack_udp { 53 }",
		"raw udp dport @untrack_udp notrack",
		`rawout oifname != "lo" udp sport @untrack_udp notrack`,
		"hook output priority -300",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("notrack: missing %q", want)
		}
	}
	// Banned addresses are dropped before anything skips tracking.
	if strings.Index(s, "raw udp dport @uports jump rawcheck") > strings.Index(s, "raw udp dport @untrack_udp notrack") {
		t.Error("notrack comes before the ban check")
	}
	if strings.Contains(s, "ct timeout") {
		t.Error("notrack also sets a ct timeout")
	}

	p.UntrackMode = untrackTimeout
	s = render(p)
	for _, want := range []string{
		"add ct timeout inet v2bx_shield mdns4 { protocol udp; l3proto ip; policy = { unreplied: 5, replied: 5 }; }",
		"add ct timeout inet v2bx_shield mdns6 { protocol udp; l3proto ip6;",
		`guard meta nfproto ipv4 udp dport @untrack_udp ct timeout set "mdns4"`,
		`guard meta nfproto ipv6 udp dport @untrack_udp ct timeout set "mdns6"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("timeout: missing %q", want)
		}
	}
	if strings.Contains(s, "notrack") {
		t.Error("the timeout mode untracks")
	}

	p.UntrackMode = untrackOff
	s = render(p)
	if strings.Contains(s, "notrack") || strings.Contains(s, "ct timeout") || strings.Contains(s, "untrack_udp { 53 }") {
		t.Fatal("off still changes tracking")
	}
	// The chain and set exist in every mode, so the next rendering can
	// flush them whatever the last one did.
	for _, want := range []string{"flush chain inet v2bx_shield rawout", "flush set inet v2bx_shield untrack_udp"} {
		if !strings.Contains(s, want) {
			t.Errorf("off: missing %q", want)
		}
	}
}

const dockerDNS = `{"nftables":[
 {"table":{"family":"ip","name":"nat"}},
 {"chain":{"family":"ip","table":"nat","name":"PREROUTING","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},
 {"chain":{"family":"ip","table":"nat","name":"DOCKER"}},
 {"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"match":{"op":"==","left":{"fib":{"result":"type","flags":["daddr"]}},"right":"local"}},{"jump":{"target":"DOCKER"}}]}},
 {"rule":{"family":"ip","table":"nat","chain":"DOCKER","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":%s}},{"xt":{"type":"target","name":"DNAT"}}]}}
]}`

func TestNatRewrites(t *testing.T) {
	ports := []int{53}
	for right, want := range map[string]bool{
		`53`: true, `8080`: false, `{"range":[50,60]}`: true, `{"range":[80,90]}`: false,
		`{"set":[80,53]}`: true, `{"set":[80,443]}`: false, `"@published"`: true,
	} {
		got := natRewrites([]byte(strings.Replace(dockerDNS, "%s", right, 1)), ports)
		if (got != "") != want {
			t.Errorf("dport %s: %q, want rewrite=%v", right, got, want)
		}
	}
	redirectAll := `{"nftables":[
 {"chain":{"family":"inet","table":"t","name":"pre","type":"nat","hook":"prerouting"}},
 {"rule":{"family":"inet","table":"t","chain":"pre","expr":[{"redirect":{"port":5353}}]}}]}`
	if natRewrites([]byte(redirectAll), ports) == "" {
		t.Error("a redirect of every port is not seen")
	}
	filterOnly := `{"nftables":[
 {"chain":{"family":"inet","table":"f","name":"in","type":"filter","hook":"input"}},
 {"rule":{"family":"inet","table":"f","chain":"in","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":53}},{"accept":null}]}}]}`
	if why := natRewrites([]byte(filterOnly), ports); why != "" {
		t.Errorf("a filter rule counted as NAT: %s", why)
	}
}

func TestUfwLimits(t *testing.T) {
	rules := "### tuple ### allow udp 53 0.0.0.0/0 any 0.0.0.0/0 in\n### tuple ### limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n"
	if ufwLimits(rules, []int{53}) {
		t.Fatal("an allow rule or a TCP limit counted")
	}
	if !ufwLimits(rules+"### tuple ### limit udp 50:60 0.0.0.0/0 any 0.0.0.0/0 in\n", []int{53}) {
		t.Fatal("a UDP limit on the port not seen")
	}
}

func TestConntrackTop(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 97; i++ {
		b.WriteString("ipv4     2 udp      17 25 src=198.51.100.9 dst=203.0.113.1 sport=40001 dport=53 [UNREPLIED] src=203.0.113.1 dst=198.51.100.9 sport=53 dport=40001 mark=0 use=1\n")
	}
	b.WriteString("ipv4     2 tcp      6 431999 ESTABLISHED src=198.51.100.7 dst=203.0.113.1 sport=50000 dport=2053 src=203.0.113.1 dst=198.51.100.7 sport=2053 dport=50000 [ASSURED] mark=0 use=1\n")
	b.WriteString("ipv4     2 tcp      6 431999 ESTABLISHED src=198.51.100.7 dst=203.0.113.1 sport=50001 dport=2053 src=203.0.113.1 dst=198.51.100.7 sport=2053 dport=50001 [ASSURED] mark=0 use=1\n")
	b.WriteString("ipv4     2 icmp     1 29 src=198.51.100.7 dst=203.0.113.1 type=8 code=0 id=1 src=203.0.113.1 dst=198.51.100.7 type=0 code=0 id=1 mark=0 use=1\n")
	got := conntrackTop(strings.NewReader(b.String()), map[int]string{53: "mdns:13", 2053: "trusttunnel:7"}, 1000)
	want := "97% udp/53 (mdns:13), 2% tcp/2053 (trusttunnel:7), 1% icmp of 100 entries"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if conntrackTop(strings.NewReader(""), nil, 10) != "" {
		t.Fatal("an empty table described")
	}
}

func mdnsManager(t *testing.T, nft *fakeNft) *Manager {
	t.Helper()
	m := testManager(t, conf.ShieldConfig{}, nft)
	SetNode("mdns", 53, "mdns", "", "", "mdns:13")
	SetNode("tt", 2053, "trusttunnel", "", "", "trusttunnel:7")
	return m
}

func TestManagerUntracksMDNSWhereSafe(t *testing.T) {
	nft := &fakeNft{lists: map[string]string{"tables": `{"nftables":[{"table":{"family":"inet","name":"v2bx_shield"}}]}`}}
	m := mdnsManager(t, nft)
	// Until checked: only shortened, safe whatever the machine holds.
	if p := m.params(); p.UntrackMode != untrackTimeout || len(p.Untrack) != 1 || p.Untrack[0] != 53 {
		t.Fatalf("before the check: %+v", p)
	}
	m.checkUntrack(m.now())
	if p := m.params(); p.UntrackMode != untrackNotrack {
		t.Fatalf("nothing in the way, mode %d", p.UntrackMode)
	}
	m.applyIfDirty(m.now())
	if !strings.Contains(nft.all(), "udp dport @untrack_udp notrack") {
		t.Fatal("notrack not applied")
	}
	if s := render(m.params()); !strings.Contains(s, "untrack_udp { 53 }") || strings.Contains(s, "untrack_udp { 53, 2053 }") {
		t.Fatal("the untracked ports are not exactly the MDNS ones")
	}

	// Docker publishes port 53: entries are needed for its DNAT.
	nft.lists["tables"] = `{"nftables":[{"table":{"family":"inet","name":"v2bx_shield"}},{"table":{"family":"ip","name":"nat"}}]}`
	nft.lists["table ip nat"] = strings.Replace(dockerDNS, "%s", "53", 1)
	m.checkUntrack(m.now().Add(resolveEvery))
	if p := m.params(); p.UntrackMode != untrackTimeout {
		t.Fatalf("beside a DNAT of port 53, mode %d", p.UntrackMode)
	}
	delete(nft.lists, "table ip nat")
	nft.lists["tables"] = `{"nftables":[]}`

	for name, setup := range map[string]func(){
		"legacy NAT":    func() { m.legacyTables = func() []string { return []string{"filter", "nat"} } },
		"legacy filter": func() { m.legacyTables = func() []string { return []string{"filter"} } },
		"ufw limit": func() {
			m.ufwOn = func() bool { return true }
			m.ufwRules = func() (string, string) { return "### tuple ### limit udp 53 0.0.0.0/0 any 0.0.0.0/0 in", "" }
		},
		"unknown firewall": func() {
			nft.lists["tables"] = `{"nftables":[{"table":{"family":"ip","name":"filter"}}]}`
			nft.lists["table ip filter"] = `{"nftables":[{"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","policy":"drop"}}]}`
		},
	} {
		m.legacyTables = func() []string { return nil }
		m.ufwOn = func() bool { return false }
		m.untrackSafe = untrackNotrack
		setup()
		m.untrackKey = ""
		m.checkUntrack(m.now())
		if p := m.params(); p.UntrackMode != untrackTimeout {
			t.Errorf("%s: mode %d", name, p.UntrackMode)
		}
	}
	// ufw on iptables-legacy: its filter table is ufw's, whose allow rules
	// accept untracked packets.
	nft.lists["tables"] = `{"nftables":[]}`
	m.legacyTables = func() []string { return []string{"filter"} }
	m.ufwOn = func() bool { return true }
	m.ufwRules = func() (string, string) { return "### tuple ### allow udp 53 0.0.0.0/0 any 0.0.0.0/0 in", "" }
	m.untrackKey = ""
	m.checkUntrack(m.now())
	if p := m.params(); p.UntrackMode != untrackNotrack {
		t.Fatalf("ufw on iptables-legacy without limit: mode %d", p.UntrackMode)
	}
	m.cfg.UntrackMDNS = new(bool)
	if p := m.params(); len(p.Untrack) != 0 {
		t.Fatal("UntrackMDNS false still untracks")
	}
}

func TestManagerFallsBackWhenTheKernelRefusesUntracking(t *testing.T) {
	nft := &fakeNft{refuse: []string{"notrack"}}
	m := mdnsManager(t, nft)
	m.untrackSafe = untrackNotrack
	m.dirty = true
	m.applyIfDirty(m.now())
	if m.untrackCap != untrackTimeout || !strings.Contains(nft.all(), `ct timeout set "mdns4"`) {
		t.Fatalf("no notrack: cap %d", m.untrackCap)
	}
	nft.refuse = append(nft.refuse, "ct timeout")
	m.untrackCap, m.dirty = untrackNotrack, true
	m.applyIfDirty(m.now())
	if m.untrackCap != untrackOff || m.dirty {
		t.Fatalf("neither rule: cap %d, dirty %v", m.untrackCap, m.dirty)
	}
	last := nft.scripts[len(nft.scripts)-1]
	if !strings.Contains(last, "add element inet v2bx_shield uports { 53, 2053 }") || strings.Contains(last, "notrack") {
		t.Fatal("the fallback lost the other rules, or kept the refused one")
	}
	// An unrelated failure does not take the MDNS rules away for good.
	nft.refuse = []string{"tports"}
	m.untrackCap, m.dirty = untrackNotrack, true
	m.applyIfDirty(m.now())
	if m.untrackCap != untrackNotrack || !m.dirty {
		t.Fatalf("an unrelated failure lowered the cap to %d", m.untrackCap)
	}
}

func TestLockdownNamesWhatFillsTheTable(t *testing.T) {
	nft := &fakeNft{}
	m := mdnsManager(t, nft)
	table := strings.Repeat("ipv4 2 udp 17 25 src=198.51.100.9 dst=203.0.113.1 sport=40001 dport=53 [UNREPLIED]\n", 9) +
		"ipv4 2 tcp 6 300 ESTABLISHED src=198.51.100.7 dst=203.0.113.1 sport=50000 dport=2053\n"
	m.conntrack = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader([]byte(table))), nil }
	m.pressure = func() pressure { return pressure{conntrack: 0.9} }
	hook := test.NewGlobal()
	defer hook.Reset()
	m.sample(m.now())
	m.sample(m.now().Add(10 * time.Second))
	for _, e := range hook.AllEntries() {
		if e.Level == log.WarnLevel && strings.HasPrefix(e.Message, "Shield: lockdown") {
			if top, _ := e.Data["top"].(string); top != "90% udp/53 (mdns:13), 10% tcp/2053 (trusttunnel:7) of 10 entries" {
				t.Fatalf("top = %q", top)
			}
			if e.Data["conntrack"] != "90% full" {
				t.Fatalf("conntrack = %v", e.Data["conntrack"])
			}
			return
		}
	}
	t.Fatal("no lockdown warning")
}

// The panel checks the nodes' ports: in lockdown too, its addresses pass.
func TestPanelPassesLockdown(t *testing.T) {
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{}, nft)
	m.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.20")}, nil
	}
	SetNode("a", 2053, "trusttunnel", "", "https://panel.example.com", "trusttunnel:7")
	m.resolvePanels(m.now())
	m.adapt.lockdown = true
	s := render(m.params())
	allow, drop := strings.Index(s, "check ip saddr @allow4 return"), strings.Index(s, `counter name "lockdown" drop`)
	if !strings.Contains(s, "allow4 { ") || !strings.Contains(s, "198.51.100.20/32") || allow < 0 || drop < 0 || allow > drop {
		t.Fatal("the panel is not let through before the lockdown drop")
	}
}

func TestRaiseBuckets(t *testing.T) {
	type sysfs map[string]uint64
	run := func(fs sysfs, writable ...string) (string, string, sysfs) {
		read := func(p string) uint64 { return fs[p] }
		write := func(p string, v uint64) error {
			if !slices.Contains(writable, p) {
				return errors.New("read-only")
			}
			// Both files show the one hash table.
			fs[bucketsPath], fs[hashsizePath] = v, v
			return nil
		}
		change, warning := raiseBuckets(read, write)
		return change, warning, fs
	}

	// A small server: 4096 buckets from boot, the table raised to 65536.
	change, warning, fs := run(sysfs{maxPath: 65536, bucketsPath: 4096, hashsizePath: 4096}, bucketsPath)
	if fs[bucketsPath] != 16384 || warning != "" || !strings.Contains(change, "from 4096 to 16384 buckets") {
		t.Fatalf("got %d buckets, change %q, warning %q", fs[bucketsPath], change, warning)
	}
	// A network namespace where only the module parameter is writable.
	change, _, fs = run(sysfs{maxPath: 65536, bucketsPath: 4096, hashsizePath: 4096}, hashsizePath)
	if fs[hashsizePath] != 16384 || change == "" {
		t.Fatalf("module parameter: got %d, change %q", fs[hashsizePath], change)
	}
	// Neither writable: the exact command, nothing changed.
	change, warning, fs = run(sysfs{maxPath: 65536, bucketsPath: 4096})
	if change != "" || fs[bucketsPath] != 4096 || !strings.Contains(warning, "echo 16384 > "+hashsizePath) {
		t.Fatalf("read-only: change %q, warning %q", change, warning)
	}
	// Never lowered, and capped.
	if change, warning, _ := run(sysfs{maxPath: 65536, bucketsPath: 65536}, bucketsPath); change != "" || warning != "" {
		t.Fatalf("lowered: %q %q", change, warning)
	}
	if _, _, fs := run(sysfs{maxPath: 2097152, bucketsPath: 8192}, bucketsPath); fs[bucketsPath] != bucketsLimit {
		t.Fatalf("cap: got %d", fs[bucketsPath])
	}
	// No conntrack loaded: nothing to do, nothing to warn about.
	if change, warning, _ := run(sysfs{}); change != "" || warning != "" {
		t.Fatalf("no conntrack: %q %q", change, warning)
	}
}
