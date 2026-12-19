package shield

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/conf"
)

func TestMergeRangesJoinsOverlappingAndAdjacent(t *testing.T) {
	got := mergeRanges([]portRange{{443, 443}, {80, 80}, {81, 90}, {85, 100}, {1000, 2000}, {2001, 2001}})
	want := []portRange{{80, 100}, {443, 443}, {1000, 2001}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestRenderWithoutFirewallLeavesOtherPortsAlone(t *testing.T) {
	s := render(params{TCPPorts: []int{443}, UDPPorts: []int{443}, Rate: 20, Burst: 100, MaxConn: 400, BanSeconds: 600})
	if strings.Contains(s, "add rule inet v2bx_shield input") {
		t.Fatal("input chain has rules although the firewall is off")
	}
	if strings.Contains(s, "add @ban4") {
		t.Fatal("bans while warming up")
	}
	if !strings.Contains(s, "add element inet v2bx_shield tports { 443 }") {
		t.Fatal("node port missing")
	}
}

func TestRenderFirewallOpensOnlyTheKeptPorts(t *testing.T) {
	s := render(params{Firewall: true, Ban: true, Rate: 20, Burst: 100, MaxConn: 400, BanSeconds: 600,
		OpenTCP: []portRange{{443, 443}, {22, 22}, {80, 80}}, OpenUDP: []portRange{{443, 443}, {5000, 5100}}})
	for _, want := range []string{
		"add element inet v2bx_shield open_tcp { 22, 80, 443 }",
		"add element inet v2bx_shield open_udp { 443, 5000-5100 }",
		"add rule inet v2bx_shield input ct state established,related return",
		`add rule inet v2bx_shield input meta l4proto { tcp, udp } counter name "closed" drop`,
		"add @ban4 { ip saddr timeout 600s }",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in\n%s", want, s)
		}
	}
	// Replies and loopback come before the drop.
	if strings.Index(s, "established,related return") > strings.Index(s, `name "closed" drop`) {
		t.Fatal("established traffic checked after the drop")
	}
}

func TestRenderLearnsBusyAddressesBeforeTheNewOnlyReturn(t *testing.T) {
	s := render(params{Rate: 1, Burst: 1, MaxConn: 1})
	learn := strings.Index(s, "ct original packets 2000 update @busy4 { ip saddr }")
	ret := strings.Index(s, "ct state != new return")
	exempt := strings.Index(s, "ip saddr @busy4 return")
	if learn < 0 || ret < 0 || exempt < 0 || learn > ret || exempt > strings.Index(s, "add @flood4") {
		t.Fatal(s)
	}
}

func TestRenderLockdownLetsOnlyKnownAddressesIn(t *testing.T) {
	s := render(params{Lockdown: true, Rate: 1, Burst: 1, MaxConn: 1})
	if !strings.Contains(s, "ip saddr @known4 return") || !strings.Contains(s, `counter name "lockdown" drop`) {
		t.Fatal(s)
	}
	if strings.Index(s, "@trust4 return") > strings.Index(s, `"lockdown" drop`) {
		t.Fatal("trusted addresses checked after the lockdown drop")
	}
}

func TestRefreshAndRemoveSplitFamilies(t *testing.T) {
	addrs := []netip.Addr{netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("2001:db8::5")}
	s := refresh("ban", addrs, 60)
	if !strings.Contains(s, "ban4 { 203.0.113.5 timeout 60s }") || !strings.Contains(s, "ban6 { 2001:db8:: timeout 60s }") {
		t.Fatal(s)
	}
	if r := remove("trust", addrs); !strings.Contains(r, "delete element inet v2bx_shield trust6 { 2001:db8:: }") {
		t.Fatal(r)
	}
}

// One IPv6 subscriber holds a whole /64: the sets key it by that /64, so
// rotating through it neither escapes a ban nor loses a user's trust.
func TestIPv6IsKeyedByItsSlash64(t *testing.T) {
	for in, want := range map[string]string{
		"2001:db8:1:2:aaaa::1": "2001:db8:1:2::",
		"203.0.113.9":          "203.0.113.9",
		"::ffff:203.0.113.9":   "::ffff:203.0.113.9",
	} {
		if got := key(netip.MustParseAddr(in)).String(); got != want {
			t.Errorf("key(%s) = %s, want %s", in, got, want)
		}
	}
	s := render(params{Ban: true, BanSeconds: 60, Rate: 1, Burst: 1, MaxConn: 1, Trap: true, ScanSeconds: 60})
	for _, want := range []string{
		"ip6 saddr & ffff:ffff:ffff:ffff:: @ban6",
		"ip6 saddr & ffff:ffff:ffff:ffff:: @trust6 return",
		"add @flood6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit",
		"add @conn6 { ip6 saddr & ffff:ffff:ffff:ffff:: ct count",
		"add @scan6 { ip6 saddr & ffff:ffff:ffff:ffff:: timeout",
		"ip6 saddr @allow6 return",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(s, "ip6 saddr & ffff:ffff:ffff:ffff:: @allow6") {
		t.Error("the allow list is matched by /64; it holds whatever the admin wrote")
	}
}

const procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2222 1 0000000000000000 100 0 0 10 0
   2: 0100000A:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3333 1 0000000000000000 100 0 0 10 0
   3: 7100A8C0:01BB 050071CB:D431 01 00000000:00000000 00:00000000 00000000     0        0 4444 1 0000000000000000 100 0 0 10 0
   4: 056433C6:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5555 1 0000000000000000 100 0 0 10 0
`

func TestParseProcNetKeepsOnlyInternetFacingListeners(t *testing.T) {
	got := parseProcNet(procTCP, false)
	// 443 on every address, 80 on a public one (198.51.100.5); not the
	// loopback, private or established sockets.
	want := []procSocket{{1111, 443}, {5555, 80}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseProcNetUDPv6(t *testing.T) {
	text := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  0: 00000000000000000000000000000000:CA6C 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 0 2 0000000000000000 0
  1: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 77 2 0000000000000000 0
  2: 00000000000000000000000000000000:9C40 B80D0120000000000000000001000000:01BB 01 00000000:00000000 00:00000000 00000000     0        0 88 2 0000000000000000 0
`
	got := parseProcNet(text, true)
	// The kernel's WireGuard socket (inode 0) on 51820; not ::1:53 nor the
	// connected client socket.
	if want := []procSocket{{0, 51820}}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseSSHPorts(t *testing.T) {
	got := parseSSHPorts("# Port 22\nPort 2222\n  port 2200 # second\nListenAddress 0.0.0.0\nPort x\n")
	if !slices.Equal(got, []uint16{2222, 2200}) {
		t.Fatal(got)
	}
}

func TestPortPolicy(t *testing.T) {
	ls := []listener{
		{port: 443},                                  // V2bX's own TCP inbound
		{udp: true, port: 50123},                     // V2bX relaying a user's UDP flow
		{udp: true, port: 51820, kernel: true},       // WireGuard
		{port: 80, program: "nginx"},                 // a web server
		{port: 2222, program: "sshd"},                // SSH elsewhere
		{port: 3306, program: "mysqld"},              // must not face the internet
		{udp: true, port: 53, program: "dnsmasq"},    // open resolver
		{udp: true, port: 41000, program: "chronyd"}, // a client socket: not listed
		{udp: true, port: 40000, program: "xray"},    // a kept program's client socket
		{udp: true, port: 8443, program: "hysteria"},
		{udp: true, port: 1194},          // a host program seen from a container
		{port: 9000, program: "python3"}, // opened by OpenPorts
	}
	always := []portRangeProto{
		{portRange{22, 22}, true, false},
		{portRange{8080, 8080}, true, true}, // a node port
		{portRange{9000, 9000}, true, false},
	}
	tcp, udp, closed := portPolicy(ls, always, portRange{32768, 60999})
	if want := []portRange{{22, 22}, {80, 80}, {443, 443}, {2222, 2222}, {8080, 8080}, {9000, 9000}}; !slices.Equal(tcp, want) {
		t.Fatalf("tcp %v, want %v", tcp, want)
	}
	if want := []portRange{{1194, 1194}, {8080, 8080}, {8443, 8443}, {51820, 51820}}; !slices.Equal(udp, want) {
		t.Fatalf("udp %v, want %v", udp, want)
	}
	if want := []string{"3306/tcp (mysqld)", "53/udp (dnsmasq)"}; !slices.Equal(closed, want) {
		t.Fatalf("closed %v, want %v", closed, want)
	}
}

func TestParseEphemeral(t *testing.T) {
	if r := parseEphemeral("10000\t65000\n"); r != (portRange{10000, 65000}) {
		t.Fatal(r)
	}
	if r := parseEphemeral(""); r != (portRange{32768, 60999}) {
		t.Fatal(r)
	}
}

func TestOtherFirewall(t *testing.T) {
	ufw := `{"nftables":[{"metainfo":{}},{"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","prio":0,"policy":"drop"}}]}`
	if got := otherFirewall([]byte(ufw)); got != "filter INPUT" {
		t.Fatal(got)
	}
	fwd := `{"nftables":[{"chain":{"family":"inet","table":"firewalld","name":"filter_INPUT","hook":"input","policy":"accept"}}]}`
	if got := otherFirewall([]byte(fwd)); got != "firewalld" {
		t.Fatal(got)
	}
	none := `{"nftables":[{"chain":{"family":"inet","table":"v2bx_shield","name":"input","hook":"input","policy":"drop"}},{"chain":{"family":"ip","table":"filter","name":"FORWARD","hook":"forward","policy":"drop"}}]}`
	if got := otherFirewall([]byte(none)); got != "" {
		t.Fatal(got)
	}
}

func TestAdaptiveDefendsAndRecovers(t *testing.T) {
	var a adaptive
	t0 := time.Unix(1_000_000, 0)
	at := func(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }
	a.observe(sample{at: at(0)})
	if a.observe(sample{at: at(10), newConns: 50}) || a.defend {
		t.Fatal("defending on normal traffic")
	}
	if !a.observe(sample{at: at(20), newConns: 50, newBans: 25}) || !a.defend {
		t.Fatal("no defence after a burst of bans")
	}
	// The burst counts for a minute; five quiet minutes follow.
	sec := 30
	for ; sec < 80+int(defendQuiet/time.Second)-10; sec += 10 {
		a.observe(sample{at: at(sec), newConns: 50})
		if !a.defend {
			t.Fatalf("left defence after %ds", sec)
		}
	}
	for ; sec < 80+int(defendQuiet/time.Second)+30; sec += 10 {
		a.observe(sample{at: at(sec), newConns: 50})
	}
	if a.defend {
		t.Fatal("still defending after five quiet minutes")
	}
}

func TestAdaptiveNewConnectionSurge(t *testing.T) {
	var a adaptive
	t0 := time.Unix(1_000_000, 0)
	a.observe(sample{at: t0})
	a.observe(sample{at: t0.Add(10 * time.Second), newConns: 100})
	a.observe(sample{at: t0.Add(20 * time.Second), newConns: 100 + 10*400})
	if !a.defend || a.defendReason != "new connections far above normal" {
		t.Fatalf("defend=%v reason=%q", a.defend, a.defendReason)
	}
}

func TestAdaptiveLockdown(t *testing.T) {
	var a adaptive
	t0 := time.Unix(1_000_000, 0)
	a.observe(sample{at: t0})
	if !a.observe(sample{at: t0.Add(10 * time.Second), pressure: pressure{conntrack: 0.9}}) || !a.lockdown {
		t.Fatal("no lockdown with a full conntrack table")
	}
	// Between the marks: stays locked.
	a.observe(sample{at: t0.Add(20 * time.Second), pressure: pressure{conntrack: 0.7}})
	a.observe(sample{at: t0.Add(200 * time.Second), pressure: pressure{conntrack: 0.7}})
	if !a.lockdown {
		t.Fatal("lifted above the lower mark")
	}
	a.observe(sample{at: t0.Add(210 * time.Second), pressure: pressure{conntrack: 0.3}})
	a.observe(sample{at: t0.Add(210*time.Second + lockdownCalm), pressure: pressure{conntrack: 0.3}})
	if a.lockdown {
		t.Fatal("not lifted after calm")
	}
	// A busy CPU alone is not an attack.
	a.observe(sample{at: t0.Add(400 * time.Second), pressure: pressure{cpuBusy: 0.99}})
	if a.lockdown {
		t.Fatal("lockdown on CPU alone")
	}
}

func TestBanSecondsEscalate(t *testing.T) {
	for count, want := range map[int]int{1: 600, 2: 2400, 3: 9600, 4: 38400, 5: 86400, 9: 86400} {
		if got := banSeconds(600, 86400, count); got != want {
			t.Fatalf("count %d: %d, want %d", count, got, want)
		}
	}
}

func TestReviewLengthensRepeatBansAndUnbansUsers(t *testing.T) {
	b := newBanBook()
	bad, user := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.7")
	isUser := func(a netip.Addr) bool { return a == user }
	now := time.Unix(1_000_000, 0)
	raise, unban, fresh := b.review(now, []element{{addr: bad, timeout: 600}, {addr: user, timeout: 600}}, 600, 86400, isUser)
	if fresh != 1 || len(raise) != 0 || !slices.Equal(unban, []netip.Addr{user}) {
		t.Fatalf("first: raise=%v unban=%v fresh=%d", raise, unban, fresh)
	}
	// Seen again while banned: not new.
	if _, _, fresh = b.review(now.Add(time.Minute), []element{{addr: bad, timeout: 600}}, 600, 86400, isUser); fresh != 0 {
		t.Fatal("counted twice")
	}
	// Expired, then banned again by the kernel: second offense, four times.
	b.review(now.Add(11*time.Minute), nil, 600, 86400, isUser)
	raise, _, fresh = b.review(now.Add(12*time.Minute), []element{{addr: bad, timeout: 600}}, 600, 86400, isUser)
	if fresh != 1 || !slices.Equal(raise[2400], []netip.Addr{bad}) {
		t.Fatalf("second: raise=%v fresh=%d", raise, fresh)
	}
}

func TestParseSet(t *testing.T) {
	data := `{"nftables":[{"metainfo":{}},{"set":{"family":"inet","name":"ban4","table":"v2bx_shield","type":"ipv4_addr","elem":[{"elem":{"val":"203.0.113.1","timeout":600,"expires":590}},"203.0.113.2"]}}]}`
	got, err := parseSet([]byte(data))
	if err != nil || len(got) != 2 || got[0].timeout != 600 || got[1].addr != netip.MustParseAddr("203.0.113.2") {
		t.Fatalf("%v %v", got, err)
	}
}

func TestParseIPForms(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.1": "203.0.113.1", "::ffff:203.0.113.1": "203.0.113.1",
		"203.0.113.1:443": "203.0.113.1", "[2001:db8::1]:443": "2001:db8::1",
	} {
		if a, ok := parseIP(in); !ok || a.String() != want {
			t.Fatalf("%s: %v %v", in, a, ok)
		}
	}
	if _, ok := parseIP("example.com"); ok {
		t.Fatal("a name parsed")
	}
	if public(netip.MustParseAddr("100.64.1.1")) || public(netip.MustParseAddr("10.0.0.1")) || !public(netip.MustParseAddr("203.0.113.1")) {
		t.Fatal("public")
	}
}

func TestTrustEntryBecomesSharedAndQueuesOnce(t *testing.T) {
	var e trustEntry
	if !e.note(1, 1000) {
		t.Fatal("first sign-in not queued")
	}
	if e.note(1, 1001) {
		t.Fatal("queued twice while waiting")
	}
	e.queued, e.flushedAt, e.knownAt = false, 1001, 1001
	if e.note(2, 1002) {
		t.Fatal("queued again within the refresh time")
	}
	if !e.note(3, 1003) || !e.shared {
		t.Fatal("three users did not make it shared")
	}
}

// ── The manager, against a fake nft ───────────────────────────────────

type fakeNft struct {
	mu      sync.Mutex
	scripts []string
	lists   map[string]string
	refuse  []string // a script holding one of these fails, like an old kernel
}

func (f *fakeNft) Apply(s string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.refuse {
		if strings.Contains(s, r) {
			return fmt.Errorf("nft: unsupported: %s", r)
		}
	}
	f.scripts = append(f.scripts, s)
	return nil
}

func (f *fakeNft) List(args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.lists[strings.Join(args, " ")]; ok {
		return []byte(v), nil
	}
	return []byte(`{"nftables":[]}`), nil
}

func (f *fakeNft) all() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.scripts, "")
}

func testManager(t *testing.T, cfg conf.ShieldConfig, nft *fakeNft) *Manager {
	t.Helper()
	m, err := newManager(cfg, filepath.Join(t.TempDir(), "state.json"), nft, func() pressure { return pressure{} })
	if err != nil {
		t.Fatal(err)
	}
	m.listeners = func() []listener {
		return []listener{{port: 443}, {port: 3306, program: "mysqld"}}
	}
	m.sshConfig = func() []uint16 { return []uint16{2222} }
	m.legacyTables = func() []string { return nil }
	m.nftText = func(family, name string) ([]byte, error) { return []byte(nft.lists["text "+family+" "+name]), nil }
	m.ufwOn = func() bool { return false }
	m.ufwRules = func() (string, string) { return "", "" }
	m.ephemeral = func() portRange { return portRange{32768, 60999} }
	current.Store(m)
	t.Cleanup(func() { current.Store(nil) })
	return m
}

func TestManagerOpensNodePortsAndClosesTheRest(t *testing.T) {
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{OpenPorts: []string{"5000-5100/udp"}}, nft)
	SetNode("a", 8443, "vless", "http", "", "")
	SetNode("b", 5353, "mdns", "", "", "")
	m.scanPorts()
	p := m.params()
	if !p.Firewall {
		t.Fatal("firewall off")
	}
	if want := []portRange{{22, 22}, {80, 80}, {443, 443}, {2222, 2222}, {5353, 5353}, {8443, 8443}}; !slices.Equal(p.OpenTCP, want) {
		t.Fatalf("tcp %v, want %v", p.OpenTCP, want)
	}
	if want := []portRange{{5000, 5100}, {5353, 5353}, {8443, 8443}}; !slices.Equal(p.OpenUDP, want) {
		t.Fatalf("udp %v, want %v", p.OpenUDP, want)
	}
	if !slices.Equal(p.Exempt, []int{5353}) {
		t.Fatal(p.Exempt)
	}
	if m.closedNote != "3306/tcp (mysqld)" {
		t.Fatal(m.closedNote)
	}
	RemoveNode("a")
	p = m.params()
	if inRanges(p.OpenTCP, 8443) || inRanges(p.OpenTCP, 80) {
		t.Fatalf("removed node's ports still open: %v", p.OpenTCP)
	}
}

func TestManagerStepsAsideForTheMachinesFirewall(t *testing.T) {
	nft := &fakeNft{lists: map[string]string{"chains": `{"nftables":[{"chain":{"table":"filter","name":"INPUT","hook":"input","policy":"drop"}}]}`}}
	m := testManager(t, conf.ShieldConfig{}, nft)
	m.scanPorts()
	if m.params().Firewall {
		t.Fatal("closing ports beside another firewall")
	}
	m2 := testManager(t, conf.ShieldConfig{Firewall: "on"}, nft)
	m2.scanPorts()
	if !m2.params().Firewall {
		t.Fatal("Firewall on ignored")
	}
	m3 := testManager(t, conf.ShieldConfig{Firewall: "off"}, &fakeNft{})
	m3.scanPorts()
	if m3.params().Firewall {
		t.Fatal("Firewall off ignored")
	}
}

func TestManagerDefendTightensLimits(t *testing.T) {
	m := testManager(t, conf.ShieldConfig{}, &fakeNft{})
	normal := m.params()
	m.adapt.defend = true
	d := m.params()
	if d.Rate >= normal.Rate || d.Burst >= normal.Burst || d.MaxConn >= normal.MaxConn || d.BanSeconds != 6*normal.BanSeconds {
		t.Fatalf("normal %+v defend %+v", normal, d)
	}
}

func TestManagerTrustFlushesAndUnbans(t *testing.T) {
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{}, nft)
	Trust("203.0.113.7:5000", "user-a")
	Trust("10.0.0.5", "user-a") // private: ignored
	m.flushTrust(m.now())
	s := nft.all()
	for _, want := range []string{"trust4 { 203.0.113.7 timeout 1800s }", "known4 { 203.0.113.7 timeout 604800s }", "delete element inet v2bx_shield ban4 { 203.0.113.7 }"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "10.0.0.5") {
		t.Fatal("private address recorded")
	}
	if !m.trustedNow(netip.MustParseAddr("203.0.113.7"), m.now()) {
		t.Fatal("not trusted")
	}
}

func TestManagerStateSurvivesRestart(t *testing.T) {
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{}, nft)
	for _, u := range []string{"a", "b", "c"} {
		Trust("198.51.100.1", u)
	}
	bad := netip.MustParseAddr("203.0.113.66")
	m.book.offenses[bad] = &offense{Count: 2, Last: m.now()}
	m.book.active[bad] = m.now().Add(time.Hour)
	nft.lists = map[string]string{"set inet v2bx_shield busy4": `{"nftables":[{"set":{"name":"busy4","elem":[{"elem":{"val":"192.0.2.80","timeout":21600,"expires":20000}}]}}]}`}
	m.save()

	m2, err := newManager(conf.ShieldConfig{}, m.statePath, nft, func() pressure { return pressure{} })
	if err != nil {
		t.Fatal(err)
	}
	m2.restore()
	if !m2.trustedNow(netip.MustParseAddr("198.51.100.1"), m2.now()) {
		t.Fatal("shared address not trusted after restart")
	}
	if m2.book.offenses[bad] == nil || m2.book.offenses[bad].Count != 2 {
		t.Fatal("offenses lost")
	}
	for _, want := range []string{"trust4 { 198.51.100.1 timeout", "ban4 { 203.0.113.66 timeout", "busy4 { 192.0.2.80 timeout 10800s }"} {
		if !strings.Contains(m2.pendingRestore, want) {
			t.Fatalf("missing %q in\n%s", want, m2.pendingRestore)
		}
	}
}

func TestRenderWithoutConnectionCap(t *testing.T) {
	if s := render(params{NoConnCap: true, Rate: 1, Burst: 1, MaxConn: 1}); strings.Contains(s, "ct count") {
		t.Fatal(s)
	}
	if s := render(params{Rate: 1, Burst: 1, MaxConn: 7}); !strings.Contains(s, "ct count over 7") {
		t.Fatal(s)
	}
}

func TestRenderScannerTrap(t *testing.T) {
	p := params{Rate: 1, Burst: 1, MaxConn: 1, Trap: true, ScanSeconds: 86400, Ephemeral: portRange{32768, 60999},
		LitTCP: []portRange{{22, 22}, {443, 443}}, LitUDP: []portRange{{443, 443}}, SSH: []portRange{{22, 22}, {2222, 2222}}}
	s := render(p)
	for _, want := range []string{
		"guard ct state { new, untracked } ip saddr @scan4 jump scanner",
		"scanner meta l4proto { tcp, udp } th dport @sshports return",
		`scanner icmp type echo-request counter name "scanned" drop`,
		"add element inet v2bx_shield sshports { 22, 2222 }",
		"add element inet v2bx_shield lit_tcp { 22, 443 }",
		"th dport 32768-60999 return",
		"add @hits4 { ip saddr limit rate over 3/day burst 3 packets } add @scan4 { ip saddr timeout 86400s }",
		"meta nfproto ipv4 add @scan4 { ip saddr timeout 86400s }",
		"tcp flags & ack == ack return",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q", want)
		}
	}
	// A known user behind the scanner's address (carrier NAT) still gets in.
	if i := strings.Index(s, "scanner ip saddr @known4 return"); i < 0 || i > strings.Index(s, `scanner meta l4proto { tcp, udp } counter name "scanned" drop`) {
		t.Fatal("known users are dropped with the scanner sharing their address")
	}
	// Strangers only: trusted addresses return before anything is counted.
	if strings.Index(s, "watch ip saddr @trust4 return") > strings.Index(s, "add @seen4") {
		t.Fatal("trust checked after counting")
	}
	off := render(params{Rate: 1, Burst: 1, MaxConn: 1})
	if strings.Contains(off, "@scan4 {") || strings.Contains(off, "add @seen4") || !strings.Contains(off, `badflags counter name "invalid" drop`) {
		t.Fatal("trap off still bans scanners, or stopped dropping bad flags")
	}
}

func TestLitAndSSHPorts(t *testing.T) {
	ls := []listener{{port: 443}, {port: 3306, program: "mysqld"}, {udp: true, port: 50000}, {udp: true, port: 53, program: "dnsmasq"}, {port: 2200, program: "sshd"}}
	tcp, udp := litPorts(ls, []portRangeProto{{portRange{8443, 8443}, true, true}}, portRange{32768, 60999})
	if want := []portRange{{443, 443}, {2200, 2200}, {3306, 3306}, {8443, 8443}}; !slices.Equal(tcp, want) {
		t.Fatalf("tcp %v", tcp)
	}
	if want := []portRange{{53, 53}, {8443, 8443}}; !slices.Equal(udp, want) {
		t.Fatalf("udp %v", udp)
	}
	if got := sshPortsOf(ls, []uint16{2222}); !slices.Equal(got, []portRange{{22, 22}, {2200, 2200}, {2222, 2222}}) {
		t.Fatal(got)
	}
}

func TestManagerScannerTrapFollowsTheScan(t *testing.T) {
	m := testManager(t, conf.ShieldConfig{Firewall: "off"}, &fakeNft{})
	if m.params().Trap {
		t.Fatal("trap on before the first scan")
	}
	SetNode("a", 8443, "vless", "", "", "")
	m.scanPorts()
	p := m.params()
	if !p.Trap || p.Firewall {
		t.Fatalf("trap=%v firewall=%v with Firewall off", p.Trap, p.Firewall)
	}
	if !inRanges(p.LitTCP, 8443) || !inRanges(p.LitUDP, 8443) || !inRanges(p.LitTCP, 3306) || !inRanges(p.SSH, 2222) {
		t.Fatalf("lit %v %v ssh %v", p.LitTCP, p.LitUDP, p.SSH)
	}
	no := false
	m2 := testManager(t, conf.ShieldConfig{BlockScanners: &no}, &fakeNft{})
	m2.scanPorts()
	if m2.params().Trap {
		t.Fatal("BlockScanners false ignored")
	}
}

func TestManagerTrustLiftsScannerBan(t *testing.T) {
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{}, nft)
	Trust("203.0.113.8", "u")
	m.flushTrust(m.now())
	if !strings.Contains(nft.all(), "delete element inet v2bx_shield scan4 { 203.0.113.8 }") {
		t.Fatal(nft.all())
	}
}

func TestManagerScannersSurviveRestart(t *testing.T) {
	nft := &fakeNft{lists: map[string]string{"set inet v2bx_shield scan4": `{"nftables":[{"set":{"name":"scan4","elem":[{"elem":{"val":"203.0.113.44","timeout":86400,"expires":7200}}]}}]}`}}
	m := testManager(t, conf.ShieldConfig{}, nft)
	m.save()
	m2, _ := newManager(conf.ShieldConfig{}, m.statePath, nft, func() pressure { return pressure{} })
	m2.restore()
	if !strings.Contains(m2.pendingRestore, "scan4 { 203.0.113.44 timeout 7") {
		t.Fatal(m2.pendingRestore)
	}
}

func TestReviewDoesNotRecountALongerKernelBan(t *testing.T) {
	b := newBanBook()
	a := netip.MustParseAddr("203.0.113.50")
	now := time.Unix(1_000_000, 0)
	never := func(netip.Addr) bool { return false }
	// Banned for an hour in defend mode; normal bans last 10 minutes.
	if _, _, fresh := b.review(now, []element{{addr: a, timeout: 3600, expires: 3590}}, 600, 86400, never); fresh != 1 {
		t.Fatal(fresh)
	}
	if _, _, fresh := b.review(now.Add(20*time.Minute), []element{{addr: a, timeout: 3600, expires: 2390}}, 600, 86400, never); fresh != 0 {
		t.Fatal("a ban still in the kernel counted as new again")
	}
}

func TestManagerTrustCoversTheUsersSlash64(t *testing.T) {
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{}, nft)
	Trust("2001:db8:7:7::1", "u")
	if !m.trustedNow(netip.MustParseAddr("2001:db8:7:7:ffff::9"), m.now()) {
		t.Fatal("a new address in the user's /64 is not trusted")
	}
	if m.trustedNow(netip.MustParseAddr("2001:db8:7:8::1"), m.now()) {
		t.Fatal("the next /64 is trusted too")
	}
	m.flushTrust(m.now())
	if !strings.Contains(nft.all(), "trust6 { 2001:db8:7:7:: timeout") {
		t.Fatal(nft.all())
	}
}

func TestManagerKeepsTheLastScanWhenSocketsAreUnreadable(t *testing.T) {
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{Firewall: "on"}, nft)
	m.scanPorts()
	before := m.params()
	m.listeners = func() []listener { return nil }
	m.dirty = false
	m.scanPorts()
	after := m.params()
	if m.dirty || !slices.Equal(before.OpenTCP, after.OpenTCP) || !slices.Equal(before.LitTCP, after.LitTCP) {
		t.Fatalf("an unreadable socket list changed the ports: %v -> %v", before.LitTCP, after.LitTCP)
	}
}

// The panel checks every node's port; a node it lists that is not running
// yet is a port nothing listens on. Its addresses are always allowed.
func TestManagerAllowsThePanel(t *testing.T) {
	for in, want := range map[string]string{
		"https://Panel.Example.com:8443/": "panel.example.com",
		"panel.example.com":               "panel.example.com",
		"http://[2001:db8::1]:80":         "2001:db8::1",
		"":                                "",
	} {
		if got := panelHost(in); got != want {
			t.Errorf("panelHost(%q) = %q, want %q", in, got, want)
		}
	}
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{}, nft)
	fail := false
	m.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if fail {
			return nil, errors.New("resolver down")
		}
		if host != "panel.example.com" {
			t.Errorf("looked up %q", host)
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("10.0.0.5")}, nil
	}
	SetNode("a", 8443, "vless", "", "https://panel.example.com", "")
	SetNode("b", 9443, "vless", "", "203.0.113.30", "")
	now := m.now()
	m.resolvePanels(now)
	allow := m.params().Allow
	for _, want := range []string{"198.51.100.20/32", "203.0.113.30/32"} {
		if !slices.Contains(allow, netip.MustParsePrefix(want)) {
			t.Fatalf("%s not allowed: %v", want, allow)
		}
	}
	if !strings.Contains(render(m.params()), "allow4 { ") || !strings.Contains(render(m.params()), "198.51.100.20") {
		t.Fatal("the panel is not in the allow set")
	}
	fail = true
	m.resolvePanels(now.Add(resolveEvery))
	if !slices.Contains(m.params().Allow, netip.MustParsePrefix("198.51.100.20/32")) {
		t.Fatal("a failed lookup dropped the panel")
	}
	RemoveNode("a")
	RemoveNode("b")
	m.resolvePanels(now.Add(2 * resolveEvery))
	if len(m.panelIPs) != 0 {
		t.Fatal("a panel no node uses stays allowed: ", m.panelIPs)
	}
}

func TestUfwBlockedNodePorts(t *testing.T) {
	rules := `
### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
-A ufw-user-input -p tcp --dport 22 -j ACCEPT
### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow any 8443 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow udp 5000:5100 0.0.0.0/0 any 0.0.0.0/0 in
### tuple ### allow tcp 9443 0.0.0.0/0 any 198.51.100.7 in
### tuple ### deny udp 7443 0.0.0.0/0 any 0.0.0.0/0 in
`
	ls := []listener{
		{port: 443}, {port: 443, udp: true}, // Hysteria beside a TCP node: UDP shut
		{port: 8443}, {port: 8443, udp: true},
		{port: 5050, udp: true},
		{port: 9443},                    // open to one address only
		{port: 7443, udp: true},         // denied
		{port: 3306, program: "mysqld"}, // not a node port: not ours to report
	}
	nodes := map[int]bool{443: true, 8443: true, 5050: true, 9443: true, 7443: true}
	got := ufwBlocked(rules, `DEFAULT_INPUT_POLICY="DROP"`, ls, nodes)
	if want := []string{"443/udp", "7443/udp", "9443/tcp"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := ufwBlocked(rules, `DEFAULT_INPUT_POLICY="ACCEPT"`, ls, nodes); got != nil {
		t.Fatalf("an accepting ufw blocks %v", got)
	}
}

func TestMergePrefixesAndRenderAllowSetsHaveNoOverlaps(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("10.1.2.3/32"), // covered by 10.0.0.0/8
		netip.MustParsePrefix("10.0.0.0/8"),  // duplicate
		netip.MustParsePrefix("198.51.100.0/25"),
		netip.MustParsePrefix("198.51.100.128/25"), // sibling -> coalesces to /24
		netip.MustParsePrefix("198.51.100.42/32"),  // covered after/during coalesce
		netip.MustParsePrefix("203.0.113.5/32"),
		netip.MustParsePrefix("::ffff:203.0.113.0/120"), // 4-in-6 covering 203.0.113.5/32
		netip.MustParsePrefix("2001:db8:1::/49"),
		netip.MustParsePrefix("2001:db8:1:8000::/49"), // sibling -> /48
		netip.MustParsePrefix("2001:db8:1::1/128"),    // covered
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fd12:3456::/32"), // covered by fc00::/7
	}
	merged := mergePrefixes(in)
	want := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("2001:db8:1::/48"),
		netip.MustParsePrefix("fc00::/7"),
	}
	if !slices.Equal(merged, want) {
		t.Fatalf("mergePrefixes = %v, want %v", merged, want)
	}

	// Render through Manager with AllowList overlapping alwaysAllowed and panelIPs.
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{
		AllowList: []string{
			"10.20.30.40",
			"192.168.1.0/24",
			"198.51.100.0/24",
			"198.51.100.20",
			"2001:db8::/48",
			"2001:db8::1",
		},
	}, nft)
	m.panelIPs = []netip.Prefix{
		netip.MustParsePrefix("198.51.100.20/32"),
		netip.MustParsePrefix("2001:db8::1/128"),
	}
	script := render(m.params())
	for _, setName := range []string{"allow4", "allow6"} {
		prefix := "add element inet v2bx_shield " + setName + " { "
		idx := strings.Index(script, prefix)
		if idx < 0 {
			t.Fatalf("missing %s in script:\n%s", setName, script)
		}
		line := script[idx+len(prefix):]
		line = line[:strings.Index(line, " }")]
		parts := strings.Split(line, ", ")
		var parsed []netip.Prefix
		for _, part := range parts {
			p, err := netip.ParsePrefix(part)
			if err != nil {
				t.Fatalf("bad prefix %q in %s: %v", part, setName, err)
			}
			for _, prev := range parsed {
				if prev.Overlaps(p) {
					t.Fatalf("overlapping prefixes in %s: %s and %s (line: %s)", setName, prev, p, line)
				}
			}
			parsed = append(parsed, p)
		}
	}
}

func TestResolvePanelsPerHostCacheAndRetryOnFailure(t *testing.T) {
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{}, nft)
	failA := false
	lookups := 0
	m.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		lookups++
		switch host {
		case "panel-a.example":
			if failA {
				return nil, errors.New("dns down")
			}
			return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
		case "panel-b.example":
			return []netip.Addr{netip.MustParseAddr("203.0.113.20")}, nil
		default:
			return nil, errors.New("unexpected host")
		}
	}
	SetNode("a", 8443, "vless", "", "https://panel-a.example", "")
	now := m.now()
	m.resolvePanels(now)
	if !slices.Contains(m.params().Allow, netip.MustParsePrefix("198.51.100.10/32")) {
		t.Fatalf("panel-a not allowed: %v", m.params().Allow)
	}

	// Add panel-b while panel-a lookup fails transiently: panel-a must keep its
	// cached IP even though the panel host list changed.
	failA = true
	SetNode("b", 9443, "vless", "", "https://panel-b.example", "")
	m.resolvePanels(now.Add(10 * time.Second))
	allow := m.params().Allow
	if !slices.Contains(allow, netip.MustParsePrefix("198.51.100.10/32")) || !slices.Contains(allow, netip.MustParsePrefix("203.0.113.20/32")) {
		t.Fatalf("expected both panels allowed after partial failure, got %v", allow)
	}

	// Failed lookup must not lock out retries for resolveEvery: next scan soon
	// after retries DNS immediately once recovered.
	failA = false
	before := lookups
	m.resolvePanels(now.Add(20 * time.Second))
	if lookups == before {
		t.Fatal("failed panel lookup locked out retry before resolveEvery")
	}
	// After succeeding, a call within resolveEvery is cached and does not re-lookup.
	before = lookups
	m.resolvePanels(now.Add(30 * time.Second))
	if lookups != before {
		t.Fatal("successful lookup was not cached for resolveEvery")
	}
}

func TestRestoreClampsTimeoutsAndUnmapsAddresses(t *testing.T) {
	nft := &fakeNft{}
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	now := time.Unix(1_700_000_000, 0)

	st := savedState{
		Trusted: []savedTrust{
			// Clock skewed backwards: LastSeen is 100 days in the future.
			{Addr: "::ffff:198.51.100.9", Shared: true, LastSeen: now.Add(100 * 24 * time.Hour).Unix()},
			// Mapped private IP must be dropped after unmapping.
			{Addr: "::ffff:10.0.0.1", Shared: true, LastSeen: now.Unix()},
		},
		Offenses: map[string]*offense{
			"::ffff:203.0.113.7": {Count: 3, Last: now},
		},
		Bans: map[string]time.Time{
			// 100 years in the future (backward clock jump / corrupt state).
			"::ffff:203.0.113.7": now.Add(100 * 365 * 24 * time.Hour),
		},
		Busy: []string{"::ffff:192.0.2.5", "::ffff:192.168.1.5"},
		Scanners: map[string]time.Time{
			"::ffff:192.0.2.9": now.Add(100 * 365 * 24 * time.Hour),
		},
	}
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, data, 0600); err != nil {
		t.Fatal(err)
	}

	m, err := newManager(conf.ShieldConfig{MaxBanHours: 24 * 60}, statePath, nft, func() pressure { return pressure{} })
	if err != nil {
		t.Fatal(err)
	}
	m.now = func() time.Time { return now }
	m.restore()

	// Unmapped IPv4 addresses go into v4 sets, not v6 sets, with clamped timeouts.
	for _, want := range []string{
		"trust4 { 198.51.100.9 timeout 86400s }",
		"known4 { 198.51.100.9 timeout 604800s }",
		fmt.Sprintf("ban4 { 203.0.113.7 timeout %ds }", maxRestoreTimeout),
		fmt.Sprintf("scan4 { 192.0.2.9 timeout %ds }", maxRestoreTimeout),
		"busy4 { 192.0.2.5 timeout 10800s }",
	} {
		if !strings.Contains(m.pendingRestore, want) {
			t.Fatalf("missing %q in:\n%s", want, m.pendingRestore)
		}
	}
	for _, unwanted := range []string{"::ffff:", "10.0.0.1", "192.168.1.5", "ban6", "trust6", "scan6", "busy6"} {
		if strings.Contains(m.pendingRestore, unwanted) {
			t.Fatalf("unexpected %q in:\n%s", unwanted, m.pendingRestore)
		}
	}
	if m.book.offenses[netip.MustParseAddr("203.0.113.7")] == nil {
		t.Fatal("unmapped offense key missing")
	}
}

func TestScanPortsUsesInjectedUfwOn(t *testing.T) {
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{}, nft)
	m.ufwOn = func() bool { return true }
	m.scanPorts()
	if m.params().Firewall {
		t.Fatal("scanPorts ignored m.ufwOn() == true")
	}
	if m.firewallNote != "other:ufw" {
		t.Fatalf("firewallNote = %q, want other:ufw", m.firewallNote)
	}
}

func TestConntrackTopDeduplicatesAndSortsLabels(t *testing.T) {
	nft := &fakeNft{}
	m := testManager(t, conf.ShieldConfig{}, nft)
	SetNode("a", 5353, "mdns", "", "", "mdns:10")
	SetNode("b", 5353, "mdns", "", "", "mdns:1")
	SetNode("c", 5353, "mdns", "", "", "mdns:1")
	m.conntrack = func() (io.ReadCloser, error) {
		line := "ipv4     2 udp      17 29 src=198.51.100.1 dst=203.0.113.1 sport=40000 dport=5353 [UNREPLIED] src=203.0.113.1 dst=198.51.100.1 sport=5353 dport=40000 mark=0 use=1\n"
		return io.NopCloser(strings.NewReader(line)), nil
	}
	m.mu.Lock()
	got := m.conntrackTop()
	m.mu.Unlock()
	if !strings.Contains(got, "udp/5353 (mdns:1,mdns:10)") {
		t.Fatalf("conntrackTop = %q, want both mdns:1 and mdns:10 sorted", got)
	}
}

func TestRenderOutboundSMTPGuardAndScannerFlags(t *testing.T) {
	if !((conf.ShieldConfig{}).BlockOutboundSMTPEnabled()) {
		t.Fatal("BlockOutboundSMTP should default to true")
	}
	if !((conf.ShieldConfig{}).BlockOutboundAbusePortsEnabled()) {
		t.Fatal("BlockOutboundAbusePorts should default to true")
	}
	if !((conf.ShieldConfig{}).OutboundScanGuardEnabled()) {
		t.Fatal("OutboundScanGuard should default to true")
	}
	if (conf.ShieldConfig{}).StealthPingEnabled() {
		t.Fatal("StealthPing should default to false")
	}

	s := render(params{
		Firewall:          true,
		BlockSMTP:         true,
		BlockAbusePorts:   true,
		OutboundScanGuard: true,
		Rate:              20,
		Burst:             100,
		MaxConn:           400,
		BanSeconds:        600,
	})
	for _, want := range []string{
		`add counter inet v2bx_shield outbound_abuse`,
		`add set inet v2bx_shield outflood4`,
		`add set inet v2bx_shield outflood6`,
		`add chain inet v2bx_shield outguard { type filter hook output priority 0; policy accept; }`,
		`add rule inet v2bx_shield outguard oifname "lo" return`,
		`add rule inet v2bx_shield outguard ct state != new return`,
		`add rule inet v2bx_shield outguard ip daddr @allow4 return`,
		`add rule inet v2bx_shield outguard ip6 daddr @allow6 return`,
		`add rule inet v2bx_shield outguard tcp dport 25 counter name "outbound_abuse" drop`,
		`add rule inet v2bx_shield outguard tcp dport { 23, 135, 137-139, 445 } counter name "outbound_abuse" drop`,
		`add rule inet v2bx_shield outguard udp dport { 17, 19, 135, 137-139, 445, 1900, 11211 } counter name "outbound_abuse" drop`,
		`add rule inet v2bx_shield outguard tcp dport != { 53, 80, 443, 8080, 8443 } add @outflood4 { ip daddr limit rate over 40/second burst 80 packets } counter name "outbound_abuse" drop`,
		`add rule inet v2bx_shield outguard tcp dport != { 53, 80, 443, 8080, 8443 } add @outflood6 { ip6 daddr & ffff:ffff:ffff:ffff:: limit rate over 40/second burst 80 packets } counter name "outbound_abuse" drop`,
		`tcp flags & (syn|urg) == (syn|urg) goto badflags`,
		`tcp flags & (syn|psh) == (syn|psh) goto badflags`,
		`tcp flags & (fin|rst) == (fin|rst) goto badflags`,
		`tcp flags & (rst|urg) == (rst|urg) goto badflags`,
		`icmpv6 type echo-request limit rate 10/second burst 20 packets return`,
		`icmpv6 type echo-request drop`,
		`meta l4proto ipv6-icmp return`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in\n%s", want, s)
		}
	}

	// Disabling all outbound guards leaves outguard empty.
	off := render(params{BlockSMTP: false, BlockAbusePorts: false, OutboundScanGuard: false, Rate: 20, Burst: 100, MaxConn: 400, BanSeconds: 600})
	if strings.Contains(off, "add rule inet v2bx_shield outguard") {
		t.Fatalf("outguard had rules when outbound guards were off:\n%s", off)
	}

	// StealthPing drops strangers' echo-request while allowing trust/known and keeping NDP/PMTUD.
	stealth := render(params{Firewall: true, StealthPing: true, Rate: 20, Burst: 100, MaxConn: 400, BanSeconds: 600})
	for _, want := range []string{
		`add rule inet v2bx_shield input icmp type echo-request ip saddr @trust4 return`,
		`add rule inet v2bx_shield input icmpv6 type echo-request ip6 saddr & ffff:ffff:ffff:ffff:: @trust6 return`,
		`add rule inet v2bx_shield input icmp type echo-request drop`,
		`add rule inet v2bx_shield input icmpv6 type echo-request drop`,
		`add rule inet v2bx_shield input meta l4proto ipv6-icmp return`,
	} {
		if !strings.Contains(stealth, want) {
			t.Fatalf("stealth ping missing %q in\n%s", want, stealth)
		}
	}
	if strings.Contains(stealth, "echo-request limit rate") {
		t.Fatalf("stealth ping should not rate-limit strangers instead of dropping:\n%s", stealth)
	}
}
