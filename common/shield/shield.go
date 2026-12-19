// Package shield defends the nodes against floods, scans and attempts to
// exhaust the server, automatically. See rules.go for the kernel side,
// adaptive.go for how it tightens itself during an attack, trust.go for why
// it never cuts off a subscriber, and bans.go for repeat offenders.
package shield

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PoriyaVali/V2bX/conf"
	log "github.com/sirupsen/logrus"
)

// nftRunner is the nft command, replaced in tests.
type nftRunner interface {
	Apply(script string) error
	List(args ...string) ([]byte, error)
}

type execNft struct{}

func (execNft) Apply(script string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft: %v: %s", err, firstLines(out, 3))
	}
	return nil
}

func (execNft) List(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", append([]string{"-j", "list"}, args...)...).Output()
	if err != nil {
		return nil, fmt.Errorf("nft list: %v", err)
	}
	return out, nil
}

// nftTableText lists a table as text with rule handles: iptables-nft's
// targets show their arguments only there.
func nftTableText(family, name string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "nft", "-a", "list", "table", family, name).Output()
}

func firstLines(b []byte, n int) string {
	lines := strings.SplitN(strings.TrimSpace(string(b)), "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, " | ")
}

type nodePort struct {
	port     int
	exempt   bool
	certHTTP bool   // the certificate is issued over HTTP: port 80 must answer
	panel    string // the panel's host name or address
	label    string // "mdns:13", for the log
}

// Timings, variables so tests can shorten them.
var (
	warmup       = 3 * time.Minute
	tickEvery    = time.Second
	sampleEvery  = 10 * time.Second
	reviewEvery  = 30 * time.Second
	persistEvery = 5 * time.Minute
	scanEvery    = 30 * time.Second
	resolveEvery = 5 * time.Minute
)

type Manager struct {
	cfg       conf.ShieldConfig
	allow     []netip.Prefix
	nft       nftRunner
	pressure  func() pressure
	now       func() time.Time
	statePath string

	mu           sync.Mutex
	nodes        map[string]nodePort
	dirty        bool
	started      time.Time
	warmed       bool
	adapt        adaptive
	book         *banBook
	pendingBans  int
	noConnCap    bool // set once at start
	lastBanCount int  // read only by the loop
	applyFailed  time.Time
	// pendingRestore is the saved trust and bans, given to the kernel once
	// the table exists.
	pendingRestore string

	// The port firewall. extraOpen is OpenPorts; listenTCP and listenUDP
	// are what the last scan found worth keeping open; firewall is whether
	// ports are closed now (auto steps aside for the machine's own firewall).
	extraOpen            []conf.PortRange
	listenTCP, listenUDP []portRange
	firewall             bool
	firewallNote         string // the last logged decision, to log changes only
	closedNote           string
	ufwNote              string // node ports ufw blocks, last logged
	// The scanner trap: where anything listens (litTCP, litUDP), SSH, and
	// the ephemeral range, from the last scan. Off until the first scan.
	litTCP, litUDP []portRange
	sshAll         []portRange
	eph            portRange
	litKnown       bool

	sshPorts []uint16
	// The panels' addresses, always allowed: a panel checks every node's
	// port, and a node it lists that is not running yet is a port nothing
	// listens on. panelKey is the host list they were resolved for.
	panelIPs   []netip.Prefix
	panelCache map[string][]netip.Prefix
	panelKey   string
	panelAt    time.Time

	// MDNS and connection tracking (untrack.go): untrackSafe is the most
	// the machine allows (NAT rules, other firewalls), untrackCap the most
	// the kernel accepted. untrackKey is the ports untrackSafe was checked
	// for.
	untrackSafe, untrackCap int
	untrackKey, untrackNote string
	untrackAt               time.Time

	// The machine, replaced in tests.
	lookup       func(ctx context.Context, host string) ([]netip.Addr, error)
	legacyTables func() []string
	nftText      func(family, name string) ([]byte, error) // nft -a list table, as text
	ufwOn        func() bool
	conntrack    func() (io.ReadCloser, error)
	listeners    func() []listener
	ufwRules     func() (rules, defaults string)
	sshConfig    func() []uint16
	ephemeral    func() portRange

	trusted sync.Map // netip.Addr -> *trustEntry
	queue   chan netip.Addr
	stop    chan struct{}
	done    chan struct{}
}

var current atomic.Pointer[Manager]

func newManager(cfg conf.ShieldConfig, statePath string, nft nftRunner, press func() pressure) (*Manager, error) {
	allow, err := cfg.AllowPrefixes()
	if err != nil {
		return nil, err
	}
	extra, err := cfg.OpenPortRanges()
	if err != nil {
		return nil, err
	}
	return &Manager{
		cfg: cfg.WithDefaults(), allow: append(slices.Clone(alwaysAllowed), allow...), extraOpen: extra,
		nft: nft, pressure: press, now: time.Now, statePath: statePath,
		nodes: map[string]nodePort{}, panelCache: map[string][]netip.Prefix{}, dirty: true, book: newBanBook(),
		listeners: listeners, ufwRules: ufwRules, sshConfig: sshConfigPorts, ephemeral: ephemeralPorts,
		legacyTables: legacyTables, nftText: nftTableText, ufwOn: ufwEnabled,
		conntrack: func() (io.ReadCloser, error) { return os.Open("/proc/net/nf_conntrack") },
		// Until the machine is checked, MDNS entries are only shortened:
		// safe beside any NAT rule or firewall.
		untrackSafe: untrackTimeout, untrackCap: untrackNotrack,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		queue: make(chan netip.Addr, trustQueueCap),
		stop:  make(chan struct{}), done: make(chan struct{}),
	}, nil
}

// Start runs the shield. A machine it cannot run on (no nftables, no
// permission to change the firewall, not Linux) is told so in the log and
// served unshielded: that is never a reason not to start.
func Start(cfg conf.ShieldConfig, statePath string) {
	if !cfg.Enabled() {
		log.Info("Shield: off (Shield.Enable is false)")
		return
	}
	if err := supported(); err != nil {
		log.WithError(err).Warn("Shield: not started; nodes run without flood protection")
		return
	}
	m, err := newManager(cfg, statePath, execNft{}, readPressure)
	if err != nil {
		log.WithError(err).Error("Shield: not started")
		return
	}
	m.started = m.now()
	m.restore()
	// No port scan yet: the loop's first, half a minute in, closes ports once
	// the nodes have told the shield theirs.
	if err := m.nft.Apply(render(m.params())); err != nil {
		// An older kernel or nft may refuse only the connection cap.
		m.noConnCap = true
		if err2 := m.nft.Apply(render(m.params())); err2 != nil {
			log.WithError(err).Warn("Shield: the kernel refused the firewall rules; nodes run without flood protection")
			return
		}
		log.WithError(err).Warn("Shield: this kernel has no per-address connection cap; the other protections are on")
	}
	m.dirty = false
	if change := enableAccounting(); change != "" {
		log.Info("Shield: ", change)
	}
	if m.pendingRestore != "" {
		if err := m.nft.Apply(m.pendingRestore); err != nil {
			log.WithError(err).Warn("Shield: restoring saved trust and bans failed; they are learned again")
		}
		m.pendingRestore = ""
	}
	if cfg.HardeningEnabled() {
		changes, warnings := harden()
		for _, change := range changes {
			log.Info("Shield: ", change)
		}
		for _, warning := range warnings {
			log.Warn("Shield: ", warning)
		}
	}
	current.Store(m)
	go m.loop()
	log.WithFields(log.Fields{
		"new_conn_per_second": m.cfg.NewConnPerSecond, "burst": m.cfg.NewConnBurst,
		"max_conn_per_ip": m.cfg.MaxConnPerIP, "ban_minutes": m.cfg.BanMinutes,
	}).Info("Shield: on; bans start after a short warm-up so users behind relays can sign in first")
}

// Stop saves what the shield learned and removes its rules.
func Stop() {
	m := current.Swap(nil)
	if m == nil {
		return
	}
	close(m.stop)
	<-m.done
	m.save()
	if err := m.nft.Apply(fmt.Sprintf("delete table inet %s\n", table)); err != nil {
		log.WithError(err).Warn("Shield: could not remove its firewall table")
	}
}

// Trust records that a user signed in from ip. Called for every connection
// a core admits, so it does as little as it can: one map read when the
// address was reported in the last few minutes.
func Trust(ip, user string) {
	m := current.Load()
	if m == nil {
		return
	}
	m.trust(ip, user)
}

func (m *Manager) trust(ip, user string) {
	a, ok := parseIP(ip)
	if !ok || !public(a) {
		return
	}
	a = key(a)
	now := m.now().Unix()
	v, ok := m.trusted.Load(a)
	if !ok {
		v, _ = m.trusted.LoadOrStore(a, &trustEntry{})
	}
	e := v.(*trustEntry)
	if e.note(userHash(user), now) {
		select {
		case m.queue <- a:
		default: // full: the next sign-in from it tries again
			e.mu.Lock()
			e.queued = false
			e.mu.Unlock()
		}
	}
}

// SetNode tells the shield a node's port, which stays open on TCP and UDP
// for every core. MDNS ports are not rate limited: their packets come from
// the public resolvers, not from users. certMode "http" keeps port 80 open
// for the certificate's HTTP challenge. apiHost is the panel's URL: its
// addresses are never limited or banned. name labels the node in the log.
func SetNode(tag string, port int, nodeType, certMode, apiHost, name string) {
	m := current.Load()
	if m == nil || port <= 0 || port > 65535 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	np := nodePort{port: port, exempt: nodeType == "mdns", certHTTP: certMode == "http", panel: panelHost(apiHost), label: name}
	if m.nodes[tag] != np {
		m.nodes[tag] = np
		m.dirty = true
	}
}

func RemoveNode(tag string) {
	m := current.Load()
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[tag]; ok {
		delete(m.nodes, tag)
		m.dirty = true
	}
}

// params is the rendering for the current state. Called with m.mu held, or
// before the loop starts.
func (m *Manager) params() params {
	p := params{
		Allow:             append(slices.Clone(m.allow), m.panelIPs...),
		Ban:               m.warmed,
		Lockdown:          m.adapt.lockdown,
		Firewall:          m.firewall,
		NoConnCap:         m.noConnCap,
		BlockSMTP:         m.cfg.BlockOutboundSMTPEnabled(),
		BlockAbusePorts:   m.cfg.BlockOutboundAbusePortsEnabled(),
		OutboundScanGuard: m.cfg.OutboundScanGuardEnabled(),
		StealthPing:       m.cfg.StealthPingEnabled(),
	}
	exempt := map[int]bool{}
	for _, n := range m.nodes {
		p.TCPPorts = append(p.TCPPorts, n.port)
		p.UDPPorts = append(p.UDPPorts, n.port)
		if n.exempt {
			exempt[n.port] = true
		}
	}
	if p.Firewall || m.litKnown {
		tcp, udp, _ := portPolicy(nil, m.alwaysOpen(), portRange{})
		if p.Firewall {
			p.OpenTCP = mergeRanges(append(slices.Clone(tcp), m.listenTCP...))
			p.OpenUDP = mergeRanges(append(slices.Clone(udp), m.listenUDP...))
		}
		if m.litKnown && m.cfg.ScannersBlocked() {
			p.Trap = true
			p.LitTCP = mergeRanges(append(tcp, m.litTCP...))
			p.LitUDP = mergeRanges(append(udp, m.litUDP...))
			p.SSH, p.Ephemeral, p.ScanSeconds = m.sshAll, m.eph, m.cfg.MaxBanHours*3600
		}
	}
	for port := range exempt {
		p.Exempt = append(p.Exempt, port)
	}
	sort.Ints(p.Exempt)
	if len(p.Exempt) > 0 && m.cfg.MDNSUntracked() {
		p.Untrack, p.UntrackMode = p.Exempt, min(m.untrackSafe, m.untrackCap)
	}
	p.Rate, p.Burst, p.MaxConn, p.BanSeconds = m.cfg.NewConnPerSecond, m.cfg.NewConnBurst, m.cfg.MaxConnPerIP, m.banBase()
	if m.adapt.defend {
		p.Rate, p.Burst, p.MaxConn = max(p.Rate/3, 3), max(p.Burst/3, 10), max(p.MaxConn/2, 64)
	}
	return p
}

func (m *Manager) banBase() int {
	base := m.cfg.BanMinutes * 60
	if m.adapt.defend {
		base *= 6
	}
	return min(base, m.cfg.MaxBanHours*3600)
}

func (m *Manager) loop() {
	defer close(m.done)
	tick := time.NewTicker(tickEvery)
	defer tick.Stop()
	var lastSample, lastReview, lastPersist, lastScan time.Time
	lastScan = m.now()
	for {
		select {
		case <-m.stop:
			return
		case <-tick.C:
		}
		now := m.now()
		m.mu.Lock()
		if !m.warmed && now.Sub(m.started) >= warmup {
			m.warmed, m.dirty = true, true
			log.Info("Shield: warm-up over; addresses that flood the nodes are banned from now on")
		}
		m.mu.Unlock()
		m.flushTrust(now)
		// Listing a large ban set costs CPU a small server lacks during the
		// very flood that filled it: the bigger it is, the rarer the review.
		if now.Sub(lastReview) >= reviewEvery*time.Duration(1+m.lastBanCount/8192) {
			lastReview = now
			m.reviewBans(now)
		}
		if now.Sub(lastScan) >= scanEvery {
			lastScan = now
			m.resolvePanels(now)
			m.scanPorts()
			m.checkUntrack(now)
		}
		if now.Sub(lastSample) >= sampleEvery {
			lastSample = now
			m.sample(now)
		}
		m.applyIfDirty(now)
		if now.Sub(lastPersist) >= persistEvery {
			lastPersist = now
			m.prune(now)
			m.save()
		}
	}
}

func (m *Manager) applyIfDirty(now time.Time) {
	m.mu.Lock()
	if !m.dirty {
		m.mu.Unlock()
		return
	}
	p := m.params()
	m.dirty = false
	m.mu.Unlock()
	err := m.nft.Apply(render(p))
	// A kernel that refuses the MDNS rules (no notrack, no ct timeout) gets
	// the next weaker kind, down to none: never the whole shield lost.
	for mode := p.UntrackMode - 1; err != nil && len(p.Untrack) > 0 && mode >= untrackOff; mode-- {
		weaker := p
		weaker.UntrackMode = mode
		if m.nft.Apply(render(weaker)) == nil {
			log.WithError(err).WithField("now", untrackNames[mode]).Warn("Shield: the kernel refused the rule that keeps MDNS queries out of the connection tracking table; using a weaker one")
			m.mu.Lock()
			m.untrackCap = mode
			m.mu.Unlock()
			err = nil
		}
	}
	if err != nil {
		m.mu.Lock()
		m.dirty = true // try again next tick
		quiet := now.Sub(m.applyFailed) < time.Minute
		m.applyFailed = now
		m.mu.Unlock()
		if !quiet {
			log.WithError(err).Error("Shield: updating the firewall rules failed")
		}
	}
}

func (m *Manager) flushTrust(now time.Time) {
	trust := map[int][]netip.Addr{}
	var known, all []netip.Addr
	seen := map[netip.Addr]bool{}
	nowUnix := now.Unix()
	for n := 0; n < 2048; n++ {
		var a netip.Addr
		select {
		case a = <-m.queue:
		default:
			n = 2048
			continue
		}
		if seen[a] {
			continue
		}
		seen[a] = true
		v, ok := m.trusted.Load(a)
		if !ok {
			continue
		}
		e := v.(*trustEntry)
		e.mu.Lock()
		e.queued = false
		secs := m.cfg.TrustMinutes * 60
		if e.shared {
			secs = int(sharedTrust / time.Second)
		}
		if nowUnix-e.flushedAt >= int64(retrustEvery/time.Second) || e.shared {
			e.flushedAt = nowUnix
			trust[secs] = append(trust[secs], a)
		}
		if nowUnix-e.knownAt >= int64(reknownEvery/time.Second) {
			e.knownAt = nowUnix
			known = append(known, a)
		}
		e.mu.Unlock()
		all = append(all, a)
	}
	if len(all) == 0 {
		return
	}
	var script strings.Builder
	for secs, addrs := range trust {
		script.WriteString(refresh("trust", addrs, secs))
	}
	script.WriteString(refresh("known", known, int(knownFor/time.Second)))
	// A user signed in from it: whatever banned it was not worth cutting
	// that user off (an attacker sharing a carrier's address, say).
	script.WriteString(remove("ban", all))
	script.WriteString(remove("scan", all))
	if err := m.nft.Apply(script.String()); err != nil {
		log.WithError(err).Debug("Shield: recording trusted addresses failed")
	}
}

// trustedNow: a user signed in from it within the trust time, or it is shared.
func (m *Manager) trustedNow(a netip.Addr, now time.Time) bool {
	v, ok := m.trusted.Load(key(a))
	if !ok {
		return false
	}
	e := v.(*trustEntry)
	e.mu.Lock()
	shared := e.shared
	e.mu.Unlock()
	age := now.Sub(time.Unix(e.lastSeen.Load(), 0))
	return age < time.Duration(m.cfg.TrustMinutes)*time.Minute || shared && age < sharedTrust
}

func (m *Manager) reviewBans(now time.Time) {
	read := func(names ...string) ([]element, bool) {
		var out []element
		for _, name := range names {
			data, err := m.nft.List("set", "inet", table, name)
			if err != nil {
				return nil, false
			}
			elems, err := parseSet(data)
			if err != nil {
				return nil, false
			}
			out = append(out, elems...)
		}
		return out, true
	}
	set, ok := read("ban4", "ban6")
	if !ok {
		return
	}
	busyList, _ := read("busy4", "busy6")
	busy := make(map[netip.Addr]bool, len(busyList))
	for _, e := range busyList {
		busy[e.addr] = true
	}
	m.mu.Lock()
	base, ceiling := m.banBase(), m.cfg.MaxBanHours*3600
	m.mu.Unlock()
	m.lastBanCount = len(set)
	raise, unban, fresh := m.book.review(now, set, base, ceiling, func(a netip.Addr) bool { return busy[a] || m.trustedNow(a, now) })
	var script strings.Builder
	for secs, addrs := range raise {
		script.WriteString(refresh("ban", addrs, secs))
	}
	script.WriteString(remove("ban", unban))
	if script.Len() > 0 {
		if err := m.nft.Apply(script.String()); err != nil {
			log.WithError(err).Debug("Shield: updating bans failed")
		}
	}
	m.mu.Lock()
	m.pendingBans += fresh
	m.mu.Unlock()
	if fresh > 0 {
		log.WithFields(log.Fields{"new": fresh, "banned": len(set) - len(unban)}).Info("Shield: banned addresses that flooded the nodes")
	}
}

func parseCounters(data []byte) map[string]uint64 {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	out := map[string]uint64{}
	if json.Unmarshal(data, &doc) != nil {
		return out
	}
	for _, obj := range doc.Nftables {
		raw, ok := obj["counter"]
		if !ok {
			continue
		}
		var c struct {
			Name    string `json:"name"`
			Packets uint64 `json:"packets"`
		}
		if json.Unmarshal(raw, &c) == nil {
			out[c.Name] = c.Packets
		}
	}
	return out
}

func (m *Manager) sample(now time.Time) {
	data, err := m.nft.List("counters", "table", "inet", table)
	if err != nil {
		return
	}
	c := parseCounters(data)
	m.mu.Lock()
	defer m.mu.Unlock()
	s := sample{at: now, newConns: c["new"], flood: c["flood"], drops: c["banned"], newBans: m.pendingBans, pressure: m.pressure()}
	m.pendingBans = 0
	wasDefend, wasLockdown := m.adapt.defend, m.adapt.lockdown
	if !m.adapt.observe(s) {
		return
	}
	m.dirty = true
	switch {
	case m.adapt.defend && !wasDefend:
		log.WithField("reason", m.adapt.defendReason).Warn("Shield: attack detected; tighter limits and longer bans until it stops")
	case !m.adapt.defend && wasDefend:
		log.Info("Shield: attack over; normal limits again")
	}
	switch {
	case m.adapt.lockdown && !wasLockdown:
		fields := log.Fields{"reason": m.adapt.lockdownCause}
		if s.pressure.conntrack >= 0.85 {
			// Which port fills the table says what to fix, in one line.
			fields["conntrack"] = fmt.Sprintf("%.0f%% full", s.pressure.conntrack*100)
			if top := m.conntrackTop(); top != "" {
				fields["top"] = top
			}
		}
		log.WithFields(fields).Warn("Shield: lockdown; the server is running out of resources, so node ports take new connections only from addresses users signed in from. Connected users are not affected")
	case !m.adapt.lockdown && wasLockdown:
		log.Info("Shield: lockdown lifted; everyone may connect again")
	}
}

// conntrackTop is which destination ports hold the connection tracking
// table, named by node where one listens. Called with m.mu held, once per
// lockdown: the table can be tens of thousands of lines.
func (m *Manager) conntrackTop() string {
	f, err := m.conntrack()
	if err != nil {
		return ""
	}
	defer f.Close()
	byPort := map[int][]string{}
	for _, n := range m.nodes {
		if n.label != "" && !slices.Contains(byPort[n.port], n.label) {
			byPort[n.port] = append(byPort[n.port], n.label)
		}
	}
	labels := make(map[int]string, len(byPort))
	for port, names := range byPort {
		slices.Sort(names)
		labels[port] = strings.Join(names, ",")
	}
	return conntrackTop(f, labels, 300000)
}

// checkUntrack decides how far MDNS queries may skip connection tracking
// on this machine, when the MDNS ports change and every resolveEvery: a
// NAT rule may appear (Docker starting) or go.
func (m *Manager) checkUntrack(now time.Time) {
	m.mu.Lock()
	var ports []int
	for _, n := range m.nodes {
		if n.exempt {
			ports = append(ports, n.port)
		}
	}
	sort.Ints(ports)
	ports = slices.Compact(ports)
	key := fmt.Sprint(ports)
	if len(ports) == 0 || !m.cfg.MDNSUntracked() || key == m.untrackKey && now.Sub(m.untrackAt) < resolveEvery {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	reason := m.untrackBlocker(ports)
	safe := untrackNotrack
	if reason != "" {
		safe = untrackTimeout
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.untrackKey, m.untrackAt = key, now
	if safe != m.untrackSafe {
		m.untrackSafe, m.dirty = safe, true
	}
	mode := min(m.untrackSafe, m.untrackCap)
	if note := fmt.Sprint(mode, reason, key); note != m.untrackNote {
		m.untrackNote = note
		fields := log.Fields{"ports": strings.Trim(key, "[]"), "mode": untrackNames[mode]}
		switch {
		case mode == untrackNotrack:
			log.WithFields(fields).Info("Shield: MDNS queries and answers skip the connection tracking table; they cannot fill it")
		case reason != "":
			fields["why"] = reason
			log.WithFields(fields).Warn(fmt.Sprintf("Shield: MDNS queries stay in the connection tracking table, for %d seconds instead of 30", untrackTimeoutSeconds))
		}
	}
}

// untrackBlocker is why untracked MDNS queries could break here, or "".
func (m *Manager) untrackBlocker(ports []int) string {
	legacy := m.legacyTables()
	if slices.Contains(legacy, "nat") {
		return "iptables-legacy NAT rules, which nft cannot read, may rewrite the port"
	}
	if slices.Contains(legacy, "filter") && !m.ufwOn() {
		// ufw's own legacy rules are read below; anything else may accept
		// only connections conntrack saw as new.
		return "iptables-legacy filter rules, which nft cannot read, may accept only tracked connections"
	}
	data, err := m.nft.List("tables")
	if err != nil {
		return "the firewall could not be read"
	}
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return "the firewall could not be read"
	}
	ufw := m.ufwOn()
	other := ""
	for _, obj := range doc.Nftables {
		var t struct{ Family, Name string }
		raw, ok := obj["table"]
		if !ok || json.Unmarshal(raw, &t) != nil || t.Name == table {
			continue
		}
		data, err := m.nft.List("table", t.Family, t.Name)
		if err != nil {
			return "the firewall could not be read"
		}
		var xtTo map[int]string
		if bytes.Contains(data, []byte(`"xt"`)) {
			// iptables-nft rules: their NAT destinations show only as text.
			if text, err := m.nftText(t.Family, t.Name); err == nil {
				xtTo = xtTargets(string(text))
			}
		}
		if why := natRewrites(data, xtTo, ports); why != "" {
			return why
		}
		if other == "" && !(ufw && ufwTable(data)) {
			other = otherFirewall(data) // firewalld, or a chain that drops by default
		}
	}
	// Every firewall here must accept untracked packets: firewalld does, ufw
	// does unless it rate-limits the port, and anything else may not.
	if other != "" && other != "firewalld" {
		return "the firewall " + other + " may accept only connections it tracked"
	}
	if ufw {
		if rules, _ := m.ufwRules(); ufwLimits(rules, ports) {
			return "a ufw limit rule counts only tracked connections"
		}
	}
	return ""
}

func (m *Manager) prune(now time.Time) {
	m.trusted.Range(func(k, v any) bool {
		if now.Sub(time.Unix(v.(*trustEntry).lastSeen.Load(), 0)) > knownFor {
			m.trusted.Delete(k)
		}
		return true
	})
}

// ── The port firewall ─────────────────────────────────────────────────

// alwaysOpen: SSH (22 and sshd_config's ports), the nodes' ports, port 80
// for an HTTP certificate challenge, and OpenPorts. Called with m.mu held.
func (m *Manager) alwaysOpen() []portRangeProto {
	out := []portRangeProto{{portRange{22, 22}, true, false}}
	for _, p := range m.sshPorts {
		out = append(out, portRangeProto{portRange{p, p}, true, false})
	}
	for _, n := range m.nodes {
		out = append(out, portRangeProto{portRange{uint16(n.port), uint16(n.port)}, true, true})
		if n.certHTTP {
			out = append(out, portRangeProto{portRange{80, 80}, true, false})
		}
	}
	for _, r := range m.extraOpen {
		out = append(out, portRangeProto{portRange{r.From, r.To}, r.TCP, r.UDP})
	}
	return out
}

// scanPorts looks at what listens and whether the machine has a firewall of
// its own, and marks the rules for rewriting when either changed.
func (m *Manager) scanPorts() {
	mode := m.cfg.FirewallMode()
	if mode == "off" && !m.cfg.ScannersBlocked() {
		return
	}
	other := ""
	if mode == "auto" {
		if m.ufwOn() {
			other = "ufw"
		} else if data, err := m.nft.List("chains"); err == nil {
			other = otherFirewall(data)
		}
	}
	ls, ssh, eph := m.listeners(), m.sshConfig(), m.ephemeral()
	if ls == nil {
		// The sockets could not be read (out of file descriptors in a
		// flood, say). Nothing listening would close every port and make
		// every visitor a scanner: keep what the last scan found.
		log.Debug("Shield: listening sockets unreadable; keeping the last scan")
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	litTCP, litUDP := litPorts(ls, nil, eph)
	sshAll := sshPortsOf(ls, ssh)
	if !m.litKnown || !slices.Equal(litTCP, m.litTCP) || !slices.Equal(litUDP, m.litUDP) || !slices.Equal(sshAll, m.sshAll) || eph != m.eph {
		if !m.litKnown && m.cfg.ScannersBlocked() {
			log.Info("Shield: scanner trap on; addresses that knock on ports where nothing listens are banned")
		}
		m.litTCP, m.litUDP, m.sshAll, m.eph, m.litKnown, m.dirty = litTCP, litUDP, sshAll, eph, true, true
	}
	if mode == "off" {
		return
	}
	if other != "" {
		if m.firewall {
			m.firewall, m.dirty = false, true
		}
		// Beside ufw a node port it does not allow stays shut whatever V2bX
		// does: users cannot connect, and the panel's check gets no answer.
		blocked := ""
		if other == "ufw" {
			nodePorts := map[int]bool{}
			for _, n := range m.nodes {
				nodePorts[n.port] = true
			}
			rules, defaults := m.ufwRules()
			blocked = strings.Join(ufwBlocked(rules, defaults, ls, nodePorts), ", ")
		}
		if blocked != m.ufwNote {
			m.ufwNote = blocked
			if blocked != "" {
				var fix []string
				for _, b := range strings.Split(blocked, ", ") {
					fix = append(fix, "ufw allow "+b)
				}
				log.WithField("blocked", blocked).Warn("Shield: ufw blocks these node ports, so users and the panel cannot reach them; to open them run: " + strings.Join(fix, "; "))
			}
		}
		if note := "other:" + other; m.firewallNote != note {
			m.firewallNote = note
			log.WithField("firewall", other).Info("Shield: the machine has its own firewall, which keeps deciding which ports are open (set Shield.Firewall to on to let V2bX decide)")
		}
		return
	}
	m.sshPorts = ssh
	// What listens, kept apart from the nodes' ports: a node that goes away
	// takes its port with it at once, not at the next scan.
	tcp, udp, _ := portPolicy(ls, nil, eph)
	_, _, closed := portPolicy(ls, m.alwaysOpen(), eph)
	if !m.firewall || !slices.Equal(tcp, m.listenTCP) || !slices.Equal(udp, m.listenUDP) {
		m.firewall, m.listenTCP, m.listenUDP, m.dirty = true, tcp, udp, true
	}
	p := m.params()
	if note := "on " + rangesText(p.OpenTCP) + " " + rangesText(p.OpenUDP); m.firewallNote != note {
		m.firewallNote = note
		log.WithFields(log.Fields{"tcp": rangesText(p.OpenTCP), "udp": rangesText(p.OpenUDP)}).
			Info("Shield: port firewall on; only these ports take new connections from the internet")
	}
	if note := strings.Join(closed, ", "); note != m.closedNote {
		m.closedNote = note
		if note != "" {
			log.WithField("closed", note).Warn("Shield: closed to the internet: programs listening on ports no node uses. To open one, add it to Shield.OpenPorts")
		}
	}
}

// panelHost is the host of a panel URL ("https://panel.example.com:8443/"),
// or "" when there is none.
func panelHost(apiHost string) string {
	apiHost = strings.TrimSpace(apiHost)
	if !strings.Contains(apiHost, "://") {
		apiHost = "https://" + apiHost
	}
	u, err := url.Parse(apiHost)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// resolvePanels looks the panels' addresses up when the hosts change and
// every resolveEvery. A lookup that fails keeps what that host had: a
// resolver hiccup must not make the panel a stranger.
func (m *Manager) resolvePanels(now time.Time) {
	m.mu.Lock()
	var hosts []string
	for _, n := range m.nodes {
		if n.panel != "" {
			hosts = append(hosts, n.panel)
		}
	}
	slices.Sort(hosts)
	hosts = slices.Compact(hosts)
	key := strings.Join(hosts, " ")
	if key == m.panelKey && !m.panelAt.IsZero() && now.Sub(m.panelAt) < resolveEvery {
		m.mu.Unlock()
		return
	}
	cached := make(map[string][]netip.Prefix, len(m.panelCache))
	for h, ps := range m.panelCache {
		cached[h] = slices.Clone(ps)
	}
	m.mu.Unlock()

	nextCache := make(map[string][]netip.Prefix, len(hosts))
	var found []netip.Prefix
	failed := false
	for _, h := range hosts {
		var addrs []netip.Addr
		if a, err := netip.ParseAddr(h); err == nil {
			addrs = append(addrs, a)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			got, err := m.lookup(ctx, h)
			cancel()
			if err != nil {
				failed = true
				if prev := cached[h]; len(prev) > 0 {
					nextCache[h] = prev
					found = append(found, prev...)
				}
				continue
			}
			addrs = got
		}
		var hostPrefixes []netip.Prefix
		for _, a := range addrs {
			if a = a.Unmap(); public(a) {
				hostPrefixes = append(hostPrefixes, netip.PrefixFrom(a, a.BitLen()))
			}
		}
		nextCache[h] = hostPrefixes
		found = append(found, hostPrefixes...)
	}
	slices.SortFunc(found, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	found = slices.Compact(found)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.panelCache = nextCache
	m.panelKey = key
	if failed {
		m.panelAt = time.Time{}
	} else {
		m.panelAt = now
	}
	if !slices.Equal(found, m.panelIPs) {
		m.panelIPs, m.dirty = found, true
		if len(found) > 0 {
			parts := make([]string, len(found))
			for i, p := range found {
				parts[i] = p.Addr().String()
			}
			log.WithField("panel", strings.Join(parts, ",")).Info("Shield: the panel's addresses are never limited or banned")
		}
	}
}

func rangesText(rs []portRange) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.String()
	}
	return strings.Join(parts, ",")
}

// ── What survives a restart ───────────────────────────────────────────

type savedState struct {
	Trusted  []savedTrust         `json:"trusted"`
	Offenses map[string]*offense  `json:"offenses"`
	Bans     map[string]time.Time `json:"bans"`
	// Busy: CDN and relay edges the kernel learned (see rules.go).
	Busy []string `json:"busy,omitempty"`
	// Scanners: banned scanner addresses and when their ban ends.
	Scanners map[string]time.Time `json:"scanners,omitempty"`
}

type savedTrust struct {
	Addr     string `json:"addr"`
	Shared   bool   `json:"shared,omitempty"`
	LastSeen int64  `json:"last_seen"`
}

func (m *Manager) save() {
	if m.statePath == "" {
		return
	}
	st := savedState{Offenses: map[string]*offense{}, Bans: map[string]time.Time{}}
	m.trusted.Range(func(k, v any) bool {
		e := v.(*trustEntry)
		e.mu.Lock()
		shared := e.shared
		e.mu.Unlock()
		st.Trusted = append(st.Trusted, savedTrust{Addr: k.(netip.Addr).String(), Shared: shared, LastSeen: e.lastSeen.Load()})
		return true
	})
	m.mu.Lock()
	for a, o := range m.book.offenses {
		st.Offenses[a.String()] = o
	}
	for a, until := range m.book.active {
		st.Bans[a.String()] = until
	}
	m.mu.Unlock()
	for _, name := range []string{"busy4", "busy6"} {
		if data, err := m.nft.List("set", "inet", table, name); err == nil {
			elems, _ := parseSet(data)
			for _, e := range elems {
				st.Busy = append(st.Busy, e.addr.String())
			}
		}
	}
	now := m.now()
	for _, name := range []string{"scan4", "scan6"} {
		if data, err := m.nft.List("set", "inet", table, name); err == nil {
			elems, _ := parseSet(data)
			for _, e := range elems {
				if e.expires > 60 {
					if st.Scanners == nil {
						st.Scanners = map[string]time.Time{}
					}
					st.Scanners[e.addr.String()] = now.Add(time.Duration(e.expires) * time.Second)
				}
			}
		}
	}
	data, err := json.Marshal(st)
	if err != nil {
		return
	}
	tmp := m.statePath + ".tmp"
	if err = os.WriteFile(tmp, data, 0600); err == nil {
		err = os.Rename(tmp, m.statePath)
	}
	if err != nil {
		log.WithError(err).Debug("Shield: saving state failed")
	}
}

// maxRestoreTimeout caps restored set-element timeouts well below nftables'
// uint32 millisecond limit (~49.7 days).
const maxRestoreTimeout = 30 * 24 * 3600

// restore loads the saved state and gives the kernel back the trust and
// bans it carried. Called before the loop starts.
func (m *Manager) restore() {
	if m.statePath == "" {
		return
	}
	data, err := os.ReadFile(m.statePath)
	if err != nil {
		return
	}
	var st savedState
	if json.Unmarshal(data, &st) != nil {
		log.Warn("Shield: saved state unreadable; starting fresh")
		return
	}
	now := m.now()
	maxKnownSecs := min(int(knownFor/time.Second), maxRestoreTimeout)
	maxBanSecs := min(m.cfg.MaxBanHours*3600, maxRestoreTimeout)
	trust := map[int][]netip.Addr{}
	known := map[int][]netip.Addr{}
	for _, t := range st.Trusted {
		a, err := netip.ParseAddr(t.Addr)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if !public(a) {
			continue
		}
		a = key(a) // older versions saved whole IPv6 addresses
		age := max(now.Sub(time.Unix(t.LastSeen, 0)), 0)
		if age > knownFor {
			continue
		}
		e := &trustEntry{shared: t.Shared}
		if t.Shared {
			e.nUsers = sharedUsers
		}
		e.lastSeen.Store(t.LastSeen)
		e.knownAt, e.flushedAt = now.Unix(), now.Unix()
		m.trusted.Store(a, e)
		window := time.Duration(m.cfg.TrustMinutes) * time.Minute
		maxTrustSecs := min(int(window/time.Second), maxRestoreTimeout)
		if t.Shared {
			window = sharedTrust
			maxTrustSecs = min(int(sharedTrust/time.Second), maxRestoreTimeout)
		}
		if left := window - age; left > time.Minute {
			secs := int(min(int64(left/time.Second), int64(maxTrustSecs)))
			if secs > 0 {
				trust[secs] = append(trust[secs], a)
			}
		}
		if left := knownFor - age; left > time.Minute {
			// Grouped by the day, not the second: fewer, larger statements.
			secs := int(left/(24*time.Hour)+1) * int(24*time.Hour/time.Second)
			secs = min(secs, maxKnownSecs)
			if secs > 0 {
				known[secs] = append(known[secs], a)
			}
		}
	}
	for s, o := range st.Offenses {
		if a, err := netip.ParseAddr(s); err == nil && o != nil {
			m.book.offenses[key(a.Unmap())] = o
		}
	}
	bans := map[int][]netip.Addr{}
	for s, until := range st.Bans {
		a, err := netip.ParseAddr(s)
		if err != nil || !until.After(now.Add(time.Minute)) {
			continue
		}
		a = key(a.Unmap())
		secs := int(min(int64(until.Sub(now)/time.Second), int64(maxBanSecs)))
		if secs <= 0 {
			continue
		}
		m.book.active[a] = now.Add(time.Duration(secs) * time.Second)
		bans[secs] = append(bans[secs], a)
	}
	var busy []netip.Addr
	for _, s := range st.Busy {
		if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			if public(a) {
				busy = append(busy, a)
			}
		}
	}
	scanners := map[int][]netip.Addr{}
	for s, until := range st.Scanners {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if !public(a) || !until.After(now.Add(time.Minute)) {
			continue
		}
		secs := int(min(int64(until.Sub(now)/time.Second), int64(maxBanSecs)))
		if secs > 0 {
			scanners[secs] = append(scanners[secs], a)
		}
	}
	m.pendingRestore = func() string {
		var b strings.Builder
		for secs, addrs := range scanners {
			b.WriteString(refresh("scan", addrs, secs))
		}
		// Half the kernel's time: it was learned before the restart.
		b.WriteString(refresh("busy", busy, int(3*time.Hour/time.Second)))
		for secs, addrs := range trust {
			b.WriteString(refresh("trust", addrs, secs))
		}
		for secs, addrs := range known {
			b.WriteString(refresh("known", addrs, secs))
		}
		for secs, addrs := range bans {
			b.WriteString(refresh("ban", addrs, secs))
		}
		return b.String()
	}()
}

var errUnsupported = errors.New("not supported on this system")
