package mihomo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/counter"
	"github.com/PoriyaVali/V2bX/common/decoy"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/PoriyaVali/V2bX/limiter"
	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/mihomo/component/nat"
	C "github.com/metacubex/mihomo/constant"
	log "github.com/sirupsen/logrus"
)

type user struct {
	id                   int
	uuid, name, password string
	traffic              counter.TrafficStorage
	devices              map[string]*counter.TrafficStorage // guarded by node.mu
	activeConns          int                                // non-control active flows, guarded by node.mu
	sourceFlows          map[string]int                     // active flows per source IP, guarded by node.mu
}
type flow struct {
	control  bool
	onFinish func()
	user     *user
	source   string
	client   netip.AddrPort // the client's end of the connection it came through
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	closed   bool
	closers  []io.Closer
	done     chan struct{}
}

func (f *flow) attach(c io.Closer) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		_ = c.Close()
		return false
	}
	f.closers = append(f.closers, c)
	return true
}

// stop ends what the flow is about to do, and has whatever still joins it closed.
func (f *flow) stop() {
	f.mu.Lock()
	f.closed = true
	f.cancel()
	f.mu.Unlock()
}

// close stops the flow and closes its connections. That may take as long as the
// client likes: see endFlows.
func (f *flow) close() {
	f.stop()
	f.mu.Lock()
	closers := f.closers
	f.closers = nil
	f.mu.Unlock()
	for _, c := range closers {
		_ = c.Close()
	}
}

type udpJob struct {
	packet     C.UDPPacket
	metadata   C.Metadata
	generation uint64
}
type node struct {
	gateway     C.Proxy
	gatewayUDP  bool
	queuedBytes atomic.Int64
	changeMu    sync.Mutex // membership and listener replacement
	mu          sync.Mutex // short admission/accounting lock; never held during network IO
	tag         string
	info        *panel.NodeInfo
	options     *conf.Options
	config      conf.MihomoConfig
	limiter     *limiter.Limiter
	ctx         context.Context
	cancel      context.CancelFunc
	closed      bool
	reloading   bool
	generation  uint64
	users       map[string]*user // authenticated name, never a client-provided UID
	records     []*user          // removed identities retained until their counters are drained
	flows       map[*flow]struct{}
	udp         map[udpKey]*udpFlow
	packets     chan udpJob
	workers     sync.WaitGroup
	server      *managedServer
	nat         C.NatTable
	lookup      func(context.Context, string, string) ([]netip.Addr, error)
	// revoked holds the names removed from the running listener and their
	// passwords. A session the protocol keeps open (a Mieru or ShadowQUIC
	// session, an HTTP keep-alive connection) may still carry one.
	revoked map[string]string
	// cover answers the probers a Sudoku listener hands over; it lives as
	// long as the node, across listener replacements.
	cover *decoy.Site
	// site is the same for a TrustTunnel listener, which speaks HTTP itself.
	site http.Handler
}

func newNode(tag string, info *panel.NodeInfo, opt *conf.Options, cfg conf.MihomoConfig, l *limiter.Limiter) (*node, error) {
	if opt.CertConfig != nil && opt.CertConfig.RejectUnknownSni {
		return nil, errors.New("mihomo does not support RejectUnknownSni yet")
	}
	if opt.SendIP != "" && net.ParseIP(opt.SendIP) == nil {
		return nil, errors.New("invalid SendIP")
	}
	if info.Common.ServerPort < 1 || info.Common.ServerPort > 65535 {
		return nil, errors.New("invalid server port")
	}
	// {{user_id}} is a public sequence number. Without the subscriber's UUID in
	// either credential, anyone could log in, and be billed, as anyone else.
	if m := info.Mihomo; m != nil && !strings.Contains(credentialTemplate(m.Username)+credentialTemplate(m.Password), "{{uuid}}") {
		return nil, errors.New("mihomo credentials must include {{uuid}} in the username or password")
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := &node{tag: tag, info: info, options: opt, config: cfg, limiter: l, ctx: ctx, cancel: cancel, users: map[string]*user{}, flows: map[*flow]struct{}{}, udp: map[udpKey]*udpFlow{}, packets: make(chan udpJob, 256), nat: nat.New(), lookup: net.DefaultResolver.LookupNetIP}
	// A Sudoku listener relays a failed handshake to its fallback, so a
	// prober finds a web site where it would otherwise find a closed socket;
	// one of a TrustTunnel node would find a proxy that wants a password.
	// Losing the disguise is not worth refusing users, unless the operator
	// configured the site.
	if opt.DecoySite == nil || *opt.DecoySite {
		var e error
		switch info.Type {
		case "sudoku":
			n.cover, e = decoy.StartWithConfig(opt.DecoyIdentity(tag), opt.Decoy)
		case "trusttunnel":
			n.site, e = decoy.HandlerWithConfig(opt.DecoyIdentity(tag), opt.Decoy)
		}
		if e != nil && opt.Decoy != nil {
			cancel()
			return nil, fmt.Errorf("configure cover site: %w", e)
		}
		if e != nil {
			log.WithField("tag", tag).WithError(e).Warn("cover site unavailable; probes are refused instead")
		}
	}
	// Validate before publishing the node, even when it currently has no users.
	if _, e := n.buildServer(nil); e != nil {
		_ = n.cover.Close()
		cancel()
		return nil, e
	}
	if panel.GatewayType(info.Type) != "" {
		if e := n.configureGateway(); e != nil {
			cancel()
			return nil, e
		}
	}
	n.workers.Add(1)
	go n.udpWorker()
	return n, nil
}

func (n *node) logFields() *log.Entry {
	return log.WithFields(log.Fields{"tag": n.tag, "core": "mihomo", "protocol": n.info.Type, "listen": n.listenAddress()})
}

// listenAddress is the node's socket as "tcp 0.0.0.0:443".
func (n *node) listenAddress() string {
	ip := n.options.ListenIP
	if ip == "" {
		ip = "0.0.0.0"
	}
	network := "tcp"
	switch n.info.Type {
	case "shadowquic", "tuic", "hysteria2":
		network = "udp"
	case "trusttunnel":
		network = "tcp+udp"
	case "mieru":
		if n.info.Mihomo != nil && strings.EqualFold(n.info.Mihomo.Transport, "UDP") {
			network = "udp"
		}
	}
	return network + " " + net.JoinHostPort(ip, strconv.Itoa(n.info.Common.ServerPort))
}

// portInUse says in words what "bind: address already in use" means here:
// something else on this server holds the port, not the panel.
func portInUse(e error, address string) error {
	if said := (busyPort{}); errors.Is(e, syscall.EADDRINUSE) && !errors.As(e, &said) {
		return busyPort{address, e}
	}
	return e
}

type busyPort struct {
	address string
	error
}

func (e busyPort) Unwrap() error { return e.error }
func (e busyPort) Error() string {
	return fmt.Sprintf("%s is already in use on this server, by another program or by another node in config.json with the same port: %v", e.address, e.error)
}

// credentialTemplate is the template an empty panel field stands for.
func credentialTemplate(template string) string {
	if template == "" {
		return "{{uuid}}"
	}
	return template
}
func credential(template string, u panel.UserInfo) string {
	return strings.NewReplacer("{{uuid}}", u.Uuid, "{{user_id}}", strconv.Itoa(u.Id)).Replace(credentialTemplate(template))
}
func (n *node) makeUser(u panel.UserInfo) (*user, error) {
	if u.Id <= 0 || u.Uuid == "" {
		return nil, errors.New("invalid user identity")
	}
	name, password := u.Uuid, u.Uuid
	if n.info.Type == "vmess" || n.info.Type == "vless" || n.info.Type == "tuic" {
		id, e := uuid.FromString(u.Uuid)
		if e != nil {
			return nil, errors.New("protocol requires valid user UUIDs")
		}
		if n.info.Type == "tuic" {
			name = id.String()
		}
	}

	if n.info.Mihomo != nil {
		name = credential(n.info.Mihomo.Username, u)
		password = credential(n.info.Mihomo.Password, u)
	}
	if name == "" || password == "" || strings.Contains(name, "{{") || strings.Contains(password, "{{") {
		return nil, errors.New("invalid credential template")
	}
	if (n.info.Type == "socks5" || n.gateway != nil) && (len(name) > 255 || len(password) > 255) {
		return nil, errors.New("SOCKS credentials exceed 255 bytes")
	}
	return &user{id: u.Id, uuid: u.Uuid, name: name, password: password, devices: map[string]*counter.TrafficStorage{}, sourceFlows: map[string]int{}}, nil
}
func cloneUsers(in map[string]*user) map[string]*user {
	out := make(map[string]*user, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
func (n *node) addUsers(users []panel.UserInfo) (int, error) {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return 0, netClosed()
	}
	next := cloneUsers(n.users)
	n.mu.Unlock()
	ids := make(map[int]struct{}, len(next)+len(users))
	uuids := make(map[string]struct{}, len(next)+len(users))
	for _, u := range next {
		ids[u.id], uuids[u.uuid] = struct{}{}, struct{}{}
	}
	added := make([]*user, 0, len(users))
	for _, u := range users {
		v, e := n.makeUser(u)
		if e != nil {
			return 0, e
		}
		if old := next[v.name]; old != nil {
			if old.id == v.id && old.uuid == v.uuid {
				continue
			}
			return 0, errors.New("credentials shared by multiple users cannot be metered independently")
		}
		_, sameID := ids[v.id]
		_, sameUUID := uuids[v.uuid]
		if sameID || sameUUID {
			return 0, errors.New("duplicate panel user identity")
		}
		ids[v.id], uuids[v.uuid] = struct{}{}, struct{}{}
		next[v.name] = v
		added = append(added, v)
	}
	if len(added) == 0 {
		return 0, nil
	}
	if e := n.replaceUsers(next); e != nil {
		return 0, e
	}
	n.mu.Lock()
	n.records = append(n.records, added...)
	n.mu.Unlock()
	return len(added), nil
}
func (n *node) delUsers(users []panel.UserInfo) error {
	gone := make(map[string]struct{}, len(users))
	for _, u := range users {
		gone[u.Uuid] = struct{}{}
	}
	n.mu.Lock()
	next := make(map[string]*user, len(n.users))
	for name, u := range n.users {
		if _, ok := gone[u.uuid]; !ok {
			next[name] = u
		}
	}
	unchanged := len(next) == len(n.users)
	n.mu.Unlock()
	// A rebuild disconnects every session on the node; removing nobody must not.
	if unchanged {
		return nil
	}
	return n.replaceUsers(next)
}

// maxRevoked bounds the removed credentials a running listener remembers; the
// change that would exceed it replaces the listener instead.
const maxRevoked = 4096

func (n *node) replaceUsers(next map[string]*user) error {
	// In place first: it needs no second listener, nor the certificate files,
	// which must not keep a removed user connected while they are unreadable.
	if n.updateUsers(next) {
		return nil
	}
	prepared, e := n.buildServer(next)
	if e != nil {
		return e
	}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return netClosed()
	}
	previous := n.users
	n.reloading = true
	n.generation++
	n.mu.Unlock()
	defer func() { n.mu.Lock(); n.reloading = false; n.mu.Unlock() }()
	// The other listener SDKs in this fork fix their authentication table when
	// they start, so their membership changes replace the listener; speed edits
	// never enter this path. Close and await old flows before publishing a
	// replacement identity map.
	listening := n.server != nil
	n.stopServer()
	n.mu.Lock()
	n.users = next
	n.revoked = nil
	n.mu.Unlock()
	if len(next) == 0 {
		if listening {
			n.logFields().Warn("No user may use this node any more; its port is closed until the panel lists one")
		}
		return nil
	}
	n.mu.Lock()
	n.reloading = false
	n.mu.Unlock()
	e = portInUse(prepared.Listen(n), n.listenAddress())
	if e == nil {
		n.server = prepared
		n.logFields().WithField("users", len(next)).Info("Listening")
		return nil
	}
	_ = prepared.Close()
	n.mu.Lock()
	n.users = previous
	n.mu.Unlock()
	// Restore old users and bind after a failed replacement. Do not swallow a
	// failed rollback: the controller retries the node on the next poll.
	if len(previous) > 0 {
		old, buildErr := n.buildServer(previous)
		if buildErr == nil {
			buildErr = old.Listen(n)
			if buildErr == nil {
				n.server = old
			} else {
				_ = old.Close()
			}
		}
		if buildErr != nil {
			return errors.Join(fmt.Errorf("mihomo listener replacement: %w", e), fmt.Errorf("rollback: %w", buildErr))
		}
	}
	return fmt.Errorf("mihomo listener replacement: %w", e)
}

// updateUsers changes the users of the running listener in place and closes
// only the flows of the users it removes; everyone else stays connected. It
// reports false when the listener has to be replaced instead: the protocol
// cannot change its users, the node gains its first or loses its last user, or
// a removed name returns with another password while a session may still carry
// the old one.
func (n *node) updateUsers(next map[string]*user) bool {
	if n.server == nil || n.server.update == nil || len(next) == 0 {
		return false
	}
	n.mu.Lock()
	revoked := make(map[string]string, len(n.revoked))
	for name, password := range n.revoked {
		revoked[name] = password
	}
	for name, u := range n.users {
		if v := next[name]; v == nil {
			revoked[name] = u.password
		} else if v != u && v.password != u.password {
			n.mu.Unlock()
			return false
		}
	}
	for name, u := range next {
		if password, ok := revoked[name]; ok {
			if password != u.password {
				n.mu.Unlock()
				return false
			}
			delete(revoked, name)
		}
	}
	n.mu.Unlock()
	if len(revoked) > maxRevoked {
		return false
	}
	// Publish the users to the listener first. Admission then refuses removed
	// users from the moment n.users changes, and every flow admitted before
	// that is in n.flows to be closed.
	if n.server.update(next) != nil {
		return false
	}
	n.mu.Lock()
	n.users = next
	n.revoked = revoked
	var removed []*flow
	for f := range n.flows {
		if next[f.user.name] != f.user {
			removed = append(removed, f)
		}
	}
	n.mu.Unlock()
	// Their counters stay in n.records until the flows finish and are drained.
	n.endFlows(removed)
	return true
}

// goodbye is how long the connections of removed users have to close by
// themselves.
const goodbye = time.Second

// endFlows closes flows of users who are gone, while the listener goes on with
// the others.
//
// What a protocol does in its Close may wait for a write on the same connection,
// and that write for the client: Snell waits for as long as the client likes, a
// Mieru session for a second. Somebody whose phone has lost its network in the
// middle of a download must not hold up the node, which reads its users and its
// settings from the panel in the same turn. All flows close at once, and a client
// that does not take what is sent to it loses its socket.
func (n *node) endFlows(flows []*flow) {
	if len(flows) == 0 {
		return
	}
	closed := make([]atomic.Bool, len(flows))
	var closing sync.WaitGroup
	for i, f := range flows {
		f.stop()
		closing.Go(func() {
			f.close()
			closed[i].Store(true)
		})
	}
	over := make(chan struct{})
	go func() {
		closing.Wait()
		close(over)
	}()
	patience := time.NewTimer(goodbye)
	defer patience.Stop()
	select {
	case <-over:
		return
	case <-patience.C:
	}
	stalled := map[netip.AddrPort]bool{}
	for i, f := range flows {
		if !closed[i].Load() {
			stalled[f.client] = true
		}
	}
	n.server.sockets.drop(func(client netip.AddrPort) bool { return stalled[client] })
}

// stopServer closes the listener with everything that came in through it, and
// waits for the flows to end.
//
// The clients' sockets go first. A protocol's own Close waits for a client that
// takes nothing, five seconds in a WebSocket, thirty in an AnyTLS session, and
// says goodbye to one connection after the other; without a socket there is
// nothing to wait for.
func (n *node) stopServer() {
	n.mu.Lock()
	flows := make([]*flow, 0, len(n.flows))
	for f := range n.flows {
		flows = append(flows, f)
	}
	n.mu.Unlock()
	for _, f := range flows {
		f.stop()
	}
	if n.server == nil {
		return
	}
	finish := func() {
		for _, f := range flows {
			go f.close()
		}
		for _, f := range flows {
			<-f.done
		}
	}
	if n.server.leavesClients {
		// The QUIC library ends its connections when it finds the socket gone,
		// unless the listener was closed before it looked.
		n.server.sockets.Close()
		finish()
	} else {
		n.server.sockets.drop(func(netip.AddrPort) bool { return true })
	}
	if e := n.server.Close(); e != nil && !errors.Is(e, net.ErrClosed) {
		n.logFields().WithField("err", e).Debug("Closing the listener")
	}
	n.server = nil
	finish()
}
func (n *node) close() error {
	n.mu.Lock()
	n.closed = true
	n.cancel()
	n.mu.Unlock()
	n.stopServer()
	n.workers.Wait()
	var err error
	if n.gateway != nil {
		err = n.gateway.Close()
	}
	_ = n.cover.Close()
	return err
}
func (n *node) NatTable() C.NatTable { return n.nat }
func atomicValue(v *atomic.Int64, reset bool) int64 {
	if reset {
		return v.Swap(0)
	}
	return v.Load()
}
func (n *node) traffic(reset bool) []panel.UserTraffic {
	n.mu.Lock()
	defer n.mu.Unlock()
	byID := map[int]*panel.UserTraffic{}
	for _, u := range n.records {
		up, down := atomicValue(&u.traffic.UpCounter, reset), atomicValue(&u.traffic.DownCounter, reset)
		if up == 0 && down == 0 {
			continue
		}
		v := byID[u.id]
		if v == nil {
			v = &panel.UserTraffic{UID: u.id}
			byID[u.id] = v
		}
		v.Upload += up
		v.Download += down
	}
	out := make([]panel.UserTraffic, 0, len(byID))
	for _, v := range byID {
		out = append(out, *v)
	}
	if reset {
		n.pruneRecordsLocked()
	}
	return out
}
func (n *node) deviceTraffic(reset bool) map[int]map[string]int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := map[int]map[string]int64{}
	for _, u := range n.records {
		for ip, s := range u.devices {
			b := atomicValue(&s.UpCounter, reset) + atomicValue(&s.DownCounter, reset)
			if b == 0 {
				// Subscribers change addresses all the time. One that has gone
				// quiet and holds no flow is forgotten.
				if reset && u.sourceFlows[ip] == 0 {
					delete(u.devices, ip)
				}
				continue
			}
			if out[u.id] == nil {
				out[u.id] = map[string]int64{}
			}
			out[u.id][ip] += b
		}
	}
	if reset {
		n.pruneRecordsLocked()
	}
	return out
}
func (n *node) online() []panel.OnlineUser {
	n.mu.Lock()
	defer n.mu.Unlock()
	byID := map[int]map[string]bool{}
	for f := range n.flows {
		if byID[f.user.id] == nil {
			byID[f.user.id] = map[string]bool{}
		}
		byID[f.user.id][f.source] = true
	}
	var out []panel.OnlineUser
	for id, ips := range byID {
		for ip := range ips {
			out = append(out, panel.OnlineUser{UID: id, IP: ip})
		}
	}
	return out
}

func (n *node) pruneRecordsLocked() {
	// One record per user who is still here: nobody to forget.
	if len(n.records) == len(n.users) {
		return
	}
	live := make(map[*user]bool, len(n.users))
	for _, u := range n.users {
		live[u] = true
	}
	for f := range n.flows {
		live[f.user] = true
	}
	kept := n.records[:0]
	for _, u := range n.records {
		pending := u.traffic.UpCounter.Load() != 0 || u.traffic.DownCounter.Load() != 0
		for _, s := range u.devices {
			pending = pending || s.UpCounter.Load() != 0 || s.DownCounter.Load() != 0
		}
		if live[u] || pending {
			kept = append(kept, u)
		}
	}
	for i := len(kept); i < len(n.records); i++ {
		n.records[i] = nil
	}
	n.records = kept
}
