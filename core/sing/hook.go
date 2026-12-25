package sing

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/format"
	"github.com/PoriyaVali/V2bX/common/rate"
	"github.com/PoriyaVali/V2bX/common/udprelay"

	"github.com/PoriyaVali/V2bX/limiter"

	"github.com/PoriyaVali/V2bX/common/counter"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.ConnectionTracker = (*HookServer)(nil)

type HookServer struct {
	users   *UserMap // production admission is serialised with panel user updates
	counter sync.Map //map[string]*counter.TrafficCounter
	conns   sync.Map //map[string]*userConns, keyed by format.UserTag

	// Per-source-address traffic, so device_online_min_traffic can mean what the
	// admin panel says it means: "only report the IPs of devices whose OWN
	// traffic passes the threshold". It was applied per USER - if the user's
	// total passed, every one of their addresses was reported - which on a
	// carrier that hands out a different egress IP per connection turned one
	// phone into a dozen "devices" and locked the customer out of their own
	// account.
	//
	// Deliberately a SEPARATE map rather than extra keys in `counter` above:
	// GetUserTrafficSlice ranges over that one and deletes any key whose uuid is
	// not a known user (uidMap lookup == 0), so per-address entries living there
	// would be quietly erased on the first cycle and this would always read zero.
	deviceCounter sync.Map //map[string]*counter.TrafficCounter, keyed by inbound tag; inner key: uuid|ip
	deviceIdle    sync.Map //map[string]int, consecutive silent cycles per tag|uuid|ip

	// allowPrivate is the core's AllowPrivateDestinations: off, each
	// datagram of a UDP session is kept from private addresses, as the
	// route rules keep the session's first.
	allowPrivate bool
	// dns looks up the names that a UDP session goes on to.
	dns adapter.DNSRouter
}

// deviceKey is the inner key of deviceCounter: one entry per (user, source
// address). The separator cannot appear in a uuid, and an IPv6 literal keeps its
// colons, so splitting on the FIRST separator recovers both halves.
func deviceKey(uuid, ip string) string { return uuid + "|" + ip }

func splitDeviceKey(key string) (uuid, ip string, ok bool) {
	i := strings.Index(key, "|")
	if i < 0 {
		return "", "", false
	}
	return key[:i], key[i+1:], true
}

// trafficStorages returns the ledgers one connection should be counted into:
// always the user's, and additionally that user's per-address one when the
// source is a device worth counting.
func (h *HookServer) trafficStorages(inbound, user, ip string, countDevice bool) []*counter.TrafficStorage {
	var t *counter.TrafficCounter
	if c, ok := h.counter.Load(inbound); ok {
		t = c.(*counter.TrafficCounter)
	} else {
		t = counter.NewTrafficCounter()
		if actual, loaded := h.counter.LoadOrStore(inbound, t); loaded {
			t = actual.(*counter.TrafficCounter)
		}
	}
	storages := []*counter.TrafficStorage{t.GetCounter(user)}
	if !countDevice || ip == "" {
		return storages
	}

	var d *counter.TrafficCounter
	if c, ok := h.deviceCounter.Load(inbound); ok {
		d = c.(*counter.TrafficCounter)
	} else {
		d = counter.NewTrafficCounter()
		if actual, loaded := h.deviceCounter.LoadOrStore(inbound, d); loaded {
			d = actual.(*counter.TrafficCounter)
		}
	}
	return append(storages, d.GetCounter(deviceKey(user, ip)))
}

// deviceIdleCycles counts how many consecutive reads found an entry at zero.
// Entries are RESET rather than deleted while they are being read, because a
// live connection holds a pointer to its storage: deleting it would orphan that
// pointer, the next read would create a fresh zeroed entry, and a device that is
// genuinely busy would look idle and disappear from the count. Eviction only
// happens once an address has been silent for several cycles, which also keeps
// the map from growing without bound on a carrier that rotates addresses.
const deviceIdleCycles = 3

// GetDeviceTraffic returns, per user id, the bytes each of that user's source
// addresses moved since the last call. Reset clears the counters for the next
// cycle and evicts addresses that have been silent for deviceIdleCycles reads.
func (h *HookServer) GetDeviceTraffic(tag string, uidOf func(uuid string) int, reset bool) map[int]map[string]int64 {
	v, ok := h.deviceCounter.Load(tag)
	if !ok {
		return nil
	}
	d := v.(*counter.TrafficCounter)

	out := make(map[int]map[string]int64)
	d.Counters.Range(func(key, value any) bool {
		k := key.(string)
		uuid, ip, ok := splitDeviceKey(k)
		if !ok {
			d.Delete(k)
			return true
		}
		idleKey := format.UserTag(tag, k)
		st := value.(*counter.TrafficStorage)
		up, down := st.UpCounter.Load(), st.DownCounter.Load()
		if reset && up+down > 0 {
			// Swap, not Load then Store(0): bytes counted between those two
			// steps were wiped without ever being read.
			up, down = st.UpCounter.Swap(0), st.DownCounter.Swap(0)
		}
		total := up + down

		uid := uidOf(uuid)
		if uid == 0 {
			// The user is gone from this inbound; nothing will ever read this.
			d.Delete(k)
			h.deviceIdle.Delete(idleKey)
			return true
		}
		if total > 0 {
			if out[uid] == nil {
				out[uid] = make(map[string]int64)
			}
			out[uid][ip] = total
		}
		if !reset {
			return true
		}
		if total > 0 {
			h.deviceIdle.Delete(idleKey)
			return true
		}
		// Silent this cycle - evict once it has been silent long enough.
		n := 1
		if prev, ok := h.deviceIdle.Load(idleKey); ok {
			n = prev.(int) + 1
		}
		if n >= deviceIdleCycles {
			// Do not orphan a storage still owned by an idle open connection.
			if h.hasActiveDevice(tag, uuid, ip) {
				h.deviceIdle.Delete(idleKey)
				return true
			}
			d.Delete(k)
			h.deviceIdle.Delete(idleKey)
		} else {
			h.deviceIdle.Store(idleKey, n)
		}
		return true
	})
	return out
}

// userConns holds the connections a single user currently has open on one
// inbound, so they can be torn down the moment the panel stops listing them.
//
// Removing a user from the inbound only stops the NEXT handshake; anything
// already established keeps running until it ends on its own. On a metered
// tier that is the difference between "your credit ran out" and "your credit
// ran out but the download you started finishes anyway".
type userConns struct {
	mu      sync.Mutex
	m       map[io.Closer]struct{}
	devices map[string]int
	closed  bool // set once the user is gone, so a racing registration is refused
}

// trackedConn removes itself from its user's set as soon as it closes, however
// it closes. Without that the set only ever grows and the node leaks memory for
// the lifetime of the process - far worse than the billing gap being fixed.
type trackedConn struct {
	net.Conn
	release  func()
	mu       sync.Mutex
	once     sync.Once
	lifetime connectionLifetime
	closeErr error
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		release := c.release
		c.mu.Unlock()
		c.lifetime.stop()
		c.closeErr = c.Conn.Close()
		c.lifetime.transportClosed(release)
	})
	c.lifetime.wait()
	return c.closeErr
}

// Keep control interfaces (AnyTLS SYNACK, headroom) discoverable, while the
// actual data and its byte counters must cross the lifetime completion gate.
func (c *trackedConn) Upstream() any { return c.Conn }

func (c *trackedConn) ReaderReplaceable() bool { return false }

func (c *trackedConn) WriterReplaceable() bool { return false }

// CreateReadWaiter is how sing's copy asks for its buffers.
func (c *trackedConn) CreateReadWaiter() (N.ReadWaiter, bool) {
	return rate.NewReadWaiter(c), true
}

func (c *trackedConn) Read(p []byte) (int, error) {
	if !c.lifetime.begin() {
		return 0, net.ErrClosed
	}
	defer c.lifetime.end()
	return c.Conn.Read(p)
}

func (c *trackedConn) Write(p []byte) (int, error) {
	if !c.lifetime.begin() {
		return 0, net.ErrClosed
	}
	defer c.lifetime.end()
	return c.Conn.Write(p)
}

func (c *trackedConn) ReadBuffer(buffer *buf.Buffer) error {
	if !c.lifetime.begin() {
		return net.ErrClosed
	}
	defer c.lifetime.end()
	return bufio.NewExtendedConn(c.Conn).ReadBuffer(buffer)
}

func (c *trackedConn) WriteBuffer(buffer *buf.Buffer) error {
	if !c.lifetime.begin() {
		buffer.Release()
		return net.ErrClosed
	}
	defer c.lifetime.end()
	return bufio.NewExtendedConn(c.Conn).WriteBuffer(buffer)
}

type trackedPacketConn struct {
	N.PacketConn
	guard    *datagramGuard // nil: every datagram goes on
	release  func()
	mu       sync.Mutex
	once     sync.Once
	lifetime connectionLifetime
	closeErr error
	reader   udprelay.Reader // PacketConn's, for several datagrams at a time
	writer   udprelay.Writer
}

func (c *trackedPacketConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		release := c.release
		c.mu.Unlock()
		c.lifetime.stop()
		c.closeErr = c.PacketConn.Close()
		c.lifetime.transportClosed(release)
	})
	c.lifetime.wait()
	return c.closeErr
}

// Same reasoning as trackedConn: PacketConnCounter carries the packet unwrap
// protocol, and hiding it would silently stop UDP being counted.
func (c *trackedPacketConn) Upstream() any { return c.PacketConn }

func (c *trackedPacketConn) ReaderReplaceable() bool { return false }

func (c *trackedPacketConn) WriterReplaceable() bool { return false }

// ReadPacket reads the client's next datagram the guard lets go on.
func (c *trackedPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if !c.lifetime.begin() {
		return M.Socksaddr{}, net.ErrClosed
	}
	defer c.lifetime.end()
	start := buffer.Start()
	for {
		destination, err := c.PacketConn.ReadPacket(buffer)
		if err != nil || c.guard == nil || c.guard.permits(destination, false) {
			return destination, err
		}
		// Refused: read the next one into the same buffer, headroom kept.
		buffer.Resize(start, 0)
	}
}

func (c *trackedPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if !c.lifetime.begin() {
		buffer.Release()
		return net.ErrClosed
	}
	defer c.lifetime.end()
	return c.PacketConn.WritePacket(buffer, destination)
}

// ReadDatagrams reads all datagrams of the client that are there, and returns
// those the guard lets go on. Where the names among their destinations lead,
// ResolveDestination says.
func (c *trackedPacketConn) ReadDatagrams() ([][]byte, []M.Socksaddr, error) {
	if !c.lifetime.begin() {
		return nil, nil, net.ErrClosed
	}
	defer c.lifetime.end()
	if c.reader == nil {
		c.reader = udprelay.NewReader(c.PacketConn)
	}
	for {
		datagrams, destinations, err := c.reader.ReadDatagrams()
		if err != nil || c.guard == nil {
			return datagrams, destinations, err
		}
		permitted := 0
		for i, destination := range destinations {
			if c.guard.permits(destination, true) {
				datagrams[permitted], destinations[permitted] = datagrams[i], destination
				permitted++
			}
		}
		if permitted > 0 {
			return datagrams[:permitted], destinations[:permitted], nil
		}
	}
}

// ResolveDestination makes it a udprelay.Resolver.
func (c *trackedPacketConn) ResolveDestination(ctx context.Context, name M.Socksaddr) ([]netip.Addr, error) {
	if c.guard == nil {
		return nil, net.ErrClosed
	}
	return c.guard.resolve(ctx, name)
}

func (c *trackedPacketConn) WriteDatagrams(datagrams [][]byte, sources []M.Socksaddr) error {
	if !c.lifetime.begin() {
		return net.ErrClosed
	}
	defer c.lifetime.end()
	if c.writer == nil {
		c.writer = udprelay.NewWriter(c.PacketConn)
	}
	return c.writer.WriteDatagrams(datagrams, sources)
}

// Why register refused a connection.
type registerResult int

const (
	registered registerResult = iota
	userRemoved
	tooManyConns
)

// register records one of a user's connections. max caps how many the user
// may hold at once (0 = no cap); the connection that would go over it is
// refused, so a single runaway client cannot exhaust the node.
func (h *HookServer) register(key string, c io.Closer, max int, deviceIP ...string) (func(), registerResult) {
	if h.users != nil {
		// An authenticated stream may still be routing when DelUsers finishes.
		// Hold the same lock through registration so removal either finds this
		// connection and closes it, or the late registration is refused.
		h.users.mapLock.RLock()
		defer h.users.mapLock.RUnlock()
		if _, active := h.users.uidMap[key]; !active {
			return nil, userRemoved
		}
	}
	return h.registerLocked(key, c, max, deviceIP...)
}

// registerLocked is also used by production routing, whose membership lock
// must cover both storage pointer creation and connection-set registration.
func (h *HookServer) registerLocked(key string, c io.Closer, max int, deviceIP ...string) (func(), registerResult) {
	// Load first: the set almost always exists already, and LoadOrStore alone
	// built (and threw away) a fresh set and map on every connection.
	v, ok := h.conns.Load(key)
	if !ok {
		v, _ = h.conns.LoadOrStore(key, &userConns{m: make(map[io.Closer]struct{})})
	}
	uc := v.(*userConns)
	uc.mu.Lock()
	if uc.closed {
		uc.mu.Unlock()
		return nil, userRemoved
	}
	if max > 0 && len(uc.m) >= max {
		uc.mu.Unlock()
		return nil, tooManyConns
	}
	uc.m[c] = struct{}{}
	ip := ""
	if len(deviceIP) > 0 {
		ip = deviceIP[0]
	}
	if ip != "" {
		if uc.devices == nil {
			uc.devices = make(map[string]int)
		}
		uc.devices[ip]++
	}
	uc.mu.Unlock()
	return func() {
		uc.mu.Lock()
		delete(uc.m, c)
		if ip != "" {
			if uc.devices[ip] > 1 {
				uc.devices[ip]--
			} else {
				delete(uc.devices, ip)
			}
		}
		uc.mu.Unlock()
	}, registered
}

func (h *HookServer) hasActiveDevice(tag, uuid, ip string) bool {
	v, ok := h.conns.Load(format.UserTag(tag, uuid))
	if !ok {
		return false
	}
	uc := v.(*userConns)
	uc.mu.Lock()
	defer uc.mu.Unlock()
	return uc.devices[ip] > 0
}

// OnlineDevices samples current connections rather than just handshakes.
func (h *HookServer) OnlineDevices(tag string, uidOf func(string) int) []panel.OnlineUser {
	var out []panel.OnlineUser
	if h.users != nil {
		// Explicit ownership avoids interpreting node "A|B" as a user of "A".
		for uuid := range h.users.nodeUsers[tag] {
			v, found := h.conns.Load(format.UserTag(tag, uuid))
			if !found {
				continue
			}
			uid := uidOf(uuid)
			if uid == 0 {
				continue
			}
			uc := v.(*userConns)
			uc.mu.Lock()
			for ip, count := range uc.devices {
				if count > 0 {
					out = append(out, panel.OnlineUser{UID: uid, IP: ip})
				}
			}
			uc.mu.Unlock()
		}
		return out
	}
	prefix := format.UserTag(tag, "")
	h.conns.Range(func(key, value any) bool {
		k := key.(string)
		if !strings.HasPrefix(k, prefix) {
			return true
		}
		uid := uidOf(strings.TrimPrefix(k, prefix))
		if uid == 0 {
			return true
		}
		uc := value.(*userConns)
		uc.mu.Lock()
		for ip, count := range uc.devices {
			if count > 0 {
				out = append(out, panel.OnlineUser{UID: uid, IP: ip})
			}
		}
		uc.mu.Unlock()
		return true
	})
	return out
}

// logGate lets one message per key through per interval. A client that keeps
// retrying after being refused used to write an ERROR line per attempt.
var logGate sync.Map // key -> *atomic.Int64 (unix seconds of the last line)

func logEvery(key string, every time.Duration) bool {
	now := time.Now().Unix()
	v, ok := logGate.Load(key)
	if !ok {
		v, _ = logGate.LoadOrStore(key, new(atomic.Int64))
	}
	last := v.(*atomic.Int64)
	prev := last.Load()
	if prev != 0 && now-prev < int64(every/time.Second) {
		return false
	}
	return last.CompareAndSwap(prev, now)
}

// CloseUserConns drops every connection these users still have open on the
// inbound. Returns how many were closed.
func (h *HookServer) CloseUserConns(inbound string, uuids []string) int {
	return closeDetachedConns(h.detachUserConns(inbound, uuids))
}

// detachUserConns tombstones and removes the old generation without network
// I/O. Production user removal calls this while holding the membership lock;
// a later re-add can then register into a fresh set safely.
func (h *HookServer) detachUserConns(inbound string, uuids []string) []io.Closer {
	var list []io.Closer
	for _, uuid := range uuids {
		v, ok := h.conns.LoadAndDelete(format.UserTag(inbound, uuid))
		if !ok {
			continue
		}
		uc := v.(*userConns)
		// Collect under the lock but close OUTSIDE it: Close() runs the
		// release func, which takes this same mutex, so closing while holding
		// it would deadlock the node.
		uc.mu.Lock()
		uc.closed = true
		for c := range uc.m {
			list = append(list, c)
		}
		uc.m = nil
		uc.devices = nil
		uc.mu.Unlock()
	}
	return list
}

// closeDetachedConns closes the connections side by side: a close can wait,
// for its stream's FIN or for a read to come back, and one that did held up
// the closes after it, so the rest of a removed user's connections stayed
// open behind it.
func closeDetachedConns(list []io.Closer) int {
	var wg sync.WaitGroup
	for _, c := range list {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.Close()
		}()
	}
	wg.Wait()
	return len(list)
}

func (h *HookServer) ModeList() []string {
	return nil
}

func (h *HookServer) RoutedConnection(ctx context.Context, conn net.Conn, m adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	l, err := limiter.GetLimiter(m.Inbound)
	if err != nil {
		log.Warn("get limiter for ", m.Inbound, " error: ", err)
		if h.managedInbound(ctx, m.Inbound) {
			_ = conn.Close()
		}
		return conn
	}
	taguuid := format.UserTag(m.Inbound, m.User)
	ip := strings.TrimPrefix(m.Source.Addr.String(), "::ffff:")
	// A source that is one of this node's own addresses is not a user device,
	// so it must not be registered as an online IP nor checked against the
	// device limit — speed limits and access rules below still apply.
	countDevice := !isNodeOwnedIP(m.Source.Addr)
	if !countDevice {
		warnNodeOwnedSource(m.Inbound, ip)
	}
	if _, r := l.CheckLimit(taguuid, ip, true, countDevice); r {
		conn.Close()
		if logEvery("dev|"+taguuid, time.Minute) {
			log.Error("[", m.Inbound, "] ", "Limited ", m.User, " by ip or conn")
		}
		return conn
	}
	conn = rate.NewConnRateLimiter(conn, l.RateLimiter(taguuid))
	if l != nil {
		protocol := m.Protocol
		if reject, kind := checkDestination(l, m); reject {
			log.Error(fmt.Sprintf(
				"User %s access %s reject by %s rule",
				m.User,
				destinationForLog(m), kind))
			conn.Close()
			return conn
		}
		if len(protocol) != 0 {
			if l.CheckProtocolRule(protocol) {
				log.Error(fmt.Sprintf(
					"User %s access protocol %s reject by rule",
					m.User,
					protocol))
				conn.Close()
				return conn
			}
		}
	}
	// Count into the user's ledger and, when this source is a real device, into
	// that device's own ledger as well. countDevice is already false for the
	// node's own addresses, which are not devices and must not be counted as one.
	if h.users != nil {
		h.users.mapLock.RLock()
	}
	if !h.currentGenerationLocked(ctx, m.Inbound, taguuid) {
		if h.users != nil {
			h.users.mapLock.RUnlock()
		}
		h.logMissingGeneration(ctx, m.Inbound)
		_ = conn.Close()
		return conn
	}
	conn = counter.NewConnCounter(conn, h.trafficStorages(m.Inbound, m.User, ip, countDevice)...)
	tc := &trackedConn{Conn: conn}
	deviceIP := ""
	if countDevice {
		deviceIP = ip
	}
	tc.mu.Lock()
	release, res := h.registerLocked(taguuid, tc, l.MaxConns, deviceIP)
	if res != registered {
		tc.mu.Unlock()
		if h.users != nil {
			h.users.mapLock.RUnlock()
		}
		// the user was removed while this was being set up, or holds too many
		conn.Close()
		h.logRefused(m.Inbound, m.User, taguuid, res, l.MaxConns)
		return conn
	}
	tc.release = release
	tc.mu.Unlock()
	if h.users != nil {
		h.users.mapLock.RUnlock()
	}
	return tc
}

func (h *HookServer) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, m adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	l, err := limiter.GetLimiter(m.Inbound)
	if err != nil {
		log.Warn("get limiter for ", m.Inbound, " error: ", err)
		if h.managedInbound(ctx, m.Inbound) {
			_ = conn.Close()
		}
		return conn
	}
	ip := strings.TrimPrefix(m.Source.Addr.String(), "::ffff:")
	taguuid := format.UserTag(m.Inbound, m.User)
	// Packet connections retain the existing UDP admission policy and report
	// their active source address and bytes directly. Node-owned addresses are
	// excluded, as for TCP.
	countDevice := !isNodeOwnedIP(m.Source.Addr)
	if _, r := l.CheckLimit(taguuid, ip, false, false); r {
		conn.Close()
		if logEvery("dev|"+taguuid, time.Minute) {
			log.Error("[", m.Inbound, "] ", "Limited ", m.User, " by ip or conn")
		}
		return conn
	}
	conn = rate.NewPacketConnRateLimiter(conn, l.RateLimiter(taguuid))
	if l != nil {
		if reject, kind := checkDestination(l, m); reject {
			log.Error(fmt.Sprintf(
				"User %s access %s reject by %s rule",
				m.User,
				destinationForLog(m), kind))
			conn.Close()
			return conn
		}
		// The sniffed protocol, as for TCP. This read the destination's
		// network ("udp") instead, so a "quic" or "bittorrent" rule never
		// matched a packet connection; the network name is still honoured
		// for rules written that way.
		protocol := m.Protocol
		if protocol == "" {
			protocol = m.Destination.Network()
		}
		if len(protocol) != 0 {
			if l.CheckProtocolRule(protocol) || l.CheckProtocolRule(m.Destination.Network()) {
				log.Error(fmt.Sprintf(
					"User %s access protocol %s reject by rule",
					m.User,
					protocol))
				conn.Close()
				return conn
			}
		}
	}
	// trafficStorages creates the inbound's counter with LoadOrStore. A plain
	// Load-then-Store used to run here too: two first connections racing on a
	// fresh inbound (every user reconnecting after a restart) could each store
	// their own counter, and the one overwritten was never read again - the
	// traffic of the connections holding it went unbilled.
	if h.users != nil {
		h.users.mapLock.RLock()
	}
	if !h.currentGenerationLocked(ctx, m.Inbound, taguuid) {
		if h.users != nil {
			h.users.mapLock.RUnlock()
		}
		h.logMissingGeneration(ctx, m.Inbound)
		_ = conn.Close()
		return conn
	}
	conn = counter.NewPacketConnCounter(conn, h.trafficStorages(m.Inbound, m.User, ip, countDevice)...)
	pc := &trackedPacketConn{PacketConn: conn, guard: newDatagramGuard(l, h.dns, h.allowPrivate, m.Inbound, m.User, m.Destination)}
	deviceIP := ""
	if countDevice {
		deviceIP = ip
	}
	pc.mu.Lock()
	release, res := h.registerLocked(taguuid, pc, l.MaxConns, deviceIP)
	if res != registered {
		pc.mu.Unlock()
		if h.users != nil {
			h.users.mapLock.RUnlock()
		}
		conn.Close()
		h.logRefused(m.Inbound, m.User, taguuid, res, l.MaxConns)
		return conn
	}
	pc.release = release
	pc.mu.Unlock()
	if h.users != nil {
		h.users.mapLock.RUnlock()
	}
	return pc
}

func (h *HookServer) currentGenerationLocked(ctx context.Context, tag, key string) bool {
	if h.users == nil {
		return true
	}
	if _, active := h.users.uidMap[key]; !active {
		return false
	}
	if generation, carried := ctx.Value(nodeGenerationKey{}).(*nodeGeneration); carried {
		return generation.tag == tag && h.users.nodes[tag] == generation
	}
	// Isolated hooks constructed without listener generations are used by
	// embedders/tests. A managed production listener must carry its token.
	return h.users.nodes == nil
}

// logMissingGeneration says why a connection was refused when it arrived
// without its listener's generation. A transport that loses its inbound's
// context makes every user look like this: WebSocket and HTTPUpgrade nodes
// refused all of them that way, and nothing reached the log.
func (h *HookServer) logMissingGeneration(ctx context.Context, inbound string) {
	if _, carried := ctx.Value(nodeGenerationKey{}).(*nodeGeneration); carried || !h.managedInbound(ctx, inbound) {
		return
	}
	if logEvery("generation|"+inbound, time.Minute) {
		log.Error("[", inbound, "] refused a connection that arrived without its listener's generation; its transport lost the inbound's context")
	}
}

func (h *HookServer) managedInbound(ctx context.Context, tag string) bool {
	if _, carried := ctx.Value(nodeGenerationKey{}).(*nodeGeneration); carried {
		return true
	}
	if h.users == nil {
		return false
	}
	h.users.mapLock.RLock()
	defer h.users.mapLock.RUnlock()
	return h.users.nodes[tag] != nil
}

func (h *HookServer) logRefused(inbound, user, taguuid string, res registerResult, max int) {
	if res == tooManyConns && logEvery("conns|"+taguuid, time.Minute) {
		log.Warn("[", inbound, "] user ", user, " already holds ", max,
			" connections (ConnLimit); refusing more")
	}
}

// checkDestination applies the panel's destination rules to the address the
// client asked for and, when that is an IP, to the domain sniffing found in
// the connection too: sing-box records the sniffed name in m.Domain and dials
// the original IP, so checking the address alone let an app that resolves
// names itself past every domain rule.
func checkDestination(l *limiter.Limiter, m adapter.InboundContext) (bool, string) {
	if reject, kind := l.CheckDestinationRule(m.Destination.AddrString(), m.Destination.Port); reject {
		return true, kind
	}
	if m.Domain != "" && m.Destination.IsIP() {
		return l.CheckDestinationRule(m.Domain, m.Destination.Port)
	}
	return false, ""
}

// destinationForLog names the destination as the rule saw it.
func destinationForLog(m adapter.InboundContext) string {
	if m.Domain != "" && m.Destination.IsIP() {
		return m.Domain + " (" + m.Destination.String() + ")"
	}
	return m.Destination.String()
}
