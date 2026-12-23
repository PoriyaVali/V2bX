package limiter

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/format"
	"github.com/PoriyaVali/V2bX/common/rate"
	"github.com/PoriyaVali/V2bX/common/shield"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/juju/ratelimit"
)

// limiters maps a node tag to its *Limiter.
//
// A sync.Map rather than a map behind an RWMutex: every connection on every
// core looks its node's limiter up, while the map changes only when a node
// starts or stops. An RWMutex's readers all write one shared counter, so the
// lookups slowed down as more cores ran them at once (22 ns alone, 60-69 ns
// with 4-8 in parallel); a sync.Map read of a settled key writes nothing.
var limiters sync.Map // tag -> *Limiter

func Init() {
	limiters.Clear()
}

type Limiter struct {
	rules        atomic.Pointer[ruleSet] // audit rules; see rule.go
	SpeedLimit   int
	MaxConns     int       // one user's simultaneous connections; 0 = no cap
	UserOnlineIP *sync.Map // Key: TagUUID, value: {Key: Ip, value: Uid}
	// The grace list: addresses online in the previous report cycle (Key: graceKey,
	// value: Uid). Replaced as a whole each cycle while connections read it,
	// so it sits behind an atomic pointer - a plain field swapped under them
	// was a data race (reproduced with -race).
	oldUserOnline atomic.Pointer[sync.Map]
	deviceCycleMu sync.RWMutex
	admittedIPs   sync.Map     // user tag -> set of IPs admitted since the last report
	graceCounts   map[int]int  // distinct local IPs from the previous report cycle
	UserLimitInfo *sync.Map    // Key: TagUUID value: *UserLimitInfo
	SpeedLimiter  *sync.Map    // key: TagUUID, value: *speedBucket
	AliveList     map[int]int  // Key: Uid, value: alive_ip
	aliveMu       sync.RWMutex // guards AliveList (read per-connection, replaced by the node task)

	checks  atomic.Int64 // total CheckLimit calls (for metrics)
	rejects atomic.Int64 // CheckLimit calls that rejected (device/ip limit)
}

// UserLimitInfo holds the limits enforced for one user on one node.
//
// Every field except UID is written by the node's poll / speed-checker
// goroutines while CheckLimit reads them on every single connection, so they
// are atomic: the enclosing sync.Map guards the map, NOT the struct it points
// at. Plain fields here were a data race (confirmed by the race detector:
// UpdateDynamicSpeedLimit writing ExpireTime against CheckLimit reading it).
type UserLimitInfo struct {
	UID               int        // immutable after construction
	dynamicMu         sync.Mutex // serializes renewal with expiry of the same window
	deviceMu          sync.Mutex
	SpeedLimit        atomic.Int64
	DeviceLimit       atomic.Int64
	DynamicSpeedLimit atomic.Int64
	ExpireTime        atomic.Int64
	OverLimit         atomic.Bool
}

func newUserLimitInfo(u *panel.UserInfo) *UserLimitInfo {
	info := &UserLimitInfo{UID: u.Id}
	info.SpeedLimit.Store(int64(u.SpeedLimit))
	info.DeviceLimit.Store(int64(u.DeviceLimit))
	return info
}

func AddLimiter(tag string, l *conf.LimitConfig, users []panel.UserInfo, aliveList map[int]int) *Limiter {
	info := newLimiter(tag, l, users, aliveList)
	limiters.Store(tag, info)
	return info
}

func newLimiter(tag string, l *conf.LimitConfig, users []panel.UserInfo, aliveList map[int]int) *Limiter {
	info := &Limiter{
		SpeedLimit:    l.SpeedLimit,
		MaxConns:      l.MaxConnsPerUser(),
		UserOnlineIP:  new(sync.Map),
		UserLimitInfo: new(sync.Map),
		SpeedLimiter:  new(sync.Map),
		AliveList:     aliveList,
	}
	info.oldUserOnline.Store(new(sync.Map))
	for i := range users {
		info.UserLimitInfo.Store(format.UserTag(tag, users[i].Uuid), newUserLimitInfo(&users[i]))
	}
	return info
}

// AddLimiterExclusive reserves tag without replacing a limiter belonging to
// another live node. Node names are operator supplied, so duplicate names must
// fail locally rather than corrupt the first node's limits.
func AddLimiterExclusive(tag string, l *conf.LimitConfig, users []panel.UserInfo, aliveList map[int]int) (*Limiter, error) {
	info := newLimiter(tag, l, users, aliveList)
	if _, loaded := limiters.LoadOrStore(tag, info); loaded {
		return nil, fmt.Errorf("limiter for node tag %q already exists", tag)
	}
	return info, nil
}

var errLimiterNotFound = errors.New("not found")

func GetLimiter(tag string) (info *Limiter, err error) {
	v, ok := limiters.Load(tag)
	if !ok {
		return nil, errLimiterNotFound
	}
	return v.(*Limiter), nil
}

func DeleteLimiter(tag string) {
	limiters.Delete(tag)
}

// DeleteLimiterIf removes tag only when it still belongs to owner.
func DeleteLimiterIf(tag string, owner *Limiter) {
	limiters.CompareAndDelete(tag, owner)
}

// NodeStat is a point-in-time metrics snapshot for one node's limiter.
type NodeStat struct {
	Tag       string
	Users     int
	OnlineIPs int
	Checks    int64
	Rejects   int64
}

// Snapshot returns metrics for every active node limiter. Intended for a
// periodic metrics scrape, so the O(users) counting cost is acceptable.
func Snapshot() []NodeStat {
	var out []NodeStat
	limiters.Range(func(k, v any) bool {
		tag, l := k.(string), v.(*Limiter)
		users := 0
		l.UserLimitInfo.Range(func(_, _ any) bool { users++; return true })
		online := 0
		l.UserOnlineIP.Range(func(_, v any) bool {
			v.(*sync.Map).Range(func(_, _ any) bool { online++; return true })
			return true
		})
		out = append(out, NodeStat{
			Tag:       tag,
			Users:     users,
			OnlineIPs: online,
			Checks:    l.checks.Load(),
			Rejects:   l.rejects.Load(),
		})
		return true
	})
	return out
}

// UpdateUser applies node *membership* changes: users that joined or left this
// node's group. It does not carry limit changes — see UpdateUserLimits.
func (l *Limiter) UpdateUser(tag string, added []panel.UserInfo, deleted []panel.UserInfo) {
	l.deviceCycleMu.Lock()
	defer l.deviceCycleMu.Unlock()
	for i := range deleted {
		key := format.UserTag(tag, deleted[i].Uuid)
		l.UserLimitInfo.Delete(key)
		l.UserOnlineIP.Delete(key)
		l.admittedIPs.Delete(key)
		l.SpeedLimiter.Delete(key)
		l.aliveMu.Lock()
		delete(l.AliveList, deleted[i].Id)
		l.aliveMu.Unlock()
	}
	for i := range added {
		l.UserLimitInfo.Store(format.UserTag(tag, added[i].Uuid), newUserLimitInfo(&added[i]))
	}
}

// UpdateUserLimits refreshes the speed/device limits of users that are already
// registered, in place. Membership stays with UpdateUser on purpose: that path
// is driven by compareUserList, which also tears the user out of the core's
// inbound (DelUsers/AddUsers) and so drops their live connections. A limit edit
// must never disconnect anybody, and it doesn't have to: the cores never read
// SpeedLimit/DeviceLimit — only the limiter does.
//
// Before this existed, a device_limit change made in the panel never reached the
// limiter at all (compareUserList keyed users on uuid+speed_limit, so a
// device-limit-only change looked like "nothing changed"), which meant raising a
// locked-out user's limit to rescue them did nothing until the node reloaded.
func (l *Limiter) UpdateUserLimits(tag string, users []panel.UserInfo) {
	for i := range users {
		key := format.UserTag(tag, users[i].Uuid)
		v, ok := l.UserLimitInfo.Load(key)
		if !ok {
			continue // not registered yet — UpdateUser adds them
		}
		u := v.(*UserLimitInfo)
		u.DeviceLimit.Store(int64(users[i].DeviceLimit))
		if old := u.SpeedLimit.Swap(int64(users[i].SpeedLimit)); old != int64(users[i].SpeedLimit) {
			// The bucket is cached per user, not per rate, and is never rebuilt on
			// its own — drop it so active connections pick up the new rate.
			l.SpeedLimiter.Delete(key)
		}
	}
}

// SetAliveList atomically replaces the per-user alive-IP counts. Called from the
// periodic node task; guarded because CheckLimit reads AliveList on every
// connection (concurrent map access would otherwise crash the process).
func (l *Limiter) SetAliveList(aliveList map[int]int) {
	l.aliveMu.Lock()
	l.AliveList = aliveList
	l.aliveMu.Unlock()
}

func (l *Limiter) UpdateDynamicSpeedLimit(tag, uuid string, limit int, expire time.Time) error {
	key := format.UserTag(tag, uuid)
	v, ok := l.UserLimitInfo.Load(key)
	if !ok {
		return errors.New("not found")
	}
	info := v.(*UserLimitInfo)
	info.dynamicMu.Lock()
	previous := info.DynamicSpeedLimit.Swap(int64(limit))
	info.ExpireTime.Store(expire.Unix())
	if previous != int64(limit) {
		l.SpeedLimiter.Delete(key)
	}
	info.dynamicMu.Unlock()
	return nil
}

// admitDevice serializes slot allocation for a user. The panel count can
// already include last cycle's local devices. IPs first seen this cycle
// occupy additional slots immediately, before they can appear in that count.
func (l *Limiter) admitDevice(taguuid, ip string, u *UserLimitInfo, report bool) bool {
	l.deviceCycleMu.RLock()
	defer l.deviceCycleMu.RUnlock()
	u.deviceMu.Lock()
	defer u.deviceMu.Unlock()
	if current, _ := l.UserLimitInfo.Load(taguuid); current != u {
		return false
	}
	value, _ := l.admittedIPs.Load(taguuid)
	addresses, _ := value.(map[string]struct{})
	if _, present := addresses[ip]; !present {
		limit := int(u.DeviceLimit.Load())
		grace := l.graceList()
		if _, returning := grace.Load(graceKey{uid: u.UID, ip: ip}); limit > 0 && !returning {
			l.aliveMu.RLock()
			used := max(l.AliveList[u.UID], l.graceCounts[u.UID])
			l.aliveMu.RUnlock()
			for admittedIP := range addresses {
				if _, known := grace.Load(graceKey{uid: u.UID, ip: admittedIP}); !known {
					used++
				}
			}
			if used >= limit {
				return false
			}
		}
		if addresses == nil {
			addresses = make(map[string]struct{})
			l.admittedIPs.Store(taguuid, addresses)
		}
		addresses[ip] = struct{}{}
	}
	if report {
		if existing, ok := l.UserOnlineIP.Load(taguuid); ok {
			existing.(*sync.Map).LoadOrStore(ip, u.UID)
		} else {
			addresses := new(sync.Map)
			addresses.Store(ip, u.UID)
			l.UserOnlineIP.Store(taguuid, addresses)
		}
	}
	return true
}

// AdmitDevice reserves a local slot without adding addresses to the limiter's
// report. The calling core tracks and reports its own connections. It also
// authenticates membership before calling this method.
func (l *Limiter) AdmitDevice(taguuid string, ip string) bool {
	if l == nil {
		return true
	}
	v, ok := l.UserLimitInfo.Load(taguuid)
	if !ok {
		return true
	}
	if !l.admitDevice(taguuid, strings.TrimPrefix(ip, "::ffff:"), v.(*UserLimitInfo), false) {
		return false
	}
	shield.Trust(ip, taguuid)
	return true
}

func (l *Limiter) CheckLimit(taguuid string, ip string, isTcp bool, noSSUDP bool) (Bucket *ratelimit.Bucket, Reject bool) {
	l.checks.Add(1)
	defer func() {
		if Reject {
			l.rejects.Add(1)
		}
	}()
	v, ok := l.UserLimitInfo.Load(taguuid)
	if !ok {
		return nil, true
	}
	if noSSUDP && !l.admitDevice(taguuid, strings.TrimPrefix(ip, "::ffff:"), v.(*UserLimitInfo), true) {
		return nil, true
	}
	// The core authenticated this user: the address is a subscriber's.
	shield.Trust(ip, taguuid)
	return l.speedBucket(taguuid), false
}

type speedBucket struct {
	rate   int64
	bucket *ratelimit.Bucket
}

// RateLimiter is safe to keep on an established connection, even when the
// user is unlimited now. All of the user's connections share speedBucket.
func (l *Limiter) RateLimiter(taguuid string) *rate.LiveLimiter {
	return rate.NewLiveLimiter(func() *ratelimit.Bucket {
		return l.speedBucket(taguuid)
	})
}

// Wait is RateLimiter(taguuid).Wait(count) for a core that asks for each chunk
// anew: it costs next to nothing for a user without a speed limit.
func (l *Limiter) Wait(taguuid string, count int64) {
	if l.speedBucket(taguuid) != nil {
		l.RateLimiter(taguuid).Wait(count)
	}
}

func (l *Limiter) speedBucketValid(taguuid string, u *UserLimitInfo) bool {
	cur, ok := l.UserLimitInfo.Load(taguuid)
	if !ok || cur != u {
		return false
	}
	userLimit := determineSpeedLimit(int(u.SpeedLimit.Load()), int(u.DynamicSpeedLimit.Load()))
	return determineSpeedLimit(l.SpeedLimit, userLimit) > 0
}

func (l *Limiter) speedBucket(taguuid string) *ratelimit.Bucket {
	v, ok := l.UserLimitInfo.Load(taguuid)
	if !ok {
		return nil
	}
	u := v.(*UserLimitInfo)
	dynamic := int(u.DynamicSpeedLimit.Load())
	if exp := u.ExpireTime.Load(); exp != 0 && exp < time.Now().Unix() {
		// An atomic CAS of ExpireTime alone is insufficient: a renewal can
		// arrive between that CAS and clearing DynamicSpeedLimit. Recheck both
		// fields while serialized with the updater before expiring anything.
		u.dynamicMu.Lock()
		dynamic = int(u.DynamicSpeedLimit.Load())
		if exp := u.ExpireTime.Load(); exp != 0 && exp < time.Now().Unix() {
			u.ExpireTime.Store(0)
			u.DynamicSpeedLimit.Store(0)
			l.SpeedLimiter.Delete(taguuid)
			dynamic = 0
		}
		u.dynamicMu.Unlock()
	}
	userLimit := determineSpeedLimit(int(u.SpeedLimit.Load()), dynamic)
	limit := int64(determineSpeedLimit(l.SpeedLimit, userLimit)) * 1000000 / 8
	if limit <= 0 {
		return nil
	}
	// Cache the rate alongside the bucket. A concurrent update can invalidate
	// the cache before an old lookup publishes its bucket; checking the rate
	// on every lookup prevents that stale entry from sticking indefinitely.
	for {
		if v, ok := l.SpeedLimiter.Load(taguuid); ok {
			old := v.(*speedBucket)
			if old.rate == limit {
				return old.bucket
			}
			next := &speedBucket{rate: limit, bucket: newSpeedBucket(limit)}
			if l.SpeedLimiter.CompareAndSwap(taguuid, old, next) {
				if !l.speedBucketValid(taguuid, u) {
					l.SpeedLimiter.CompareAndDelete(taguuid, next)
					return nil
				}
				return next.bucket
			}
		} else {
			next := &speedBucket{rate: limit, bucket: newSpeedBucket(limit)}
			if actual, loaded := l.SpeedLimiter.LoadOrStore(taguuid, next); !loaded {
				if !l.speedBucketValid(taguuid, u) {
					l.SpeedLimiter.CompareAndDelete(taguuid, next)
					return nil
				}
				return next.bucket
			} else if actual.(*speedBucket).rate == limit {
				return actual.(*speedBucket).bucket
			}
		}
	}
}

type graceKey struct {
	uid int
	ip  string
}

// SetOnlineDeviceGrace includes addresses tracked by a core itself, so active
// long-lived connections keep their returning-device slot across report cycles.
func (l *Limiter) SetOnlineDeviceGrace(devices []panel.OnlineUser) {
	l.deviceCycleMu.Lock()
	defer l.deviceCycleMu.Unlock()
	l.setOnlineDeviceGrace(devices)
}

func (l *Limiter) setOnlineDeviceGrace(devices []panel.OnlineUser) {
	next := new(sync.Map)
	counts := make(map[int]int)
	for _, device := range devices {
		key := graceKey{uid: device.UID, ip: strings.TrimPrefix(device.IP, "::ffff:")}
		if _, exists := next.LoadOrStore(key, device.UID); !exists {
			counts[device.UID]++
		}
	}
	l.graceCounts = counts
	l.oldUserOnline.Store(next)
}

// graceList returns the current grace list (never nil).
func (l *Limiter) graceList() *sync.Map {
	if m := l.oldUserOnline.Load(); m != nil {
		return m
	}
	m := new(sync.Map)
	if l.oldUserOnline.CompareAndSwap(nil, m) {
		return m
	}
	return l.oldUserOnline.Load()
}

// GetOnlineDevice rotates the local admission cycle and reports every IP
// observed by the limiter. Admission and rotation share the cycle lock so a
// connection cannot register into a map that the report has detached.
func (l *Limiter) GetOnlineDevice() (*[]panel.OnlineUser, error) {
	l.deviceCycleMu.Lock()
	defer l.deviceCycleMu.Unlock()
	var onlineUser []panel.OnlineUser
	l.UserOnlineIP.Range(func(key, value any) bool {
		l.UserOnlineIP.Delete(key)
		value.(*sync.Map).Range(func(ip, uid any) bool {
			onlineUser = append(onlineUser, panel.OnlineUser{UID: uid.(int), IP: ip.(string)})
			return true
		})
		return true
	})
	// Keep reservations for cores that provide their own online report until
	// the controller replaces this snapshot with those cores' active IPs.
	var admitted []panel.OnlineUser
	l.admittedIPs.Range(func(key, value any) bool {
		if user, ok := l.UserLimitInfo.Load(key); ok {
			for ip := range value.(map[string]struct{}) {
				admitted = append(admitted, panel.OnlineUser{UID: user.(*UserLimitInfo).UID, IP: ip})
			}
		}
		return true
	})
	l.admittedIPs.Clear()
	l.setOnlineDeviceGrace(admitted)
	return &onlineUser, nil
}

type UserIpList struct {
	Uid    int      `json:"Uid"`
	IpList []string `json:"Ips"`
}

// newSpeedBucket builds the token bucket for a limit of bytesPerSecond.
//
// It used to be NewBucketWithQuantum(time.Second, limit, limit): a whole
// second's allowance dropped in at once, spent at line rate, then nothing
// until the next second. A user at their limit got a burst and a ~1 s stall
// every second - video stutters, and TCP reads the stall as loss and backs off
// below the limit. This refills continuously and allows a burst of a tenth of
// a second (at least 64 KiB, so one full-size read never has to wait twice).
func newSpeedBucket(bytesPerSecond int64) *ratelimit.Bucket {
	burst := bytesPerSecond / 10
	if burst < 64*1024 {
		burst = 64 * 1024
	}
	return ratelimit.NewBucketWithRate(float64(bytesPerSecond), burst)
}
