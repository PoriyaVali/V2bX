package shield

import (
	"hash/fnv"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Trust is learned, not configured: an address a user just signed in from
// (any core reports it through the limiter) skips the limits, so the shield
// can be strict with everyone else without ever cutting off a subscriber.
//
// An address several different users sign in from is a relay, a mobile
// carrier's NAT or an office: banning it would cut all of them at once, so
// it stays trusted for a day and survives restarts.

const (
	sharedUsers   = 3
	sharedTrust   = 24 * time.Hour
	knownFor      = 7 * 24 * time.Hour
	retrustEvery  = 5 * time.Minute
	reknownEvery  = 24 * time.Hour
	trustQueueCap = 8192
)

type trustEntry struct {
	mu        sync.Mutex
	users     [sharedUsers]uint64
	nUsers    int
	shared    bool
	lastSeen  atomic.Int64 // unix seconds
	flushedAt int64        // last time sent to the kernel as trusted
	knownAt   int64        // last time sent as known
	queued    bool         // waiting in the queue: a busy address is sent once
}

func userHash(user string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(user))
	return h.Sum64()
}

// note records a sign-in and says whether the kernel needs telling.
func (e *trustEntry) note(user uint64, now int64) bool {
	e.lastSeen.Store(now)
	e.mu.Lock()
	defer e.mu.Unlock()
	becameShared := false
	if !e.shared && user != 0 {
		seen := false
		for i := 0; i < e.nUsers; i++ {
			if e.users[i] == user {
				seen = true
				break
			}
		}
		if !seen {
			e.users[e.nUsers] = user
			e.nUsers++
			if e.nUsers == sharedUsers {
				e.shared, becameShared = true, true
			}
		}
	}
	due := becameShared || now-e.flushedAt >= int64(retrustEvery/time.Second) || now-e.knownAt >= int64(reknownEvery/time.Second)
	if !due || e.queued {
		return false
	}
	e.queued = true
	return true
}

// parseIP takes what the cores hand the limiter: "1.2.3.4", "::ffff:1.2.3.4",
// "[2001:db8::1]:443" or "1.2.3.4:5678".
func parseIP(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), true
	}
	return netip.Addr{}, false
}

// public: only addresses from the internet are worth tracking; private
// networks are always allowed.
func public(a netip.Addr) bool {
	return a.IsValid() && !a.IsLoopback() && !a.IsPrivate() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && !cgnat.Contains(a)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// alwaysAllowed are the networks no packet from the internet carries.
var alwaysAllowed = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}
