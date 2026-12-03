package shield

import (
	"encoding/json"
	"net/netip"
	"time"
)

// Repeat offenders. The kernel bans an address for the base time; reviewing
// the ban set, the shield sees each new ban and lengthens it four-fold for
// every earlier ban in the past day: 10 min, 40 min, 2 h 40, then the
// ceiling (24 h by default).

type element struct {
	addr    netip.Addr
	timeout int // seconds, 0 = none
	expires int // seconds left, 0 = unknown
}

// parseSet reads `nft -j list set`.
func parseSet(data []byte) ([]element, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []element
	for _, obj := range doc.Nftables {
		raw, ok := obj["set"]
		if !ok {
			continue
		}
		var set struct {
			Elem []json.RawMessage `json:"elem"`
		}
		if err := json.Unmarshal(raw, &set); err != nil {
			return nil, err
		}
		for _, e := range set.Elem {
			var plain string
			if json.Unmarshal(e, &plain) == nil {
				if a, err := netip.ParseAddr(plain); err == nil {
					out = append(out, element{addr: a})
				}
				continue
			}
			var timed struct {
				Elem struct {
					Val     string `json:"val"`
					Timeout int    `json:"timeout"`
					Expires int    `json:"expires"`
				} `json:"elem"`
			}
			if json.Unmarshal(e, &timed) == nil {
				if a, err := netip.ParseAddr(timed.Elem.Val); err == nil {
					out = append(out, element{addr: a, timeout: timed.Elem.Timeout, expires: timed.Elem.Expires})
				}
			}
		}
	}
	return out, nil
}

type offense struct {
	Count int       `json:"count"`
	Last  time.Time `json:"last"`
}

type banBook struct {
	offenses map[netip.Addr]*offense
	active   map[netip.Addr]time.Time // banned until
}

func newBanBook() *banBook {
	return &banBook{offenses: map[netip.Addr]*offense{}, active: map[netip.Addr]time.Time{}}
}

const offenseMemory = 24 * time.Hour

func banSeconds(base, ceiling, count int) int {
	s := base
	for i := 1; i < count && s < ceiling; i++ {
		s *= 4
	}
	return min(s, ceiling)
}

// review compares the kernel's ban set with what was seen before. It
// returns the addresses whose ban is to be lengthened (by their new
// length), the addresses to unban because a user signed in from them, and
// how many bans are new.
func (b *banBook) review(now time.Time, set []element, base, ceiling int, trusted func(netip.Addr) bool) (raise map[int][]netip.Addr, unban []netip.Addr, newBans int) {
	raise = map[int][]netip.Addr{}
	present := make(map[netip.Addr]bool, len(set))
	for _, e := range set {
		present[e.addr] = true
		if trusted(e.addr) {
			unban = append(unban, e.addr)
			delete(b.active, e.addr)
			continue
		}
		if until, ok := b.active[e.addr]; ok && now.Before(until) {
			continue
		}
		newBans++
		o := b.offenses[e.addr]
		if o == nil || now.Sub(o.Last) > offenseMemory {
			o = &offense{}
			b.offenses[e.addr] = o
		}
		o.Count++
		o.Last = now
		want := banSeconds(base, ceiling, o.Count)
		// Known for as long as the kernel keeps it: a ban made longer than
		// want (in defend mode, or restored) is not new again when want ends.
		b.active[e.addr] = now.Add(time.Duration(max(want, e.expires)) * time.Second)
		if want > e.timeout+5 {
			raise[want] = append(raise[want], e.addr)
		}
	}
	for a := range b.active {
		if !present[a] {
			delete(b.active, a)
		}
	}
	for a, o := range b.offenses {
		if now.Sub(o.Last) > offenseMemory {
			delete(b.offenses, a)
		}
	}
	return raise, unban, newBans
}
