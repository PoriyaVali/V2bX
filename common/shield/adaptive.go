package shield

import "time"

// The automatic part: the shield watches its own counters and the machine,
// and tightens itself while an attack lasts.
//
//   - normal: the configured limits.
//   - defend: entered when many addresses get banned at once or new
//     connections jump far above their usual rate. Limits a third as loose,
//     bans six times as long. Left after five quiet minutes.
//   - lockdown (on top of either): the machine is running out of something
//     an attack can exhaust - file descriptors, the connection tracking
//     table, memory. New connections are taken only from addresses users
//     signed in from; everyone already connected keeps going. Lifted after
//     two minutes back under the lower marks. This is what keeps a flood
//     from leaving the server unreachable until someone restarts it.

type sample struct {
	at                     time.Time
	newConns, flood, drops uint64 // counters: untrusted NEW, rate trips, banned drops
	newBans                int    // addresses banned since the last sample
	pressure               pressure
}

// pressure is how close the machine is to running out, 0..1 each.
type pressure struct {
	files, conntrack float64
	memoryLow        bool
	goroutines       int
	cpuBusy          float64
}

func (p pressure) high() bool {
	return p.files >= 0.85 || p.conntrack >= 0.85 || p.memoryLow || p.goroutines >= 400000
}

func (p pressure) calm() bool {
	return p.files < 0.65 && p.conntrack < 0.65 && !p.memoryLow && p.goroutines < 250000
}

type adaptive struct {
	last          *sample
	baseline      float64 // usual untrusted new connections per second
	defend        bool
	lockdown      bool
	quietSince    time.Time
	calmSince     time.Time
	recentBans    []timedCount
	defendReason  string
	lockdownCause string
}

type timedCount struct {
	at time.Time
	n  int
}

const (
	defendBansPerMinute = 20
	defendQuiet         = 5 * time.Minute
	lockdownCalm        = 2 * time.Minute
	baselineFloor       = 5.0
)

// observe takes a sample and says whether the mode changed.
func (a *adaptive) observe(s sample) bool {
	if a.baseline == 0 {
		a.baseline = baselineFloor
	}
	changed := false
	a.recentBans = append(a.recentBans, timedCount{s.at, s.newBans})
	bansPerMinute := 0
	kept := a.recentBans[:0]
	for _, c := range a.recentBans {
		if s.at.Sub(c.at) < time.Minute {
			kept = append(kept, c)
			bansPerMinute += c.n
		}
	}
	a.recentBans = kept

	newRate, dropRate := 0.0, 0.0
	if a.last != nil {
		if dt := s.at.Sub(a.last.at).Seconds(); dt > 0 {
			newRate = float64(s.newConns-min(s.newConns, a.last.newConns)) / dt
			dropRate = float64(s.drops-min(s.drops, a.last.drops)) / dt
		}
	}
	first := a.last == nil
	a.last = &s
	if first {
		return false
	}

	attack := ""
	switch {
	case bansPerMinute >= defendBansPerMinute:
		attack = "many addresses banned at once"
	case newRate >= max(8*a.baseline, 300):
		attack = "new connections far above normal"
	case dropRate >= 2000:
		attack = "banned addresses still flooding"
	}
	if attack != "" {
		a.quietSince = time.Time{}
		if !a.defend {
			a.defend, a.defendReason, changed = true, attack, true
		}
	} else {
		if !a.defend {
			// Learn the usual rate only while nothing is going on.
			a.baseline = max(baselineFloor, 0.95*a.baseline+0.05*newRate)
		}
		quiet := bansPerMinute < defendBansPerMinute/4 && newRate < 4*a.baseline && dropRate < 500
		if a.defend && quiet {
			if a.quietSince.IsZero() {
				a.quietSince = s.at
			} else if s.at.Sub(a.quietSince) >= defendQuiet {
				a.defend, a.defendReason, a.quietSince, changed = false, "", time.Time{}, true
			}
		} else if !quiet {
			a.quietSince = time.Time{}
		}
	}

	// A busy CPU alone can be honest traffic; under attack it is not.
	cause := lockdownCauseOf(s.pressure, a.defend)
	if cause != "" {
		a.calmSince = time.Time{}
		if !a.lockdown {
			a.lockdown, a.lockdownCause, changed = true, cause, true
		}
	} else if a.lockdown {
		if s.pressure.calm() && !(a.defend && s.pressure.cpuBusy >= 0.9) {
			if a.calmSince.IsZero() {
				a.calmSince = s.at
			} else if s.at.Sub(a.calmSince) >= lockdownCalm {
				a.lockdown, a.lockdownCause, a.calmSince, changed = false, "", time.Time{}, true
			}
		} else {
			a.calmSince = time.Time{}
		}
	}
	return changed
}

func lockdownCauseOf(p pressure, defending bool) string {
	switch {
	case p.files >= 0.85:
		return "file descriptors nearly exhausted"
	case p.conntrack >= 0.85:
		return "connection tracking table nearly full"
	case p.memoryLow:
		return "memory nearly exhausted"
	case p.goroutines >= 400000:
		return "too many open connections"
	case defending && p.cpuBusy >= 0.97:
		return "CPU saturated during an attack"
	}
	return ""
}
