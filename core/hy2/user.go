package hy2

import (
	"fmt"
	"net"
	"sync"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/counter"
	"github.com/PoriyaVali/V2bX/common/format"
	"github.com/PoriyaVali/V2bX/common/localip"
	vCore "github.com/PoriyaVali/V2bX/core"
	"github.com/PoriyaVali/V2bX/limiter"
	"github.com/apernet/hysteria/core/v2/server"
	"go.uber.org/zap"
)

var _ server.Authenticator = &V2bX{}

// V2bX authenticates the users of one node.
type V2bX struct {
	tag      string
	logger   *zap.Logger
	usersMap map[string]int // uuid -> panel UID
	mutex    sync.RWMutex
}

func (v *V2bX) Authenticate(addr net.Addr, auth string, tx uint64) (ok bool, id string) {
	if v.uid(auth) == 0 {
		return false, ""
	}
	if v.tag != "" {
		limiterinfo, err := limiter.GetLimiter(v.tag)
		if err != nil {
			if v.logger != nil {
				v.logger.Warn("Get limiter error", zap.String("tag", v.tag), zap.Error(err))
			}
		} else {
			ip := extractIPFromAddr(addr)
			isTCP := addr != nil && addr.Network() == "tcp"
			_, reject := limiterinfo.CheckLimit(format.UserTag(v.tag, auth), ip, isTCP, !localip.IsNodeOwned(ip))
			if reject {
				return false, ""
			}
		}
	}
	return true, auth
}

// uid returns the user's panel id, or 0 for someone not on the node.
func (v *V2bX) uid(uuid string) int {
	if v == nil {
		return 0
	}
	v.mutex.RLock()
	defer v.mutex.RUnlock()
	return v.usersMap[uuid]
}

func (h *Hysteria2) AddUsers(p *vCore.AddUsersParams) (added int, err error) {
	n := h.node(p.Tag)
	if n == nil {
		return 0, fmt.Errorf("hysteria2: node %s not found", p.Tag)
	}
	n.Auth.mutex.Lock()
	for _, u := range p.Users {
		n.Auth.usersMap[u.Uuid] = u.Id
	}
	n.Auth.mutex.Unlock()
	return len(p.Users), nil
}

func (h *Hysteria2) DelUsers(users []panel.UserInfo, tag string, _ *panel.NodeInfo) error {
	n := h.node(tag)
	if n == nil {
		return fmt.Errorf("hysteria2: node %s not found", tag)
	}
	hook := n.TrafficLogger.(*HookServer)
	uids := make([]int, len(users))
	n.Auth.mutex.Lock()
	for i, u := range users {
		uids[i] = n.Auth.usersMap[u.Uuid]
		delete(n.Auth.usersMap, u.Uuid)
	}
	n.Auth.mutex.Unlock()
	// After the user set, so a report racing this cannot recreate the entry.
	// What the user ran up since the last report is kept for the next one:
	// deleting the counter lost up to a whole report interval of traffic.
	for i, u := range users {
		if v, ok := hook.Counter.Load(tag); ok {
			if s, ok := v.(*counter.TrafficCounter).Counters.LoadAndDelete(u.Uuid); ok {
				hook.departed.Keep(uids[i], s.(*counter.TrafficStorage))
			}
		}
	}
	return nil
}

func (h *Hysteria2) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	n := h.node(tag)
	if n == nil {
		// Between a reload's DelNode and AddNode. The ledger is kept, so the
		// traffic goes out in the next report.
		return nil, nil
	}
	hook := n.TrafficLogger.(*HookServer)
	return drainHookTraffic(hook, tag, n.Auth, reset, true), nil
}

func drainHookTraffic(hook *HookServer, tag string, auth *V2bX, reset, respectMin bool) []panel.UserTraffic {
	var trafficSlice []panel.UserTraffic
	// One who was removed and added back, or whose uuid is changing, is
	// reported once: the report to the panel holds one entry a user.
	index := make(map[int]int)
	add := func(uid int, up, down int64) {
		if i, ok := index[uid]; ok {
			trafficSlice[i].Upload += up
			trafficSlice[i].Download += down
			return
		}
		index[uid] = len(trafficSlice)
		trafficSlice = append(trafficSlice, panel.UserTraffic{UID: uid, Upload: up, Download: down})
	}
	// Removed users, whatever the node's reporting threshold: they will not
	// add to what they ran up.
	for _, d := range hook.departed.Take(reset) {
		add(d.UID, d.Upload, d.Download)
	}
	v, ok := hook.Counter.Load(tag)
	if !ok {
		return trafficSlice
	}
	var min int64
	if respectMin {
		min = hook.reportMin.Load()
	}
	v.(*counter.TrafficCounter).Counters.Range(func(key, value interface{}) bool {
		uuid := key.(string)
		traffic := value.(*counter.TrafficStorage)
		if traffic.UpCounter.Load()+traffic.DownCounter.Load() <= min {
			return true
		}
		uid := auth.uid(uuid)
		if uid == 0 {
			// Not (or not yet) on this node: right after a reload the users
			// are added a moment after the node. Leave the bytes for the next
			// report - resetting first, as this used to, lost them.
			return true
		}
		up, down := traffic.UpCounter.Load(), traffic.DownCounter.Load()
		if reset {
			// Swap, not Store(0): bytes counted between the Load above and a
			// plain reset were wiped without ever being reported.
			up = traffic.UpCounter.Swap(0)
			down = traffic.DownCounter.Swap(0)
		}
		add(uid, up, down)
		return true
	})
	return trafficSlice
}
