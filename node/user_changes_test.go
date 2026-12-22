package node

import (
	"crypto/sha1"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/format"
	"github.com/PoriyaVali/V2bX/limiter"
	"github.com/vmihailenco/msgpack/v5"
)

// sendUserChanges puts an Irboard that sends changes in front of f's user list.
func sendUserChanges(t *testing.T, f *fakePanel) (whole, changed *int) {
	t.Helper()
	whole, changed = new(int), new(int)
	next := f.srv.Config.Handler
	var mu sync.Mutex
	sent := map[string][]panel.UserInfo{}
	text := func(users []panel.UserInfo) string {
		lines := make([]string, len(users))
		for i, u := range users {
			lines[i] = fmt.Sprintf("%d,%d,%d,%s", u.Id, u.SpeedLimit, u.DeviceLimit, u.Uuid)
		}
		return fmt.Sprintf("%x", sha1.Sum([]byte(strings.Join(lines, "\n"))))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		users, fail := slices.Clone(f.users), f.userFails
		f.mu.Unlock()
		if fail || !strings.HasSuffix(r.URL.Path, "/UniProxy/user") {
			next.ServeHTTP(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		hash := text(users)
		known := strings.Trim(r.Header.Get("If-None-Match"), `"`)
		w.Header().Set("ETag", `"`+hash+`"`)
		if known == hash {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/x-msgpack")
		old, has := sent[known]
		sent[hash] = users
		var body any = panel.UserListBody{Users: users}
		if has && r.Header.Get("X-User-Delta") == "1" {
			set, del := []panel.UserInfo{}, []int{}
			for _, u := range users {
				if !slices.Contains(old, u) {
					set = append(set, u)
				}
			}
			for _, u := range old {
				if !slices.ContainsFunc(users, func(n panel.UserInfo) bool { return n.Id == u.Id }) {
					del = append(del, u.Id)
				}
			}
			body = map[string]any{"base": known, "set": set, "del": del, "hash": hash}
			w.Header().Set("X-User-Delta", "1")
			*changed++
		} else {
			*whole++
		}
		data, _ := msgpack.Marshal(body)
		w.Write(data)
	}))
	t.Cleanup(srv.Close)
	f.srv = srv
	return whole, changed
}

// A long life of a node: users come, go, change, the node reloads, calls to the
// panel and changes to the core fail. Whenever a poll went through, the core
// and the limiter serve exactly who the panel says.
func TestPollsWithUserChangesServeExactlyWhoThePanelSays(t *testing.T) {
	random := rand.New(rand.NewSource(3))
	f := newFakePanel(t, 0, nil)
	whole, changed := sendUserChanges(t, f)
	core := &partialMembershipCore{}
	c := newSyncedController(t, f, core)
	c.LimitConfig.EnableDynamicSpeedLimit = true

	users := map[int]panel.UserInfo{}
	failures := 0
	for round := 0; round < 600; round++ {
		for edits := random.Intn(4); edits > 0; edits-- {
			id := 1 + random.Intn(40)
			u, exists := users[id]
			if !exists || random.Intn(4) == 0 {
				u = panel.UserInfo{Id: id, Uuid: fmt.Sprintf("%d-%d", id, random.Int63())}
			}
			u.SpeedLimit, u.DeviceLimit = random.Intn(3)*10, random.Intn(4)
			if exists && random.Intn(4) == 0 {
				delete(users, id)
			} else {
				users[id] = u
			}
		}
		list := []panel.UserInfo{}
		for _, u := range users {
			list = append(list, u)
		}
		slices.SortFunc(list, func(a, b panel.UserInfo) int { return a.Id - b.Id })
		f.setUsers(list)
		if random.Intn(20) == 0 {
			f.setPort(2000 + round)
		}
		trouble := random.Intn(12)
		f.mu.Lock()
		f.userFails, f.aliveFails = trouble == 0, trouble == 1
		f.mu.Unlock()
		core.mu.Lock()
		core.failAddUser, core.failDelUser = trouble == 2, trouble == 3
		core.mu.Unlock()
		if err := c.nodeInfoMonitor(); err != nil {
			t.Fatal(err)
		}
		core.mu.Lock()
		core.failAddUser, core.failDelUser = false, false
		core.mu.Unlock()
		if trouble == 0 || c.needsReload {
			failures++
			continue
		}

		core.mu.Lock()
		members := len(core.members)
		for _, u := range list {
			if core.members[u.Uuid] != u.Id {
				t.Fatalf("round %d: the core has user %d for the uuid of %d", round, core.members[u.Uuid], u.Id)
			}
		}
		core.mu.Unlock()
		limited := 0
		c.limiter.UserLimitInfo.Range(func(any, any) bool { limited++; return true })
		if members != len(list) || limited != len(list) || int(c.userCount.Load()) != len(list) || len(c.uidToUUID) != len(list) {
			t.Fatalf("round %d: %d users on the panel; %d in the core, %d in the limiter, %d counted, %d resolvable",
				round, len(list), members, limited, c.userCount.Load(), len(c.uidToUUID))
		}
		for _, u := range list {
			v, ok := c.limiter.UserLimitInfo.Load(format.UserTag(c.tag, u.Uuid))
			if !ok {
				t.Fatalf("round %d: user %d is not in the limiter", round, u.Id)
			}
			info := v.(*limiter.UserLimitInfo)
			if info.UID != u.Id || info.SpeedLimit.Load() != int64(u.SpeedLimit) || info.DeviceLimit.Load() != int64(u.DeviceLimit) || c.uidToUUID[u.Id] != u.Uuid {
				t.Fatalf("round %d: user %+v enforced as %d with %d Mbit/s and %d devices", round, u, info.UID, info.SpeedLimit.Load(), info.DeviceLimit.Load())
			}
		}
	}
	t.Logf("%d sets of changes, %d whole lists, %d polls that failed", *changed, *whole, failures)
	if *changed < 300 || *whole > 80 || failures < 50 {
		t.Errorf("%d sets of changes, %d whole lists, %d failed polls: not the life this test is about", *changed, *whole, failures)
	}
}
