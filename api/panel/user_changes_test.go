package panel

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/PoriyaVali/V2bX/conf"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/vmihailenco/msgpack/v5"
)

// What Irboard itself (App\Node\UserList) sent for a list of five users, and
// after user 7 got another speed limit, 10 was banned, 300 got a new uuid, 9
// joined and the device limit of 3 went from "not set" to 0.
const (
	irboardEtag  = "871ed1cdaa20fd91f6f7c7465abee25333dc63fe"
	irboardWhole = "81a575736572739582a2696403a475756964a6757569642d3383a2696407a475756964a6757569642d37ab73706565645f6c696d697432" +
		"83a269640aa475756964a7757569642d3130ac6465766963655f6c696d69740384a26964cd012ca475756964a8757569642d333030ab73" +
		"706565645f6c696d697400ac6465766963655f6c696d69740284a26964ce00011170a475756964aa757569642d3730303030ab73706565" +
		"645f6c696d697464ac6465766963655f6c696d697401"
	irboardNext    = "9d222caf033bb0693b1c900df4ad4f301da863de"
	irboardChanges = "84a462617365d92838373165643163646161323066643931663666376337343635616265653235333333646336336665a37365749483a2" +
		"696403a475756964a6757569642d33ac6465766963655f6c696d69740083a2696407a475756964a6757569642d37ab73706565645f6c69" +
		"6d69745083a2696409a475756964a6757569642d39ac6465766963655f6c696d69740584a26964cd012ca475756964ac757569642d3330" +
		"302d6e6577ab73706565645f6c696d697400ac6465766963655f6c696d697402a364656c910aa468617368d92835643439386663313064" +
		"333936623339383833613565336364303163313962323532643835336166"
)

// userPanel answers GET /user with what its handler says and keeps the requests.
type userPanel struct {
	answer   func(w http.ResponseWriter, r *http.Request)
	requests []*http.Request
}

func newUserPanel(t *testing.T, answer func(w http.ResponseWriter, r *http.Request)) (*userPanel, *Client) {
	t.Helper()
	p := &userPanel{answer: answer}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.requests = append(p.requests, r)
		p.answer(w, r)
	}))
	t.Cleanup(srv.Close)
	c, err := New(&conf.ApiConfig{APIHost: srv.URL, NodeType: "vless", NodeID: 1, Key: "k", Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	return p, c
}

func sendUsers(w http.ResponseWriter, etag string, changes bool, body []byte) {
	w.Header().Set("Content-Type", "application/x-msgpack")
	w.Header().Set("ETag", `"`+etag+`"`)
	if changes {
		w.Header().Set("X-User-Delta", "1")
	}
	w.Write(body)
}

func TestUserChangesAsIrboardSendsThem(t *testing.T) {
	_, c := newUserPanel(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == "" {
			body, _ := hex.DecodeString(irboardWhole)
			sendUsers(w, irboardEtag, false, body)
			return
		}
		if r.Header.Get("If-None-Match") != `"`+irboardEtag+`"` || r.Header.Get("X-User-Delta") != "1" || r.Header.Get("X-Response-Format") != "msgpack" {
			t.Errorf("headers = %v", r.Header)
		}
		body, _ := hex.DecodeString(irboardChanges)
		sendUsers(w, irboardNext, true, body)
	})
	first, err := c.GetUserUpdate()
	if err != nil {
		t.Fatal(err)
	}
	before := []UserInfo{{Id: 3, Uuid: "uuid-3"}, {Id: 7, Uuid: "uuid-7", SpeedLimit: 50}, {Id: 10, Uuid: "uuid-10", DeviceLimit: 3},
		{Id: 300, Uuid: "uuid-300", DeviceLimit: 2}, {Id: 70000, Uuid: "uuid-70000", SpeedLimit: 100, DeviceLimit: 1}}
	if !slices.Equal(first.Users, before) || first.From != nil || first.Added != nil || first.Removed != nil || first.Limits != nil {
		t.Fatalf("whole list = %+v", first)
	}
	next, err := c.GetUserUpdate()
	if err != nil {
		t.Fatal(err)
	}
	want := []UserInfo{{Id: 3, Uuid: "uuid-3"}, {Id: 7, Uuid: "uuid-7", SpeedLimit: 80}, {Id: 9, Uuid: "uuid-9", DeviceLimit: 5},
		{Id: 300, Uuid: "uuid-300-new", DeviceLimit: 2}, {Id: 70000, Uuid: "uuid-70000", SpeedLimit: 100, DeviceLimit: 1}}
	if !slices.Equal(next.Users, want) {
		t.Errorf("users = %+v, want %+v", next.Users, want)
	}
	if &next.From[0] != &first.Users[0] || !slices.Equal(first.Users, before) {
		t.Error("the changes do not lead away from the list of the update before, or changed it")
	}
	if !slices.Equal(next.Removed, []UserInfo{before[2], before[3]}) || !slices.Equal(next.Added, []UserInfo{want[2], want[3]}) || !slices.Equal(next.Limits, want[1:2]) {
		t.Errorf("removed %+v, added %+v, limits %+v", next.Removed, next.Added, next.Limits)
	}
	if c.userEtag != `"`+irboardNext+`"` {
		t.Errorf("etag = %s", c.userEtag)
	}
}

// deltaPanel holds a list and answers as Irboard does, from the lists it had.
type deltaPanel struct {
	users map[int]UserInfo
	lists []map[int]UserInfo // by version; the ETag is the version padded to 40 digits
	whole int
	delta int
}

func (p *deltaPanel) etag(version int) string { return fmt.Sprintf("%040d", version) }

func (p *deltaPanel) list() []UserInfo {
	users := make([]UserInfo, 0, len(p.users))
	for _, u := range p.users {
		users = append(users, u)
	}
	slices.SortFunc(users, func(a, b UserInfo) int { return a.Id - b.Id })
	return users
}

func (p *deltaPanel) commit() {
	list := make(map[int]UserInfo, len(p.users))
	for id, u := range p.users {
		list[id] = u
	}
	p.lists = append(p.lists, list)
}

func (p *deltaPanel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := p.etag(len(p.lists) - 1)
	known := strings.Trim(r.Header.Get("If-None-Match"), `"`)
	if known == now {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	for version := range p.lists {
		if known != p.etag(version) || r.Header.Get("X-User-Delta") != "1" {
			continue
		}
		changes := map[string]any{"base": known, "hash": userListHash(p.list()), "set": []UserInfo{}, "del": []int{}}
		for id, u := range p.users {
			if p.lists[version][id] != u {
				changes["set"] = append(changes["set"].([]UserInfo), u)
			}
		}
		for id := range p.lists[version] {
			if _, still := p.users[id]; !still {
				changes["del"] = append(changes["del"].([]int), id)
			}
		}
		// One that came and went since the client asked last.
		changes["del"] = append(changes["del"].([]int), 1<<40)
		body, _ := msgpack.Marshal(changes)
		p.delta++
		sendUsers(w, now, true, body)
		return
	}
	body, _ := msgpack.Marshal(UserListBody{Users: p.list()})
	p.whole++
	sendUsers(w, now, false, body)
}

func TestUserChangesKeepTheListEqualToThePanels(t *testing.T) {
	random := rand.New(rand.NewSource(7))
	p := &deltaPanel{users: map[int]UserInfo{}}
	_, c := newUserPanel(t, p.ServeHTTP)
	served := map[string]UserInfo{} // what a core would hold, by credential
	newUser := func(id int) UserInfo {
		return UserInfo{Id: id, Uuid: fmt.Sprintf("uuid-%d-%d", id, random.Int63()), SpeedLimit: random.Intn(3) * 10, DeviceLimit: random.Intn(3)}
	}
	for round := 0; round < 400; round++ {
		for edits := random.Intn(5); edits > 0; edits-- {
			id := 1 + random.Intn(60)
			u, exists := p.users[id]
			switch random.Intn(5) {
			case 0:
				delete(p.users, id)
			case 1:
				if exists {
					u.SpeedLimit = random.Intn(3) * 10
					p.users[id] = u
				}
			default:
				p.users[id] = newUser(id)
			}
		}
		if round%50 == 49 {
			clear(p.users)
		}
		p.commit()
		if random.Intn(3) == 0 {
			continue // the node polls less often than the panel changes
		}
		update, err := c.GetUserUpdate()
		if errors.Is(err, ErrUserListNotModified) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(update.Users, p.list()) {
			t.Fatalf("round %d: users = %+v, the panel has %+v", round, update.Users, p.list())
		}
		if update.From == nil {
			clear(served)
			update.Added = update.Users
		}
		for _, u := range update.Removed {
			if _, on := served[u.Uuid]; !on {
				t.Fatalf("round %d: %+v removed, but was not on the node", round, u)
			}
			delete(served, u.Uuid)
		}
		for _, u := range update.Added {
			if _, on := served[u.Uuid]; on {
				t.Fatalf("round %d: %+v added twice", round, u)
			}
			served[u.Uuid] = u
		}
		for _, u := range update.Limits {
			if old, on := served[u.Uuid]; !on || old == u {
				t.Fatalf("round %d: limits of %+v, the node had %+v", round, u, old)
			}
			served[u.Uuid] = u
		}
		if len(served) != len(p.users) {
			t.Fatalf("round %d: %d users served, the panel has %d", round, len(served), len(p.users))
		}
		for _, u := range p.users {
			if served[u.Uuid] != u {
				t.Fatalf("round %d: serving %+v, the panel has %+v", round, served[u.Uuid], u)
			}
		}
	}
	if p.whole != 1 || p.delta < 200 {
		t.Errorf("%d whole lists and %d sets of changes, want one whole list", p.whole, p.delta)
	}
}

func TestChangesThatDoNotFitAreReplacedByTheWholeList(t *testing.T) {
	users := []UserInfo{{Id: 1, Uuid: "u1"}, {Id: 2, Uuid: "u2", SpeedLimit: 5}}
	after := []UserInfo{{Id: 2, Uuid: "u2", SpeedLimit: 5}, {Id: 3, Uuid: "u3"}}
	good := func() map[string]any {
		return map[string]any{"base": "first", "set": after[1:], "del": []int{1}, "hash": userListHash(after)}
	}
	encode := func(edit func(map[string]any)) []byte {
		changes := good()
		edit(changes)
		body, _ := msgpack.Marshal(changes)
		return body
	}
	complete := encode(func(map[string]any) {})
	for name, body := range map[string][]byte{
		"another base":   encode(func(c map[string]any) { c["base"] = "other" }),
		"another hash":   encode(func(c map[string]any) { c["hash"] = userListHash(users) }),
		"a missing user": encode(func(c map[string]any) { c["set"] = []UserInfo{} }),
		"a user twice":   encode(func(c map[string]any) { c["set"] = []UserInfo{after[1], after[1]} }),
		"no uuid":        encode(func(c map[string]any) { c["set"] = []UserInfo{{Id: 3}} }),
		"wrong types":    encode(func(c map[string]any) { c["del"] = "1" }),
		"cut off":        complete[:len(complete)-10],
		"nothing":        nil,
		"nil":            {0xc0},
	} {
		t.Run(name, func(t *testing.T) {
			p, c := newUserPanel(t, nil)
			first := true
			p.answer = func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Header.Get("If-None-Match") != "":
					sendUsers(w, "second", true, body)
				case first:
					first = false
					b, _ := msgpack.Marshal(UserListBody{Users: users})
					sendUsers(w, "first", false, b)
				default:
					b, _ := msgpack.Marshal(UserListBody{Users: after})
					sendUsers(w, "second", false, b)
				}
			}
			if _, err := c.GetUserUpdate(); err != nil {
				t.Fatal(err)
			}
			update, err := c.GetUserUpdate()
			if err != nil || !slices.Equal(update.Users, after) || update.From != nil {
				t.Fatalf("update = %+v, %v; want the whole list", update, err)
			}
			if len(p.requests) != 3 || p.requests[2].Header.Get("X-User-Delta") != "" {
				t.Errorf("%d requests, want a third one for the whole list", len(p.requests))
			}
			if c.userEtag != `"second"` {
				t.Errorf("etag = %s", c.userEtag)
			}
		})
	}
	t.Run("they do fit", func(t *testing.T) {
		p, c := newUserPanel(t, func(w http.ResponseWriter, r *http.Request) { sendUsers(w, "second", true, complete) })
		c.userEtag, c.users = `W/"first"`, users
		update, err := c.GetUserUpdate()
		if err != nil || !slices.Equal(update.Users, after) || len(p.requests) != 1 {
			t.Fatalf("update = %+v, %v after %d requests", update, err, len(p.requests))
		}
	})
}

// A panel from before the changes ignores the header.
// Two accounts with one UUID, as a panel's database can hold after an import:
// the Xray and Mihomo cores refused the whole list for it.
func TestAUUIDOfTwoAccountsIsListedOnce(t *testing.T) {
	hook := test.NewGlobal()
	defer hook.Reset()
	users := []UserInfo{{Id: 3, Uuid: "a"}, {Id: 7, Uuid: "b", SpeedLimit: 50}, {Id: 9, Uuid: "a", SpeedLimit: 10}, {Id: 12, Uuid: "c"}, {Id: 14, Uuid: "b"}}
	version := 0
	for _, msgpackAnswer := range []bool{true, false} {
		_, c := newUserPanel(t, func(w http.ResponseWriter, _ *http.Request) {
			version++
			if msgpackAnswer {
				body, _ := msgpack.Marshal(UserListBody{Users: users})
				sendUsers(w, fmt.Sprintf("%040d", version), false, body)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(UserListBody{Users: users})
		})
		hook.Reset()
		for range 3 {
			got, err := c.GetUserList()
			if err != nil {
				t.Fatal(err)
			}
			if want := []UserInfo{users[0], users[1], users[3]}; !slices.Equal(got, want) {
				t.Fatalf("users %v, want %v", got, want)
			}
		}
		if entries := hook.AllEntries(); len(entries) != 1 || !strings.Contains(entries[0].Message, "9 (as 3), 14 (as 7)") {
			t.Errorf("logged %d times, want once with both accounts: %v", len(entries), entries)
		}
		// Put right in the panel, and wrong again: worth another line.
		all := users
		users = users[:2]
		if got, err := c.GetUserList(); err != nil || len(got) != 2 {
			t.Fatalf("users %v, %v", got, err)
		}
		users = all
		if _, err := c.GetUserList(); err != nil {
			t.Fatal(err)
		}
		if entries := hook.AllEntries(); len(entries) != 2 {
			t.Errorf("logged %d times after the accounts were put right and wrong again, want 2", len(entries))
		}
	}
}

func TestAPanelWithoutUserChanges(t *testing.T) {
	etag := "a"
	list := []UserInfo{{Id: 2, Uuid: "u2"}, {Id: 1, Uuid: "u1"}}
	_, c := newUserPanel(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"`+etag+`"`)
		if r.Header.Get("If-None-Match") == `"`+etag+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"users":[{"id":%d,"uuid":%q},{"id":%d,"uuid":%q}]}`, list[0].Id, list[0].Uuid, list[1].Id, list[1].Uuid)
	})
	for _, version := range []string{"a", "b"} {
		etag, list[0].Uuid = version, "u2-"+version
		update, err := c.GetUserUpdate()
		if err != nil || !slices.Equal(update.Users, list) || update.From != nil {
			t.Fatalf("update = %+v, %v", update, err)
		}
		if _, err := c.GetUserUpdate(); !errors.Is(err, ErrUserListNotModified) {
			t.Fatalf("error = %v, want not modified", err)
		}
	}
}

func BenchmarkOneUserChanged(b *testing.B) {
	users := make([]UserInfo, 20000)
	for i := range users {
		users[i] = UserInfo{Id: i + 1, Uuid: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), SpeedLimit: 100, DeviceLimit: 3}
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		u := users[500]
		u.SpeedLimit = 1 + i%2
		update, err := mergeUserChanges(users, []UserInfo{u}, nil)
		if err != nil || userListHash(update.Users) == "" {
			b.Fatal(err)
		}
	}
}
