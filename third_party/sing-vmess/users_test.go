package vmess

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// echoHandler answers with what it reads, after the user it comes from.
type echoHandler struct{}

func (echoHandler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	user, _ := auth.UserFromContext[int](ctx)
	question := make([]byte, 5)
	io.ReadFull(conn, question)
	fmt.Fprintf(conn, "%s from %d to %s", question, user, destination)
	conn.Close()
}

func (echoHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func testID(i int) string {
	return uuid.NewV5(uuid.Nil, fmt.Sprint("user", i)).String()
}

// userOf is whom the service takes the owner of the ID for, or -1.
func userOf(t testing.TB, service *Service[int], id string, alterID int, options ...ClientOption) (int, error) {
	t.Helper()
	client, err := NewClient(id, "aes-128-gcm", alterID, options...)
	if err != nil {
		t.Fatal(err)
	}
	near, far := net.Pipe()
	defer near.Close()
	served := make(chan error, 1)
	go func() {
		defer far.Close()
		served <- service.NewConnection(context.Background(), far, M.Socksaddr{}, nil)
	}()
	near.SetDeadline(time.Now().Add(5 * time.Second))
	conn := client.DialEarlyConn(near, M.ParseSocksaddrHostPort("example.com", 443))
	var answer []byte
	if _, err = conn.Write([]byte("hello")); err == nil {
		answer, err = io.ReadAll(conn)
	}
	if err := <-served; err != nil {
		return -1, err
	}
	user := -1
	if _, scanErr := fmt.Sscanf(string(answer), "hello from %d to example.com:443", &user); scanErr != nil {
		t.Fatalf("%q, %v", answer, err)
	}
	return user, nil
}

func update(t testing.TB, service *Service[int], users ...int) {
	t.Helper()
	ids := make([]string, len(users))
	for i, user := range users {
		ids[i] = testID(user)
	}
	if err := service.UpdateUsers(users, ids, make([]int, len(users))); err != nil {
		t.Fatal(err)
	}
}

func TestUsersComeAndGo(t *testing.T) {
	service := NewService[int](echoHandler{})
	check := func(user int, there bool) {
		t.Helper()
		found, err := userOf(t, service, testID(user), 0)
		if there && (err != nil || found != user) || !there && err != ErrBadRequest {
			t.Fatalf("%d is taken for %d, %v", user, found, err)
		}
	}
	check(1, false)
	update(t, service, 1, 2, 3)
	for user := 1; user <= 4; user++ {
		check(user, user <= 3)
	}
	kept := service.keys[testID(3)]
	update(t, service, 3, 4)
	for user := 1; user <= 4; user++ {
		check(user, user >= 3)
	}
	if service.keys[kept.id] != kept {
		t.Error("the key of a user who stayed was made again")
	}
	update(t, service, 2, 3)
	for user := 1; user <= 4; user++ {
		check(user, user == 2 || user == 3)
	}
	// The same ID under another name.
	if err := service.UpdateUsers([]int{7}, []string{testID(3)}, []int{0}); err != nil {
		t.Fatal(err)
	}
	if user, err := userOf(t, service, testID(3), 0); user != 7 || err != nil {
		t.Fatal(user, err)
	}
	update(t, service)
	for user := 1; user <= 4; user++ {
		check(user, false)
	}
}

func TestRemovedUsersAreForgotten(t *testing.T) {
	service := NewService[int](echoHandler{})
	users := make([]int, 5000)
	for i := range users {
		users[i] = i
	}
	update(t, service, users...)
	for _, user := range []int{10, 20, 30} {
		if _, err := userOf(t, service, testID(user), 0); err != nil {
			t.Fatal(err)
		}
	}
	sizes := func(users, removed int) {
		t.Helper()
		list := service.users.Load().list
		if len(service.keys) != len(list.accounts) {
			t.Fatalf("%d keys, %d accounts", len(service.keys), len(list.accounts))
		}
		for i, account := range list.accounts {
			if account.removed != (i >= users) || service.keys[account.id] != account.userKey {
				t.Fatalf("account %d of %d is wrong", i, users)
			}
		}
		if got := len(list.accounts) - users; got != removed {
			t.Fatalf("%d removed users are remembered, not %d", got, removed)
		}
	}
	sizes(5000, 0)
	update(t, service, users[100:]...)
	sizes(4900, 100)
	update(t, service, users[1000:]...) // too many, but some still try
	sizes(4000, 3)
	update(t, service, users...)
	sizes(5000, 0)
	for _, key := range service.keys {
		key.seen.Store(clock())
	}
	update(t, service, users[:1000]...) // too many, and all of them still try
	sizes(1000, 0)
}

func TestWhoWasHereIsTriedFirst(t *testing.T) {
	service := NewService[int](echoHandler{})
	users := make([]int, 100)
	for i := range users {
		users[i] = i
	}
	update(t, service, users...)
	list := service.users.Load().list
	list.accounts[20].seen.Store(clock() - recentFor - 5)
	list.accounts[40].seen.Store(clock() - recentFor + 5)
	list.accounts[60].seen.Store(clock() - 5)
	// Whether someone is still a user does not matter: their devices are here.
	update(t, service, append(users[:60:60], users[61:]...)...)
	if user, err := userOf(t, service, testID(80), 0); user != 80 || err != nil {
		t.Fatal(user, err)
	}
	list = service.users.Load().list
	var recent []string
	for _, account := range *list.recent.Load() {
		recent = append(recent, account.id)
	}
	if want := []string{testID(80), testID(60), testID(40)}; fmt.Sprint(recent) != fmt.Sprint(want) {
		t.Fatalf("recent users are %v, not %v", recent, want)
	}
	if _, err := userOf(t, service, testID(60), 0); err != ErrBadRequest {
		t.Fatal(err)
	}
}

// With NTP enabled, the clock of the service is right when that of the machine
// is not.
func TestTimeOfTheService(t *testing.T) {
	const offset = time.Hour
	right := func() time.Time { return time.Now().Add(offset) }
	service := NewService[int](echoHandler{}, ServiceWithTimeFunc(right))
	update(t, service, 1)
	if user, err := userOf(t, service, testID(1), 0, ClientWithTimeFunc(right)); user != 1 || err != nil {
		t.Fatal(user, err)
	}
	if _, err := userOf(t, service, testID(1), 0); !errors.Is(err, ErrBadTimestamp) {
		t.Fatal(err)
	}
}

func TestLegacyUsers(t *testing.T) {
	service := NewService[int](echoHandler{})
	if err := service.UpdateUsers([]int{1, 2, 3}, []string{testID(1), testID(2), testID(3)}, []int{0, 1, 4}); err != nil {
		t.Fatal(err)
	}
	for user := 1; user <= 3; user++ {
		if found, err := userOf(t, service, testID(user), 0); found != user || err != nil {
			t.Fatal(user, found, err)
		}
		if found, err := userOf(t, service, testID(user), 1); (found == user) != (user > 1) {
			t.Fatal(user, found, err)
		}
	}
	service.generateLegacyKeys()
	if found, err := userOf(t, service, testID(3), 1); found != 3 || err != nil {
		t.Fatal(found, err)
	}
}

func BenchmarkUpdateUsers(b *testing.B) {
	users := make([]int, 20000)
	ids := make([]string, len(users))
	for i := range users {
		users[i], ids[i] = i, testID(i)
	}
	service := NewService[int](echoHandler{})
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		// Everyone, then all but one.
		n := len(users) - i%2
		if err := service.UpdateUsers(users[:n], ids[:n], make([]int, n)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFind(b *testing.B) {
	for _, count := range []int{1, 2000, 20000} {
		service := NewService[int](echoHandler{})
		users := make([]int, count)
		for i := range users {
			users[i] = i
		}
		update(b, service, users...)
		list := service.users.Load().list
		for _, c := range []struct {
			name string
			user int
		}{{"known", count / 2}, {"unknown", count}} {
			b.Run(fmt.Sprint(c.name, "-of-", count), func(b *testing.B) {
				b.ReportAllocs()
				key, _ := newUserKey(testID(c.user))
				authID, data := buf.NewSize(16), make([]byte, 16)
				AuthID(key.command, time.Now(), authID)
				list.find(authID.Bytes(), data)
				list.recentDue.Store(0)
				for i := 0; i < b.N; i++ {
					list.find(authID.Bytes(), data)
				}
			})
		}
	}
}
