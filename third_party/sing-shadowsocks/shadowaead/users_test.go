package shadowaead

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/crypto/hkdf"
)

func TestDeriveKeyIsHKDF(t *testing.T) {
	for _, size := range []int{16, 24, 32} {
		key, salt, got, want := make([]byte, size), make([]byte, size), make([]byte, size), make([]byte, size)
		rand.Read(key)
		rand.Read(salt)
		deriveKey(got, key, salt)
		if _, err := io.ReadFull(hkdf.New(sha1.New, key, salt, []byte("ss-subkey")), want); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%d bytes: %x, want %x", size, got, want)
		}
	}
}

func testMethod(t testing.TB, method, password string) *Method {
	t.Helper()
	m, err := New(method, nil, password)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// firstWrite is what a client of m sends when it connects.
func firstWrite(t testing.TB, m *Method) []byte {
	t.Helper()
	var sent bytes.Buffer
	client := m.DialEarlyConn(&writeConn{Writer: &sent}, M.ParseSocksaddr("example.com:443"))
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	return sent.Bytes()
}

func start(t testing.TB, m *Method) []byte {
	return firstWrite(t, m)[:m.keySaltLength+PacketLengthBufferSize+Overhead]
}

type writeConn struct {
	net.Conn
	io.Writer
}

func (c *writeConn) Write(p []byte) (int, error) { return c.Writer.Write(p) }
func (c *writeConn) Upstream() any               { return nil }

func packetOf(t testing.TB, m *Method, content string) []byte {
	t.Helper()
	var sent bytes.Buffer
	client := m.DialPacketConn(&writeConn{Writer: &sent})
	packet := buf.NewSize(512)
	packet.Resize(200, 0)
	packet.WriteString(content)
	if err := client.WritePacket(packet, M.ParseSocksaddr("[2001:db8::1]:53")); err != nil {
		t.Fatal(err)
	}
	return sent.Bytes()
}

// crowd is a list of users whose keys count how often they are tried.
type crowd struct {
	Users
	accounts []*Account
	tries    atomic.Int64
}

func newCrowd(t testing.TB, method string, count int) *crowd {
	c := new(crowd)
	for i := 0; i < count; i++ {
		c.accounts = append(c.accounts, c.account(t, method, fmt.Sprint("password ", i)))
	}
	c.Update(nil, c.accounts)
	return c
}

func (c *crowd) account(t testing.TB, method, password string) *Account {
	m := testMethod(t, method, password)
	firstBytes := m.firstBytes
	m.firstBytes = func(subkey, sealed []byte) [PacketLengthBufferSize]byte {
		c.tries.Add(1)
		return firstBytes(subkey, sealed)
	}
	return NewAccount(m, password)
}

// connect looks up a connection, and returns how many keys that took.
func (c *crowd) connect(t testing.TB, source string, account *Account) (*Account, int64, error) {
	t.Helper()
	before := c.tries.Load()
	found, err := c.FindConnection(netip.MustParseAddr(source), start(t, account.Method))
	return found, c.tries.Load() - before, err
}

func (c *crowd) expect(t testing.TB, source string, account *Account, tries int64) {
	t.Helper()
	found, took, err := c.connect(t, source, account)
	if err != nil || found != account {
		t.Fatalf("found %v, %v", found, err)
	}
	if took > tries {
		t.Fatalf("took %d keys, want no more than %d", took, tries)
	}
}

func TestUsersOfEveryMethodAreFound(t *testing.T) {
	for _, method := range List {
		t.Run(method, func(t *testing.T) {
			c := newCrowd(t, method, 300)
			stranger := c.account(t, method, "nobody has this one")
			for i := 0; i < len(c.accounts); i += 7 {
				account := c.accounts[i]
				found, err := c.FindConnection(netip.Addr{}, start(t, account.Method))
				if err != nil || found != account {
					t.Fatalf("connection of %d: found %v, %v", i, found, err)
				}
				packet := packetOf(t, account.Method, "content")
				sent := append([]byte(nil), packet...)
				found, plain, err := c.FindPacket(netip.AddrPort{}, packet, make([]byte, len(packet)))
				if err != nil || found != account {
					t.Fatalf("packet of %d: found %v, %v", i, found, err)
				}
				// 0x04, the address, the port and what was sent.
				if len(plain) != 1+16+2+7 || plain[0] != 4 || string(plain[19:]) != "content" {
					t.Fatalf("packet of %d has %q", i, plain)
				}
				if !bytes.Equal(packet, sent) {
					t.Fatal("the packet itself was changed")
				}
			}
			if found, err := c.FindConnection(netip.Addr{}, start(t, stranger.Method)); err != ErrUnknownUser || found != nil {
				t.Fatalf("a stranger is %v, %v", found, err)
			}
			packet := packetOf(t, stranger.Method, "content")
			if found, _, err := c.FindPacket(netip.AddrPort{}, packet, make([]byte, len(packet))); err != ErrUnknownUser || found != nil {
				t.Fatalf("a packet of a stranger is from %v, %v", found, err)
			}
			for size := 0; size < 60; size++ {
				if _, err := c.FindConnection(netip.Addr{}, make([]byte, size)); err != ErrUnknownUser {
					t.Fatal(size, err)
				}
				if _, _, err := c.FindPacket(netip.AddrPort{}, make([]byte, size), make([]byte, size)); err != ErrUnknownUser {
					t.Fatal(size, err)
				}
			}
		})
	}
}

func TestUsersAreFoundWhereTheyWere(t *testing.T) {
	c := newCrowd(t, "aes-128-gcm", 1000)
	last, other := c.accounts[999], c.accounts[998]
	c.expect(t, "192.0.2.1", last, 1000)
	c.expect(t, "192.0.2.1", last, 1)
	c.expect(t, "::ffff:192.0.2.1", last, 1)

	// Someone else behind the same address, and both from then on.
	c.expect(t, "192.0.2.1", other, 1002)
	c.expect(t, "192.0.2.1", last, 2)
	c.expect(t, "192.0.2.1", other, 2)

	// From another address, those who are active come first.
	c.expect(t, "198.51.100.7", last, 2)
	c.expect(t, "2001:db8:1:2:aaaa::1", last, 2)
	c.expect(t, "2001:db8:1:2:bbbb::2", last, 1)

	// Packets know each session, and else what connections know.
	packet := func(source string, account *Account, tries int64) {
		t.Helper()
		before, sent := c.tries.Load(), packetOf(t, account.Method, "content")
		found, _, err := c.FindPacket(netip.MustParseAddrPort(source), sent, make([]byte, len(sent)))
		if err != nil || found != account {
			t.Fatalf("found %v, %v", found, err)
		}
		if took := c.tries.Load() - before; took > tries {
			t.Fatalf("took %d keys, want no more than %d", took, tries)
		}
	}
	packet("192.0.2.1:1000", last, 2)
	packet("192.0.2.1:1001", other, 2)
	for i := 0; i < 3; i++ {
		packet("192.0.2.1:1000", last, 1)
		packet("192.0.2.1:1001", other, 1)
	}

	// Hours later the search has nobody to put first, but the place is known.
	for _, account := range c.accounts {
		account.seen.Store(0)
	}
	c.expect(t, "192.0.2.1", last, 2)
	other.seen.Store(clock() - hour + minute)
	c.expect(t, "203.0.113.1", other, 2)
}

func TestRemovedUsersAreRefusedAtOnce(t *testing.T) {
	c := newCrowd(t, "aes-128-gcm", 1000)
	user := c.accounts[500]
	c.expect(t, "192.0.2.1", user, 1000)
	c.Update([]*Account{user}, nil)
	for i := 0; i < 3; i++ {
		found, took, err := c.connect(t, "192.0.2.1", user)
		if err != ErrRemovedUser || found != nil || took != 1 {
			t.Fatalf("found %v, %v after %d keys", found, err, took)
		}
	}
	packet := packetOf(t, user.Method, "content")
	if found, _, err := c.FindPacket(netip.MustParseAddrPort("192.0.2.1:9"), packet, make([]byte, len(packet))); err != ErrRemovedUser || found != nil {
		t.Fatalf("a packet is from %v, %v", found, err)
	}

	// Back with the same key, as someone new to the server.
	again := c.account(t, "aes-128-gcm", "password 500")
	c.Update(nil, []*Account{again})
	c.expect(t, "192.0.2.1", again, 1)
	c.expect(t, "192.0.2.1", again, 1)
	c.expect(t, "192.0.2.2", again, 1002)
	c.Update([]*Account{again}, nil)
	if found, _, err := c.connect(t, "192.0.2.1", user); err != ErrRemovedUser || found != nil {
		t.Fatalf("found %v, %v", found, err)
	}
}

func TestRemovedUsersAreForgotten(t *testing.T) {
	c := newCrowd(t, "aes-128-gcm", 800)
	// Every user gets a new key, ten times over.
	accounts := c.accounts
	for i := 0; i < 10; i++ {
		var next []*Account
		for j := range accounts {
			next = append(next, c.account(t, "aes-128-gcm", fmt.Sprint(i, " ", j)))
		}
		for j := 0; j < len(accounts); j += 100 {
			c.Update(accounts[j:j+100], next[j:j+100])
		}
		accounts = next
	}
	if size := len(c.list()); size > 800+800/4+256 {
		t.Fatal("the list has grown to", size)
	}
	live := 0
	for _, account := range c.list() {
		if account.removed.Load() == 0 {
			live++
		}
	}
	if live != 800 {
		t.Fatal(live, "users are left")
	}
	for i := 0; i < 800; i += 50 {
		c.expect(t, "192.0.2.1", accounts[i], int64(len(c.list()))+64)
	}

	// A day later the rest goes as well, with the next change.
	for _, account := range c.removed {
		account.removed.Add(-25 * hour)
	}
	c.Update(accounts[:1], nil)
	if size := len(c.list()); size != 800 || len(c.removed) != 1 {
		t.Fatal(size, "accounts,", len(c.removed), "removed")
	}
}

func TestMemoryStaysSmall(t *testing.T) {
	var m memory
	accounts := make([]*Account, 200)
	for i := range accounts {
		accounts[i] = new(Account)
	}
	address := func(i int) netip.AddrPort {
		var ip [4]byte
		binary.BigEndian.PutUint32(ip[:], uint32(i))
		return netip.AddrPortFrom(netip.AddrFrom4(ip), 0)
	}
	for i := 0; i < 5*memoryOrigins; i++ {
		m.put(address(i), accounts[i%200])
		if list := m.get(address(7)); i >= 7 && (len(list) != 1 || list[0] != accounts[7]) {
			t.Fatal("an address in use was forgotten after", i)
		}
	}
	if len(m.newer) > memoryOrigins || len(m.older) > memoryOrigins {
		t.Fatal(len(m.newer), len(m.older))
	}
	for i := 0; i < 1000; i++ {
		m.put(address(1), accounts[i%200])
	}
	if list := m.get(address(1)); len(list) != memoryAccounts || list[0] != accounts[199] || list[1] != accounts[198] {
		t.Fatal("not the latest", len(list))
	}
	m.put(netip.AddrPort{}, accounts[0])
	if m.get(netip.AddrPort{}) != nil {
		t.Fatal("no address was remembered")
	}
}

// A device that wakes up opens many connections at once. While one of them is
// looked up, others may find the user and make them active.
func TestReturningUserWithManyConnections(t *testing.T) {
	c := newCrowd(t, "aes-128-gcm", 3000)
	user := c.accounts[2900]
	begin := start(t, user.Method)
	for round := 0; round < 20; round++ {
		for _, account := range c.accounts {
			account.seen.Store(0)
		}
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if found, err := c.FindConnection(netip.AddrFrom4([4]byte{10, byte(round), 0, byte(i)}), begin); err != nil || found != user {
					t.Errorf("found %v, %v", found, err)
				}
			}(i)
		}
		wg.Wait()
	}
}

func TestSearchWhileUsersChange(t *testing.T) {
	c := newCrowd(t, "aes-128-gcm", 200)
	stays := c.accounts[199]
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		last := c.accounts[:100]
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			var next []*Account
			for j := 0; j < 100; j++ {
				next = append(next, NewAccount(last[j].Method, j))
			}
			c.Update(last, next)
			last = next
		}
	}()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			begin, packet := start(t, stays.Method), packetOf(t, stays.Method, "content")
			changes := start(t, c.accounts[50].Method)
			for j := 0; ; j++ {
				select {
				case <-stop:
					return
				default:
				}
				source := netip.AddrFrom4([4]byte{10, byte(i), byte(j >> 8), byte(j)})
				if found, err := c.FindConnection(source, begin); err != nil || found != stays {
					t.Errorf("found %v, %v", found, err)
					return
				}
				if found, _, err := c.FindPacket(netip.AddrPortFrom(source, 1), packet, make([]byte, len(packet))); err != nil || found != stays {
					t.Errorf("found %v, %v", found, err)
					return
				}
				if found, err := c.FindConnection(source, changes); found == nil && err != ErrRemovedUser || found != nil && found.name == "" {
					t.Errorf("found %v, %v", found, err)
					return
				}
			}
		}(i)
	}
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
}

type echoHandler struct {
	t     testing.TB
	users chan int
}

func (h *echoHandler) NewConnection(ctx context.Context, conn net.Conn, metadata M.Metadata) error {
	user, _ := auth.UserFromContext[int](ctx)
	h.users <- user
	if metadata.Destination.String() != "example.com:443" {
		h.t.Errorf("destination is %v", metadata.Destination)
	}
	received := make([]byte, 20000)
	for {
		n, err := conn.Read(received)
		if n > 0 {
			if _, writeErr := conn.Write(received[:n]); writeErr != nil {
				return writeErr
			}
		}
		if err != nil {
			return err
		}
	}
}

func (h *echoHandler) NewPacketConnection(ctx context.Context, conn N.PacketConn, _ M.Metadata) error {
	user, _ := auth.UserFromContext[int](ctx)
	h.users <- user
	for {
		packet := buf.NewPacket()
		packet.Resize(300, 0)
		destination, err := conn.ReadPacket(packet)
		if err != nil {
			packet.Release()
			return err
		}
		if err = conn.WritePacket(packet, destination); err != nil {
			return err
		}
	}
}

func (h *echoHandler) NewError(_ context.Context, err error) {
	h.t.Error(err)
}

func TestMultiServiceServesItsUsers(t *testing.T) {
	for _, method := range List {
		t.Run(method, func(t *testing.T) {
			handler := &echoHandler{t: t, users: make(chan int, 1)}
			service, err := NewMultiService[int](method, 60, handler)
			if err != nil {
				t.Fatal(err)
			}
			source := M.ParseSocksaddr("192.0.2.1:1234")

			serve := func(password string) (net.Conn, chan error) {
				local, remote := net.Pipe()
				t.Cleanup(func() { local.Close(); remote.Close() })
				served := make(chan error, 1)
				go func() {
					served <- service.NewConnection(context.Background(), remote, M.Metadata{Source: source})
				}()
				return testMethod(t, method, password).DialEarlyConn(local, M.ParseSocksaddr("example.com:443")), served
			}
			expect := func(password string, user int) {
				t.Helper()
				conn, _ := serve(password)
				defer conn.Close()
				content := make([]byte, 200000)
				rand.Read(content)
				go func() {
					// Of all kinds: less than a chunk, one, several, more than is sent at once.
					for rest, i := content, 0; len(rest) > 0; i++ {
						n := []int{1, 5, MaxPacketSize, 3, MaxPacketSize + 1, 40000, 100000, 200000}[i]
						if n > len(rest) {
							n = len(rest)
						}
						if _, err := conn.Write(rest[:n]); err != nil {
							t.Error(err)
							return
						}
						rest = rest[n:]
					}
				}()
				received := make([]byte, len(content))
				if _, err := io.ReadFull(conn, received); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(content, received) {
					t.Fatal("not what was sent")
				}
				if got := <-handler.users; got != user {
					t.Fatalf("user is %d, want %d", got, user)
				}
			}
			refuse := func(password string, want error) {
				t.Helper()
				conn, served := serve(password)
				defer conn.Close()
				go conn.Write([]byte("hello"))
				if err := <-served; !E.IsMulti(err, want) {
					t.Fatalf("%v, want %v", err, want)
				}
			}

			if err = service.UpdateUsersWithPasswords([]int{1, 2, 3}, []string{"one", "two", "three"}); err != nil {
				t.Fatal(err)
			}
			first := service.logins[1].account
			expect("one", 1)
			expect("three", 3)
			refuse("four", ErrUnknownUser)

			// 2 gets another password, 3 goes and comes back as 4.
			if err = service.UpdateUsersWithPasswords([]int{1, 2}, []string{"one", "deux"}); err != nil {
				t.Fatal(err)
			}
			if service.logins[1].account != first {
				t.Fatal("a user who stayed the same was replaced")
			}
			expect("one", 1)
			expect("deux", 2)
			refuse("two", ErrRemovedUser)
			refuse("three", ErrRemovedUser)
			if err = service.UpdateUsersWithPasswords([]int{1, 2, 4}, []string{"one", "deux", "three"}); err != nil {
				t.Fatal(err)
			}
			expect("three", 4)
			refuse("two", ErrRemovedUser)

			if err = service.UpdateUsersWithPasswords([]int{1, 5}, []string{"one", ""}); err == nil {
				t.Fatal("a user without a password was added")
			}
			expect("deux", 2)
		})
	}
}

func TestMultiServicePackets(t *testing.T) {
	for _, method := range List {
		t.Run(method, func(t *testing.T) {
			handler := &echoHandler{t: t, users: make(chan int, 10)}
			service, err := NewMultiService[int](method, 60, handler)
			if err != nil {
				t.Fatal(err)
			}
			if err = service.UpdateUsersWithPasswords([]int{1, 2, 3}, []string{"one", "two", "three"}); err != nil {
				t.Fatal(err)
			}
			for user, password := range map[int]string{3: "three", 1: "one"} {
				client := testMethod(t, method, password)
				replies := &packets{sent: make(chan []byte, 1)}
				source := M.ParseSocksaddr(fmt.Sprint("192.0.2.1:", user))
				for _, content := range []string{"a", "second", string(make([]byte, 3000))} {
					var sent bytes.Buffer
					packet := buf.NewPacket()
					packet.Resize(300, 0)
					packet.WriteString(content)
					if err := client.DialPacketConn(&writeConn{Writer: &sent}).WritePacket(packet, M.ParseSocksaddr("example.com:53")); err != nil {
						t.Fatal(err)
					}
					received := buf.NewPacket()
					received.Write(sent.Bytes())
					if err := service.NewPacket(context.Background(), replies, received, M.Metadata{Source: source}); err != nil {
						t.Fatal(err)
					}
					reply := buf.NewPacket()
					destination, err := client.DialPacketConn(&readConn{Reader: bytes.NewReader(<-replies.sent)}).ReadPacket(reply)
					if err != nil || destination.String() != "example.com:53" || string(reply.Bytes()) != content {
						t.Fatalf("%q from %v, %v", reply.Bytes(), destination, err)
					}
					reply.Release()
				}
				if got := <-handler.users; got != user {
					t.Fatalf("user is %d, want %d", got, user)
				}
			}
		})
	}
}

type readConn struct {
	net.Conn
	io.Reader
}

func (c *readConn) Read(p []byte) (int, error) { return c.Reader.Read(p) }

type packets struct {
	N.PacketConn
	sent chan []byte
}

func (p *packets) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	p.sent <- append([]byte(nil), buffer.Bytes()...)
	buffer.Release()
	return nil
}

func (p *packets) FrontHeadroom() int { return 0 }
func (p *packets) Upstream() any      { return nil }

func BenchmarkFindConnection(b *testing.B) {
	for _, method := range []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"} {
		users := new(Users)
		var accounts []*Account
		for i := 0; i < 10000; i++ {
			accounts = append(accounts, NewAccount(testMethod(b, method, fmt.Sprint(i)), i))
		}
		users.Update(nil, accounts)
		known, unknown := start(b, accounts[9999].Method), start(b, testMethod(b, method, "unknown"))
		b.Run(method+"/known", func(b *testing.B) {
			b.ReportAllocs()
			address := netip.MustParseAddr("192.0.2.1")
			for i := 0; i < b.N; i++ {
				if _, err := users.FindConnection(address, known); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(method+"/10000", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := users.FindConnection(netip.Addr{}, unknown); err == nil {
					b.Fatal("found")
				}
			}
		})
		packet := packetOf(b, accounts[9999].Method, string(make([]byte, 100)))
		b.Run(method+"/packet", func(b *testing.B) {
			b.ReportAllocs()
			address, plain := netip.MustParseAddrPort("192.0.2.1:1"), make([]byte, len(packet))
			for i := 0; i < b.N; i++ {
				if _, _, err := users.FindPacket(address, packet, plain); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
