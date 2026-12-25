package udprelay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// namer is a client that knows where names lead, once it is told to say so.
type namer struct {
	N.PacketConn
	mu    sync.Mutex
	asked map[string]int
	reply func(ctx context.Context, name string) ([]netip.Addr, error)
}

func (c *namer) ResolveDestination(ctx context.Context, name M.Socksaddr) ([]netip.Addr, error) {
	c.mu.Lock()
	if c.asked == nil {
		c.asked = map[string]int{}
	}
	c.asked[name.Fqdn]++
	c.mu.Unlock()
	return c.reply(ctx, name.Fqdn)
}

func (c *namer) lookups(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.asked[name]
}

func named(name string, server M.Socksaddr) M.Socksaddr {
	return M.Socksaddr{Fqdn: name, Port: server.Port}
}

var loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// echo answers each datagram with itself.
func echo(t testing.TB) M.Socksaddr {
	server, address := udp(t)
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := server.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			_, _ = server.WriteToUDPAddrPort(b[:n], from)
		}
	}()
	return address
}

// 🔴 Regression: a session reaches every name that its client sends to, not
// only the one it began with, and answers bear what the client called whom
// they are from. What waits for a lookup leaves in the order it came, and
// nothing else waits for it.
func TestARelayLooksUpNames(t *testing.T) {
	for kind, batches := range map[string]bool{"one by one": false, "batches": true} {
		t.Run(kind, func(t *testing.T) {
			conn, _ := udp(t)
			first, second, third := echo(t), echo(t), echo(t)
			plain := newClient()
			client := &namer{PacketConn: plain}
			if batches {
				client.PacketConn = &several{oneByOne: plain}
			}
			slow := make(chan struct{})
			client.reply = func(_ context.Context, name string) ([]netip.Addr, error) {
				if name == "slow.example" {
					<-slow
				}
				return []netip.Addr{netip.IPv6Loopback(), loopback}, nil // the socket is an IPv4 one
			}
			ended, wait := start(client, conn, &NAT{Origin: first, Destination: named("first.example", first)}, time.Minute)
			expect := func(want ...packet) {
				t.Helper()
				for _, want := range want {
					if got := receive(t, plain.out); got != want {
						t.Fatalf("%v, not %v", got, want)
					}
				}
			}
			say := func(data string, to M.Socksaddr) packet {
				plain.in <- packet{data, to}
				return packet{data, to}
			}
			one := say("one", named("first.example", first))
			expect(one)
			var held []packet
			for i := range 5 {
				held = append(held, say(fmt.Sprint("waits ", i), named("slow.example", second)))
			}
			expect(say("goes on", named("first.example", first)))
			expect(say("quick", named("quick.example", third)))
			close(slow)
			expect(held...)
			expect(say("known", named("slow.example", second)))
			// One server by several names, and by its address: the last form counts.
			for _, to := range []M.Socksaddr{third, named("other.example", third), named("quick.example", third), first,
				named("first.example", first), named("again.example", first), named("first.example", first)} {
				expect(say("to "+to.String(), to))
			}
			for name, want := range map[string]int{"first.example": 0, "slow.example": 1, "quick.example": 1, "again.example": 1} {
				if n := client.lookups(name); n != want {
					t.Errorf("%s was looked up %d times, not %d", name, n, want)
				}
			}
			plain.Close()
			if err := <-ended; !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
			wait()
			if n := waitingBytes.Load(); n != 0 {
				t.Error(n, "bytes are still counted as waiting")
			}
		})
	}
}

// Clients that do not take names in answers have the router say so.
func TestARelayKeepsNamesFromClientsWithoutThem(t *testing.T) {
	conn, _ := udp(t)
	first, second := echo(t), echo(t)
	plain := newClient()
	client := &namer{PacketConn: plain, reply: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{loopback}, nil }}
	_, wait := start(client, conn, &NAT{Origin: first, Destination: named("first.example", first), OneWay: true}, time.Minute)
	for server, name := range map[M.Socksaddr]string{first: "first.example", second: "second.example"} {
		plain.in <- packet{name, named(name, server)}
		if got := receive(t, plain.out); got != (packet{name, server}) {
			t.Errorf("%v, not from %v", got, server)
		}
	}
	plain.Close()
	wait()
}

// What goes to a name that leads nowhere is dropped. That is no end to the
// session, and no reason to ask again for every datagram.
func TestNamesThatLeadNowhere(t *testing.T) {
	conn, _ := udp(t)
	server := echo(t)
	plain := newClient()
	client := &namer{PacketConn: plain, reply: func(_ context.Context, name string) ([]netip.Addr, error) {
		if name == "ipv6.example" {
			return []netip.Addr{netip.IPv6Loopback()}, nil
		}
		return nil, errors.New("no such name")
	}}
	_, wait := start(client, conn, nil, time.Minute)
	for i := range 20 {
		for _, name := range []string{"nowhere.example", "ipv6.example"} {
			plain.in <- packet{"lost", named(name, server)}
		}
		plain.in <- packet{fmt.Sprint(i), server}
		if got := receive(t, plain.out); got != (packet{fmt.Sprint(i), server}) {
			t.Fatal(got)
		}
	}
	for _, name := range []string{"nowhere.example", "ipv6.example"} {
		if n := client.lookups(name); n != 1 {
			t.Errorf("%s was looked up %d times", name, n)
		}
	}
	plain.Close()
	wait()

	// Nor does a client without a resolver lose its session over a name.
	conn, _ = udp(t)
	plain = newClient()
	_, wait = start(plain, conn, nil, time.Minute)
	plain.in <- packet{"lost", named("a.example", server)}
	plain.in <- packet{"kept", server}
	if got := receive(t, plain.out); got != (packet{"kept", server}) {
		t.Fatal(got)
	}
	plain.Close()
	wait()
}

// A client can name as much as it likes: what a session remembers, what it asks
// for and what it holds stay bounded, and end with it.
func TestNamesOfASessionAreBounded(t *testing.T) {
	conn, _ := udp(t)
	server := echo(t)
	plain := newClient()
	client := &namer{PacketConn: plain}
	var mu sync.Mutex
	asked, answered := 0, 0
	blocked := true
	client.reply = func(ctx context.Context, name string) ([]netip.Addr, error) {
		mu.Lock()
		asked++
		wait := blocked
		mu.Unlock()
		if wait {
			<-ctx.Done()
		}
		mu.Lock()
		answered++
		mu.Unlock()
		return []netip.Addr{loopback}, ctx.Err()
	}
	r := New(client, conn, nil, time.Minute)
	send := func(data string, to M.Socksaddr) { r.outward([][]byte{[]byte(data)}, []M.Socksaddr{to}) }
	for i := range 3 * maxLookups {
		for range 3 {
			send("waits", named(fmt.Sprintf("n%d.example", i), server))
		}
	}
	n := r.names.Load()
	n.mu.Lock()
	if n.lookups != maxLookups || n.waiting != maxWaiting || waitingBytes.Load() != int64(maxWaiting*len("waits")) {
		t.Errorf("%d lookups, %d datagrams and %d bytes wait", n.lookups, n.waiting, waitingBytes.Load())
	}
	n.mu.Unlock()
	n.Close()
	settled := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return asked == answered && asked == maxLookups
	}
	for until := time.Now().Add(3 * time.Second); !settled(); time.Sleep(time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("%d lookups of %d ended with the session", answered, asked)
		}
	}
	if waitingBytes.Load() != 0 || n.waiting != 0 {
		t.Errorf("%d datagrams of %d bytes are left", n.waiting, waitingBytes.Load())
	}
	send("late", named("late.example", server))
	if client.lookups("late.example") != 0 {
		t.Error("a session that is over looks up names")
	}
	r.idle.Stop()

	// One after the other.
	mu.Lock()
	blocked = false
	mu.Unlock()
	conn, _ = udp(t)
	plain = newClient()
	client.PacketConn = plain
	_, wait := start(client, conn, nil, time.Minute)
	for i := range 2*maxNames + 10 {
		to := named(fmt.Sprintf("m%d.example", i), server)
		plain.in <- packet{"x", to}
		if got := receive(t, plain.out); got != (packet{"x", to}) {
			t.Fatalf("%v, not from %v", got, to)
		}
	}
	plain.Close()
	wait()
}

// A name is looked up again once some time has passed.
func TestNamesAreLookedUpAgain(t *testing.T) {
	conn, _ := udp(t)
	server, target := udp(t)
	synctest.Test(t, func(t *testing.T) {
		found := false
		client := &namer{PacketConn: newClient(), reply: func(context.Context, string) ([]netip.Addr, error) {
			if !found {
				return nil, errors.New("not now")
			}
			return []netip.Addr{loopback}, nil
		}}
		r := New(client, conn, nil, time.Minute)
		defer r.idle.Stop()
		to := named("late.example", target)
		send := func(data string) int {
			datagrams, _ := r.outward([][]byte{[]byte(data)}, []M.Socksaddr{to})
			synctest.Wait()
			return len(datagrams)
		}
		send("lost")
		found = true
		send("lost too")
		time.Sleep(lookupPause)
		send("arrives")
		if send("at once") != 1 || client.lookups("late.example") != 2 {
			t.Errorf("%d lookups", client.lookups("late.example"))
		}
	})
	b := make([]byte, 100)
	_ = server.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := server.Read(b); err != nil || string(b[:n]) != "arrives" {
		t.Errorf("%q, %v", b[:n], err)
	}
}
