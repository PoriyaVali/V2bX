package udprelay

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type packet struct {
	data    string
	address M.Socksaddr
}

// oneByOne is a client's connection that knows nothing of batches.
type oneByOne struct {
	in      chan packet
	out     chan packet
	closed  chan struct{}
	once    sync.Once
	stalled bool // takes nothing
	failure error
}

func newClient() *oneByOne {
	return &oneByOne{in: make(chan packet, 100), out: make(chan packet, 100), closed: make(chan struct{})}
}

func (c *oneByOne) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case p := <-c.in:
		_, err := buffer.WriteString(p.data)
		return p.address, err
	case <-c.closed:
		return M.Socksaddr{}, net.ErrClosed
	}
}

func (c *oneByOne) WritePacket(buffer *buf.Buffer, address M.Socksaddr) error {
	defer buffer.Release()
	out := c.out
	if c.stalled {
		out = nil
	}
	select {
	case out <- packet{string(buffer.Bytes()), address}:
		return nil
	case <-c.closed:
		return net.ErrClosed
	}
}

func (c *oneByOne) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *oneByOne) LocalAddr() net.Addr                { return nil }
func (c *oneByOne) SetDeadline(t time.Time) error      { return nil }
func (c *oneByOne) SetReadDeadline(t time.Time) error  { return nil }
func (c *oneByOne) SetWriteDeadline(t time.Time) error { return nil }
func (c *oneByOne) HandshakeFailure(err error) error   { c.failure = err; return nil }

// several gives what is there at once, as the protocols that can do.
type several struct {
	*oneByOne
	writes [][]string
}

func (c *several) ReadDatagrams() (datagrams [][]byte, addresses []M.Socksaddr, err error) {
	select {
	case p := <-c.in:
		datagrams, addresses = append(datagrams, []byte(p.data)), append(addresses, p.address)
	case <-c.closed:
		return nil, nil, net.ErrClosed
	}
	for len(c.in) > 0 {
		p := <-c.in
		datagrams, addresses = append(datagrams, []byte(p.data)), append(addresses, p.address)
	}
	return
}

func (c *several) WriteDatagrams(datagrams [][]byte, addresses []M.Socksaddr) error {
	var write []string
	for i := range datagrams {
		write = append(write, string(datagrams[i]))
		select {
		case c.out <- packet{string(datagrams[i]), addresses[i]}:
		case <-c.closed:
			return net.ErrClosed
		}
	}
	c.writes = append(c.writes, write)
	return nil
}

func udp(t testing.TB) (*net.UDPConn, M.Socksaddr) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.(*net.UDPConn), M.SocksaddrFromNet(conn.LocalAddr()).Unwrap()
}

// start runs a relay as the router does, and returns a channel for the error
// of the direction that ends first and a function that waits for both.
func start(client N.PacketConn, conn *net.UDPConn, nat *NAT, timeout time.Duration) (first chan error, wait func()) {
	r := New(client, conn, nat, timeout)
	first = make(chan error, 2)
	var both sync.WaitGroup
	for _, direction := range []func() error{r.Upload, r.Download} {
		both.Go(func() {
			first <- direction()
			client.Close()
			conn.Close()
		})
	}
	return first, both.Wait
}

func receive(t testing.TB, out chan packet) packet {
	t.Helper()
	select {
	case p := <-out:
		return p
	case <-time.After(3 * time.Second):
		t.Fatal("nothing came")
		return packet{}
	}
}

func TestARelayCarriesBothWays(t *testing.T) {
	for _, batches := range []bool{false, true} {
		t.Run(fmt.Sprint("batches ", batches), func(t *testing.T) {
			conn, _ := udp(t)
			echo, target := udp(t)
			second, other := udp(t)
			for _, server := range []*net.UDPConn{echo, second} {
				go func() {
					b := make([]byte, 2000)
					for {
						n, from, err := server.ReadFromUDPAddrPort(b)
						if err != nil {
							return
						}
						_, _ = server.WriteToUDPAddrPort(append([]byte("echo "), b[:n]...), from)
					}
				}()
			}
			plain := newClient()
			var client N.PacketConn = plain
			if batches {
				client = &several{oneByOne: plain}
			}
			first, wait := start(client, conn, nil, time.Minute)
			want := map[packet]bool{}
			for i := 0; i < 40; i++ {
				to := target
				if i%3 == 0 {
					to = other
				}
				plain.in <- packet{fmt.Sprint("datagram ", i), to}
				want[packet{fmt.Sprint("echo datagram ", i), to}] = true
			}
			for len(want) > 0 {
				if p := receive(t, plain.out); !want[p] {
					t.Fatalf("not asked for: %v", p)
				} else {
					delete(want, p)
				}
			}
			plain.Close()
			if err := <-first; !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
			wait()
		})
	}
}

// Addresses are translated as sing's wrappers of a socket do it.
func TestARelayTranslatesLikeSing(t *testing.T) {
	ip, other := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	name := M.Socksaddr{Fqdn: "example.com", Port: 443}
	resolved := M.Socksaddr{Addr: ip, Port: 443}
	addresses := []M.Socksaddr{name, resolved, {Fqdn: "example.com", Port: 80}, {Addr: ip, Port: 80},
		{Fqdn: "example.org", Port: 443}, {Addr: other, Port: 443}, {Addr: other, Port: 8443}, {}}
	for _, pair := range [][2]M.Socksaddr{{resolved, name}, {resolved, {Addr: other, Port: 8443}}, {{Addr: other, Port: 53}, resolved}} {
		origin, destination := pair[0], pair[1]
		for kind, wrap := range map[NAT]func(N.NetPacketConn, M.Socksaddr, M.Socksaddr) bufio.NATPacketConn{
			{OneWay: true}: bufio.NewUnidirectionalNATPacketConn,
			{}:             bufio.NewNATPacketConn,
			{Port: true}:   bufio.NewDestinationNATPacketConn,
		} {
			nat := kind
			nat.Origin, nat.Destination = origin, destination
			for _, address := range addresses {
				below := &recorder{}
				wrapped := wrap(below, origin, destination)
				if err := wrapped.WritePacket(buf.New(), address); err != nil {
					t.Fatal(err)
				}
				if got := nat.outward(address); got != below.address {
					t.Errorf("%+v: %v goes to %v, not %v", kind, address, got, below.address)
				}
				below.address = address
				want, _ := wrapped.ReadPacket(buf.New())
				if got := nat.inward(address); got != want {
					t.Errorf("%+v: %v comes from %v, not %v", kind, address, got, want)
				}
			}
		}
	}
}

type recorder struct {
	N.NetPacketConn
	address M.Socksaddr
}

func (r *recorder) WritePacket(buffer *buf.Buffer, address M.Socksaddr) error {
	buffer.Release()
	r.address = address
	return nil
}

func (r *recorder) ReadPacket(*buf.Buffer) (M.Socksaddr, error) { return r.address, nil }

// A datagram that cannot be sent does not end a session that has reached
// others: this one began with an IPv4 address and then names an IPv6 one.
func TestARelayOutlivesAnUnreachableAddress(t *testing.T) {
	unreachable := M.Socksaddr{Addr: netip.MustParseAddr("2001:db8::1"), Port: 443}
	conn, _ := udp(t)
	server, target := udp(t)
	client := &several{oneByOne: newClient()}
	first, wait := start(client, conn, nil, time.Minute)
	b := make([]byte, 100)
	for i, batch := range [][]packet{
		{{"one", target}},
		{{"lost", unreachable}},
		{{"two", target}, {"lost", unreachable}, {"lost", unreachable}, {"three", target}, {"four", target}},
	} {
		var want []string
		for _, p := range batch {
			client.in <- p
			if p.data != "lost" {
				want = append(want, p.data)
			}
		}
		_ = server.SetReadDeadline(time.Now().Add(3 * time.Second))
		for _, data := range want {
			if n, err := server.Read(b); err != nil || string(b[:n]) != data {
				t.Fatalf("batch %d: %q %v, not %q", i, b[:n], err, data)
			}
		}
	}
	client.Close()
	<-first
	wait()

	// One that has reached nobody yet ends, and its client is told why.
	conn, _ = udp(t)
	alone := newClient()
	first, wait = start(alone, conn, nil, time.Minute)
	alone.in <- packet{"lost", unreachable}
	select {
	case err := <-first:
		if err == nil || errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("goes on")
	}
	wait()
	if alone.failure == nil {
		t.Error("the client was not told")
	}
}

// A session ends once nothing moves, not before, and also when the client
// takes nothing more.
func TestAQuietSessionEnds(t *testing.T) {
	const timeout = 300 * time.Millisecond
	t.Run("quiet", func(t *testing.T) {
		conn, own := udp(t)
		server, target := udp(t)
		client := newClient()
		began := time.Now()
		first, wait := start(client, conn, nil, timeout)
		var last time.Time
		for i := 0; i < 8; i++ { // in turn from either side, for longer than the timeout
			time.Sleep(timeout / 4)
			if i%2 == 0 {
				client.in <- packet{"up", target}
			} else if _, err := server.WriteToUDPAddrPort([]byte("down"), own.AddrPort()); err != nil {
				t.Fatal(err)
			}
			last = time.Now()
		}
		select {
		case <-first:
		case <-time.After(5 * time.Second):
			t.Fatal("goes on")
		}
		if quiet := time.Since(last); quiet < timeout/2 || time.Since(began) < 2*timeout {
			t.Error("ended", quiet, "after the last datagram")
		}
		wait()
		if len(client.out) != 4 {
			t.Error(len(client.out), "datagrams came")
		}
	})
	t.Run("stalled", func(t *testing.T) {
		conn, own := udp(t)
		server, _ := udp(t)
		client := newClient()
		client.stalled = true
		first, wait := start(client, conn, nil, timeout)
		for i := 0; i < 5; i++ {
			if _, err := server.WriteToUDPAddrPort([]byte("down"), own.AddrPort()); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case <-first:
		case <-time.After(5 * time.Second):
			t.Fatal("goes on")
		}
		wait()
	})
}

// waiting is a connection with a read waiter, whose buffer exists only once
// there is a datagram.
type waiting struct {
	oneByOne
	waits int
}

func (c *waiting) InitializeReadWaiter(options N.ReadWaitOptions) bool { return false }

func (c *waiting) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	c.waits++
	select {
	case p := <-c.in:
		return buf.As([]byte(p.data)), p.address, nil
	default:
		return nil, M.Socksaddr{}, io.EOF
	}
}

func TestReadersOfOneDatagram(t *testing.T) {
	address := M.Socksaddr{Addr: netip.MustParseAddr("192.0.2.1"), Port: 1}
	plain, with := newClient(), &waiting{oneByOne: *newClient()}
	for _, client := range []struct {
		conn N.PacketConn
		in   chan packet
	}{{plain, plain.in}, {with, with.in}} {
		reader := NewReader(client.conn)
		for _, data := range []string{"one", "", "three"} {
			client.in <- packet{data, address}
			datagrams, addresses, err := reader.ReadDatagrams()
			if err != nil || len(datagrams) != 1 || string(datagrams[0]) != data || !slices.Equal(addresses, []M.Socksaddr{address}) {
				t.Fatalf("%q from %v, %v", datagrams, addresses, err)
			}
		}
	}
	if with.waits != 3 {
		t.Error("the read waiter was not used")
	}
	if _, _, err := NewReader(with).ReadDatagrams(); err != io.EOF {
		t.Error(err)
	}
	// What gives several is asked itself, also below a wrapper that adds nothing.
	batch := &several{oneByOne: newClient()}
	for _, conn := range []N.PacketConn{batch, bufio.NewCachedPacketConn(batch, buf.As([]byte("x")), address)} {
		if cached, ok := conn.(N.CachedPacketReader); ok {
			cached.ReadCachedPacket()
		}
		if NewReader(conn) != Reader(batch) || NewWriter(conn) != Writer(batch) {
			t.Errorf("%T is not passed through", conn)
		}
	}
}

// headroom checks that a datagram comes with the room its connection wants.
type headroom struct {
	oneByOne
	t *testing.T
}

func (c *headroom) FrontHeadroom() int { return 30 }
func (c *headroom) RearHeadroom() int  { return 20 }
func (c *headroom) WritePacket(buffer *buf.Buffer, address M.Socksaddr) error {
	if buffer.Start() < 30 || buffer.FreeLen() < 20 {
		c.t.Error("headroom", buffer.Start(), buffer.FreeLen())
	}
	return c.oneByOne.WritePacket(buffer, address)
}

func TestWritersGiveHeadroom(t *testing.T) {
	client := &headroom{*newClient(), t}
	writer := NewWriter(client)
	data := [][]byte{[]byte("a"), {}, []byte("ccc")}
	if err := writer.WriteDatagrams(data, make([]M.Socksaddr, 3)); err != nil {
		t.Fatal(err)
	}
	for _, want := range data {
		if p := <-client.out; p.data != string(want) {
			t.Errorf("%q, not %q", p.data, want)
		}
	}
	client.Close()
	client.stalled = true
	if err := writer.WriteDatagrams(data, make([]M.Socksaddr, 3)); err != net.ErrClosed {
		t.Error(err)
	}
}
