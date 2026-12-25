package udprelay

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
)

func listen(t testing.TB, network, address string) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenPacket(network, address)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.(*net.UDPConn)
}

func addressOf(conn *net.UDPConn, host string) M.Socksaddr {
	return M.Socksaddr{Addr: netip.MustParseAddr(host), Port: uint16(conn.LocalAddr().(*net.UDPAddr).Port)}
}

func open(t testing.TB, conn *net.UDPConn) *Socket {
	t.Helper()
	s := NewSocket(conn)
	if s == nil {
		t.Fatal("no socket")
	}
	return s
}

func datagram(i, size int) []byte {
	b := bytes.Repeat([]byte{byte(i)}, size)
	copy(b, fmt.Sprintf("%06d", i))
	return b
}

// What one socket sends in runs arrives at another whole, in order and from
// the right address: for all sizes, both families, and joined or not.
func TestSocketsCarryDatagramsWhole(t *testing.T) {
	for _, c := range []struct{ name, network, bind, host string }{
		{"IPv4", "udp4", "127.0.0.1:0", "127.0.0.1"},
		{"IPv6", "udp6", "[::1]:0", "::1"},
		{"IPv4 on a socket for both", "udp", ":0", "127.0.0.1"},
		{"IPv6 on a socket for both", "udp", ":0", "::1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			from, to := listen(t, c.network, c.bind), listen(t, c.network, c.bind)
			_ = to.SetReadBuffer(8 << 20)
			sender, receiver := open(t, from), open(t, to)
			if sender.ipv4 && c.host == "::1" {
				t.Skip("this system has no IPv6")
			}
			target, source := addressOf(to, c.host), addressOf(from, c.host)
			var want [][]byte
			for i, size := range []int{1200, 1200, 1200, 700, 1200, 1300, 1300, 1, 0, 1, 1, 0, 40, 40, 1252, 1252, 1252, 1252, 100, 9000, 9000, 9000, 60000, 65507, 1200} {
				want = append(want, datagram(i, size))
			}
			for i := 0; i < 300; i++ {
				want = append(want, datagram(i, 1250))
			}
			addresses := make([]M.Socksaddr, len(want))
			for i := range addresses {
				addresses[i] = target
			}
			go func() {
				for from := 0; from < len(want); from += 30 {
					until := min(from+30, len(want))
					if sent, err := sender.SendDatagrams(want[from:until], addresses[from:until]); err != nil || sent != until-from {
						t.Errorf("sent %d of %d: %v", sent, until-from, err)
						return
					}
				}
			}()
			_ = to.SetReadDeadline(time.Now().Add(5 * time.Second))
			batches := 0
			for got := 0; got < len(want); batches++ {
				datagrams, addresses, err := receiver.ReadDatagrams()
				if err != nil {
					t.Fatalf("after %d of %d: %v", got, len(want), err)
				}
				if len(datagrams) != len(addresses) || len(datagrams) == 0 {
					t.Fatal(len(datagrams), "datagrams with", len(addresses), "addresses")
				}
				for i := range datagrams {
					if !bytes.Equal(datagrams[i], want[got]) {
						t.Fatalf("datagram %d: %d bytes, not %d, or other ones", got, len(datagrams[i]), len(want[got]))
					}
					if addresses[i] != source {
						t.Fatalf("datagram %d from %v, not %v", got, addresses[i], source)
					}
					got++
				}
			}
			t.Log(len(want), "datagrams in", batches, "reads")
		})
	}
}

// A socket that has nothing to read holds no buffer, and a deadline or Close
// ends its wait.
func TestAnIdleSocketHoldsNoBuffer(t *testing.T) {
	conn := listen(t, "udp4", "127.0.0.1:0")
	s := open(t, conn)
	other := listen(t, "udp4", "127.0.0.1:0")
	for i := 0; i < 3; i++ {
		if _, err := other.WriteToUDPAddrPort([]byte("hello"), addressOf(conn, "127.0.0.1").AddrPort()); err != nil {
			t.Fatal(err)
		}
		if datagrams, _, err := s.ReadDatagrams(); err != nil || len(datagrams) != 1 || string(datagrams[0]) != "hello" {
			t.Fatalf("%q, %v", datagrams, err)
		}
		if err := s.raw.Control(func(fd uintptr) {
			if s.receiveBatch(fd) {
				t.Error("does not wait")
			}
		}); err != nil {
			t.Fatal(err)
		}
		if s.batch != nil {
			t.Fatal("holds a buffer while it waits")
		}
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		if _, _, err := s.ReadDatagrams(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Time{})
	}
	done := make(chan error)
	go func() { _, _, err := s.ReadDatagrams(); done <- err }()
	time.Sleep(20 * time.Millisecond)
	conn.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if _, err := s.SendDatagrams([][]byte{{1}}, []M.Socksaddr{addressOf(other, "127.0.0.1")}); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

// Datagrams that cannot leave as one still leave, one by one, and the next
// ones are not tried again.
func TestLargeDatagramsLeaveOneByOne(t *testing.T) {
	if !kernelBatches() {
		t.Skip("this kernel cannot")
	}
	from, to := listen(t, "udp4", "127.0.0.1:0"), listen(t, "udp4", "127.0.0.1:0")
	_ = to.SetReadBuffer(8 << 20)
	sender, target := open(t, from), addressOf(to, "127.0.0.1")
	// The loopback device takes 64 KB at once, so what is too large is
	// decided here as if the device had said so.
	for _, tooLarge := range []int{0, 1300, 1} {
		sender.tooLarge.Store(int32(tooLarge))
		datagrams := [][]byte{datagram(0, 1300), datagram(1, 1300), datagram(2, 1200), datagram(3, 1200)}
		addresses := []M.Socksaddr{target, target, target, target}
		want := map[int]int{0: 3, 1300: 1, 1: 1}[tooLarge]
		if run := sender.runLength(datagrams, addresses); run != want {
			t.Errorf("limit %d: a run of %d, not %d", tooLarge, run, want)
		}
		if sent, err := sender.SendDatagrams(datagrams, addresses); sent != 4 || err != nil {
			t.Fatal(sent, err)
		}
		_ = to.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 2000)
		for i := range datagrams {
			n, err := to.Read(b)
			if err != nil || !bytes.Equal(b[:n], datagrams[i]) {
				t.Fatalf("limit %d, datagram %d: %d bytes, %v", tooLarge, i, n, err)
			}
		}
	}
}

// The datagram that cannot be sent is named, and those before it are gone.
func TestTheDatagramThatFailsIsNamed(t *testing.T) {
	from, to := listen(t, "udp4", "127.0.0.1:0"), listen(t, "udp4", "127.0.0.1:0")
	s, target := open(t, from), addressOf(to, "127.0.0.1")
	v6 := M.Socksaddr{Addr: netip.MustParseAddr("2001:db8::1"), Port: 443}
	datagrams := [][]byte{datagram(0, 100), datagram(1, 100), datagram(2, 100), datagram(3, 100)}
	for i, bad := range []M.Socksaddr{v6, {Fqdn: "example.com", Port: 443}, {}} {
		sent, err := s.SendDatagrams(datagrams, []M.Socksaddr{target, target, bad, target})
		if sent != 2 || err == nil {
			t.Error(i, sent, err)
		}
	}
	// Too large for UDP: EMSGSIZE.
	sent, err := s.SendDatagrams([][]byte{datagram(0, 100), datagram(1, 65508)}, []M.Socksaddr{target, target})
	if sent != 1 || !errors.Is(err, unix.EMSGSIZE) {
		t.Error(sent, err)
	}
}

// How addresses look to the kernel, checked here as well because a system
// without IPv6 has no sockets to check it with.
func TestAddressesForTheKernel(t *testing.T) {
	bytesOf := func(m *message) []byte {
		return (*[unix.SizeofSockaddrInet6]byte)(unsafe.Pointer(&m.name))[:m.header.Namelen]
	}
	family := func(f uint16) []byte { return binary.NativeEndian.AppendUint16(nil, f) }
	v4, v6 := netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::9")
	mapped := netip.AddrFrom16(v4.As16())
	want4 := append(family(unix.AF_INET), 0x1f, 0x90, 192, 0, 2, 7, 0, 0, 0, 0, 0, 0, 0, 0)
	want6 := func(addr netip.Addr) []byte {
		b := append(family(unix.AF_INET6), 0x1f, 0x90, 0, 0, 0, 0)
		a := addr.As16()
		return append(append(b, a[:]...), 0, 0, 0, 0)
	}
	for _, c := range []struct {
		addr   netip.Addr
		ipv4   bool
		want   []byte
		source netip.Addr
	}{
		{v4, true, want4, v4},
		{mapped, true, want4, v4},
		{v4, false, want6(mapped), v4},
		{mapped, false, want6(mapped), v4},
		{v6, false, want6(v6), v6},
	} {
		m := new(message)
		if err := m.setDestination(M.Socksaddr{Addr: c.addr, Port: 8080}, c.ipv4); err != nil {
			t.Error(c.addr, err)
		} else if !bytes.Equal(bytesOf(m), c.want) {
			t.Errorf("%v: %x, not %x", c.addr, bytesOf(m), c.want)
		} else if source := m.source(); source != (M.Socksaddr{Addr: c.source, Port: 8080}) {
			t.Errorf("%v read as %v", c.addr, source)
		}
	}
}

func BenchmarkSockets(b *testing.B) {
	for _, size := range []int{40, 1250} {
		for _, count := range []int{1, 10, 40} {
			for _, batched := range []bool{false, true} {
				b.Run(fmt.Sprintf("%dx%d/%v", count, size, batched), func(b *testing.B) {
					from, to := listen(b, "udp4", "127.0.0.1:0"), listen(b, "udp4", "127.0.0.1:0")
					target := addressOf(to, "127.0.0.1")
					var in, out ReadSender = open(b, to), open(b, from)
					if !batched {
						in, out = &plainSocket{NewReader(bufio.NewPacketConn(to)), to}, &plainSocket{conn: from}
					}
					datagrams, addresses := [][]byte{}, []M.Socksaddr{}
					for i := 0; i < count; i++ {
						datagrams, addresses = append(datagrams, datagram(i, size)), append(addresses, target)
					}
					b.ReportAllocs()
					b.SetBytes(int64(size * count))
					for i := 0; i < b.N; i++ {
						if _, err := out.SendDatagrams(datagrams, addresses); err != nil {
							b.Fatal(err)
						}
						for got := 0; got < count; {
							d, _, err := in.ReadDatagrams()
							if err != nil {
								b.Fatal(err)
							}
							got += len(d)
						}
					}
					b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*count), "ns/datagram")
				})
			}
		}
	}
}
