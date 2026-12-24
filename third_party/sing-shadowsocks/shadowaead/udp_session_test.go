package shadowaead_test

import (
	"bytes"
	"context"
	"math/rand"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type packetServer interface {
	NewPacket(ctx context.Context, conn N.PacketConn, buffer *buf.Buffer, metadata M.Metadata) error
}

// sessions hands each UDP session of a server to the test.
type sessions struct {
	opened chan N.PacketConn
	ended  sync.Map // of net.Addr, a chan struct{} that ends NewPacketConnection
}

func (h *sessions) NewConnection(context.Context, net.Conn, M.Metadata) error { return nil }

func (h *sessions) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata M.Metadata) error {
	end, _ := h.ended.LoadOrStore(metadata.Source.String(), make(chan struct{}))
	h.opened <- conn
	<-end.(chan struct{})
	return nil
}

func (h *sessions) NewError(context.Context, error) {}

func (h *sessions) end(source M.Socksaddr) {
	end, _ := h.ended.LoadOrStore(source.String(), make(chan struct{}))
	close(end.(chan struct{}))
}

// client makes the datagrams of one client.
type client struct {
	source M.Socksaddr
	conn   N.PacketConn
	wire   *wire
}

type wire struct {
	net.Conn
	sent    []byte
	answers chan []byte
}

func (w *wire) Write(p []byte) (int, error) {
	w.sent = append([]byte(nil), p...)
	return len(p), nil
}

func (w *wire) Read(p []byte) (int, error) { return copy(p, <-w.answers), nil }

func (w *wire) RemoteAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 8388} }
func (w *wire) LocalAddr() net.Addr  { return &net.UDPAddr{} }

func newClient(method shadowsocks.Method, source string) *client {
	w := &wire{answers: make(chan []byte, 1000)}
	return &client{source: M.ParseSocksaddr(source), conn: bufio.NewPacketConn(method.DialPacketConn(w)), wire: w}
}

func (c *client) datagram(t testing.TB, payload string, destination M.Socksaddr) *buf.Buffer {
	buffer := buf.NewSize(N.CalculateFrontHeadroom(c.conn) + len(payload) + N.CalculateRearHeadroom(c.conn))
	buffer.Resize(N.CalculateFrontHeadroom(c.conn), 0)
	buffer.WriteString(payload)
	if err := c.conn.WritePacket(buffer, destination); err != nil {
		t.Fatal(err)
	}
	sealed := buf.NewSize(len(c.wire.sent))
	sealed.Write(c.wire.sent)
	return sealed
}

// socket is the server's way back to its clients.
type socket struct {
	N.PacketConn
	clients []*client
	calls   int
	lost    int
}

func (s *socket) WritePacket(buffer *buf.Buffer, to M.Socksaddr) error {
	defer buffer.Release()
	s.deliver(buffer.Bytes(), to)
	return nil
}

func (s *socket) deliver(datagram []byte, to M.Socksaddr) {
	s.calls++
	for _, c := range s.clients {
		if c.source == to {
			c.wire.answers <- append([]byte(nil), datagram...)
			return
		}
	}
	s.lost++
}

// severalAtATime is a socket that takes them together.
type severalAtATime struct{ *socket }

func (s severalAtATime) WriteDatagrams(datagrams [][]byte, to []M.Socksaddr) error {
	calls := s.calls
	for i, datagram := range datagrams {
		s.deliver(datagram, to[i])
	}
	s.calls = calls + 1
	return nil
}

func answer(conn N.PacketConn) error {
	buffer := buf.NewSize(2000)
	buffer.Resize(N.CalculateFrontHeadroom(conn), 0)
	buffer.WriteString("answer")
	return conn.WritePacket(buffer, destination)
}

func servers(t *testing.T, test func(t *testing.T, server packetServer, handler *sessions, method shadowsocks.Method)) {
	t.Run("aes-128-gcm", func(t *testing.T) {
		handler := &sessions{opened: make(chan N.PacketConn, 16)}
		server, err := shadowaead.NewMultiService[int]("aes-128-gcm", 300, handler)
		if err != nil {
			t.Fatal(err)
		}
		if err = server.UpdateUsersWithPasswords([]int{1}, []string{"password"}); err != nil {
			t.Fatal(err)
		}
		method, err := shadowaead.New("aes-128-gcm", nil, "password")
		if err != nil {
			t.Fatal(err)
		}
		test(t, server, handler, method)
	})
	t.Run("2022-blake3-aes-128-gcm", func(t *testing.T) {
		handler := &sessions{opened: make(chan N.PacketConn, 16)}
		const server, user = "AAAAAAAAAAAAAAAAAAAAAA==", "AQEBAQEBAQEBAQEBAQEBAQ=="
		service, err := shadowaead_2022.NewMultiServiceWithPassword[int]("2022-blake3-aes-128-gcm", server, 300, handler, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = service.UpdateUsersWithPasswords([]int{1}, []string{user}); err != nil {
			t.Fatal(err)
		}
		method, err := shadowaead_2022.NewWithPassword("2022-blake3-aes-128-gcm", server+":"+user, nil)
		if err != nil {
			t.Fatal(err)
		}
		test(t, service, handler, method)
	})
}

var destination = M.SocksaddrFromNetIP(netip.MustParseAddrPort("198.51.100.7:443"))

// One user's session that is slow to take what the user sends, because the
// user is at the speed limit, must not hold up the UDP of all others: they
// share the socket, and the one goroutine that reads it.
func TestAStalledUDPSessionHoldsUpNobody(t *testing.T) {
	servers(t, func(t *testing.T, server packetServer, handler *sessions, method shadowsocks.Method) {
		stalled, other := newClient(method, "192.0.2.10:1000"), newClient(method, "192.0.2.11:1000")
		read := make(chan string, 1)
		arrive := func(c *client, payload string) bool {
			datagram := c.datagram(t, payload, destination)
			done := make(chan error, 1)
			go func() {
				done <- server.NewPacket(context.Background(), nil, datagram, M.Metadata{Source: c.source})
			}()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
				return true
			case <-time.After(2 * time.Second):
				return false
			}
		}
		for i := 0; i < 1000; i++ {
			if !arrive(stalled, "nobody reads this") {
				t.Errorf("datagram %d of a session nobody reads holds up the server", i+1)
				break
			}
		}
		session := <-handler.opened
		defer handler.end(stalled.source)
		// The session ends, as that of a removed user does.
		session.Close()
		if !arrive(other, "hello") {
			t.Fatal("no other client is served any more")
		}
		go func() {
			buffer := buf.NewSize(65535)
			defer buffer.Release()
			if _, err := (<-handler.opened).ReadPacket(buffer); err == nil {
				read <- string(buffer.Bytes())
			}
		}()
		defer handler.end(other.source)
		select {
		case payload := <-read:
			if payload != "hello" {
				t.Fatalf("read %q", payload)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the other client's datagram did not arrive")
		}
	})
}

// Whichever way datagrams are read and written, they arrive whole, with their
// addresses and in their order.
func TestUDPSessionsCarryDatagrams(t *testing.T) {
	addresses := []M.Socksaddr{destination, M.ParseSocksaddr("[2001:db8::7]:4433"), M.ParseSocksaddr("8.8.8.8:53")}
	var datagrams [][]byte
	var peers []M.Socksaddr
	for i := 0; i < 300; i++ {
		datagram := make([]byte, []int{1250, 1250, 1250, 40, 900, 1, 0, 9000}[i%8])
		rand.New(rand.NewSource(int64(i))).Read(datagram)
		datagrams, peers = append(datagrams, datagram), append(peers, addresses[i/20%3])
	}
	datagrams, peers = append(datagrams, make([]byte, 65000)), append(peers, destination)
	type reader interface {
		ReadDatagrams() ([][]byte, []M.Socksaddr, error)
		WriteDatagrams([][]byte, []M.Socksaddr) error
	}
	read := map[string]func(t *testing.T, conn N.PacketConn, number int) (datagrams [][]byte, addresses []M.Socksaddr){
		"together": func(t *testing.T, conn N.PacketConn, _ int) (datagrams [][]byte, addresses []M.Socksaddr) {
			come, from, err := conn.(reader).ReadDatagrams()
			if err != nil {
				t.Fatal(err)
			}
			for i := range come {
				datagrams, addresses = append(datagrams, append([]byte{}, come[i]...)), append(addresses, from[i])
			}
			return
		},
		"one at a time": func(t *testing.T, conn N.PacketConn, _ int) ([][]byte, []M.Socksaddr) {
			buffer := buf.NewSize(65535)
			defer buffer.Release()
			from, err := conn.ReadPacket(buffer)
			if err != nil {
				t.Fatal(err)
			}
			return [][]byte{append([]byte{}, buffer.Bytes()...)}, []M.Socksaddr{from}
		},
		"in turn": func(t *testing.T, conn N.PacketConn, number int) ([][]byte, []M.Socksaddr) {
			waiter := conn.(N.PacketReadWaiter)
			options := []N.ReadWaitOptions{{}, {FrontHeadroom: 60, RearHeadroom: 16}}[number%2]
			waiter.InitializeReadWaiter(options)
			buffer, from, err := waiter.WaitReadPacket()
			if err != nil {
				t.Fatal(err)
			}
			defer buffer.Release()
			if buffer.Start() < options.FrontHeadroom || buffer.FreeLen() < options.RearHeadroom {
				t.Errorf("there is room for %d and %d around a datagram", buffer.Start(), buffer.FreeLen())
			}
			return [][]byte{append([]byte{}, buffer.Bytes()...)}, []M.Socksaddr{from}
		},
	}
	for way, read := range read {
		t.Run(way, func(t *testing.T) {
			servers(t, func(t *testing.T, server packetServer, handler *sessions, method shadowsocks.Method) {
				c := newClient(method, "192.0.2.10:1000")
				back := &socket{clients: []*client{c}}
				var conn N.PacketConn
				for done := 0; done < len(datagrams); {
					// No more than may wait.
					sent := done + 150
					if sent > len(datagrams) {
						sent = len(datagrams)
					}
					for i := done; i < sent; i++ {
						datagram := c.datagram(t, string(datagrams[i]), peers[i])
						if err := server.NewPacket(context.Background(), severalAtATime{back}, datagram, M.Metadata{Source: c.source}); err != nil {
							t.Fatal(err)
						}
					}
					if conn == nil {
						conn = <-handler.opened
						defer handler.end(c.source)
					}
					for number := 0; done < sent; number++ {
						come, to := read(t, conn, number)
						for i := range come {
							if !bytes.Equal(come[i], datagrams[done]) || to[i] != peers[done] {
								t.Fatalf("datagram %d of %d bytes to %v is one of %d to %v", done, len(datagrams[done]), peers[done], len(come[i]), to[i])
							}
							done++
						}
					}
				}
				if way != "together" {
					return
				}
				if err := conn.(reader).WriteDatagrams(datagrams, peers); err != nil {
					t.Fatal(err)
				}
				if back.calls > len(datagrams)/10 || back.lost > 0 {
					t.Errorf("%d answers took %d calls, %d were lost", len(datagrams), back.calls, back.lost)
				}
				for i := range datagrams {
					buffer := buf.NewSize(65535)
					from, err := c.conn.ReadPacket(buffer)
					if err != nil {
						t.Fatal(i, err)
					}
					if !bytes.Equal(buffer.Bytes(), datagrams[i]) || from != peers[i] {
						t.Fatalf("answer %d of %d bytes from %v is one of %d from %v", i, len(datagrams[i]), peers[i], buffer.Len(), from)
					}
					buffer.Release()
				}
			})
		})
	}
}

// A session that has ended, but whose handler is still on its way out, does
// not take the one with it that has come after it.
func TestAnEndedUDPSessionLeavesItsSuccessorAlone(t *testing.T) {
	servers(t, func(t *testing.T, server packetServer, handler *sessions, method shadowsocks.Method) {
		c := newClient(method, "192.0.2.10:1000")
		back := &socket{clients: []*client{c}}
		arrive := func(payload string) {
			if err := server.NewPacket(context.Background(), back, c.datagram(t, payload, destination), M.Metadata{Source: c.source}); err != nil {
				t.Fatal(err)
			}
		}
		expect := func(conn N.PacketConn, payload string) {
			t.Helper()
			buffer := buf.NewSize(65535)
			defer buffer.Release()
			if _, err := conn.ReadPacket(buffer); err != nil || string(buffer.Bytes()) != payload {
				t.Fatalf("read %q, %v instead of %q", buffer.Bytes(), err, payload)
			}
		}
		arrive("one")
		first := <-handler.opened
		expect(first, "one")
		first.Close()
		firstEnd, _ := handler.ended.LoadAndDelete(c.source.String())
		if answer(first) == nil {
			t.Error("the ended session still sends")
		}
		arrive("two")
		second := <-handler.opened
		expect(second, "two")
		close(firstEnd.(chan struct{}))
		time.Sleep(50 * time.Millisecond)
		arrive("three")
		expect(second, "three")
		if _, err := first.ReadPacket(buf.NewSize(65535)); err == nil {
			t.Error("the ended session still reads")
		}
		handler.end(c.source)
	})
}

// The client's address changes: its router gave its idle flow up, or it has
// left the Wi-Fi. A session of Shadowsocks 2022 has a name of its own and goes
// on, so its answers have to follow.
func TestAnswersFollowTheClient(t *testing.T) {
	servers(t, func(t *testing.T, server packetServer, handler *sessions, method shadowsocks.Method) {
		if _, isNew := server.(*shadowaead_2022.MultiService[int]); !isNew {
			t.Skip("the address is what tells sessions apart")
		}
		before := newClient(method, "192.0.2.10:1000")
		after := &client{source: M.ParseSocksaddr("192.0.2.99:2000"), conn: before.conn, wire: before.wire}
		back := &socket{clients: []*client{after}}
		for _, c := range []*client{before, after} {
			if err := server.NewPacket(context.Background(), back, c.datagram(t, "hello", destination), M.Metadata{Source: c.source}); err != nil {
				t.Fatal(err)
			}
		}
		conn := <-handler.opened
		defer handler.end(before.source)
		if err := answer(conn); err != nil {
			t.Fatal(err)
		}
		if back.calls != 1 || back.lost != 0 {
			t.Fatal("the answer went to where the client was before")
		}
	})
}
