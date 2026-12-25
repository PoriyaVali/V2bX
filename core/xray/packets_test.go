package xray

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/internal/udpecho"
	"github.com/sagernet/sing-shadowsocks"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing-shadowsocks/shadowaead_2022"
	B "github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	coreConf "github.com/xtls/xray-core/infra/conf"
)

func init() { udpecho.AskNameServer() }

func startNameServer(t *testing.T) *udpecho.NameServer {
	t.Helper()
	s, err := udpecho.ListenNames()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func echoPort(t *testing.T) uint16 {
	t.Helper()
	server, err := udpecho.Listen()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server.LocalAddr().(*net.UDPAddr).AddrPort().Port()
}

// packetSession is a UDP session of a Shadowsocks client with a node.
type packetSession struct {
	t    *testing.T
	raw  net.Conn
	conn N.NetPacketConn
}

func openSession(t *testing.T, port int) *packetSession {
	t.Helper()
	m, err := shadowaead.New("aes-128-gcm", nil, e2eUUID)
	if err != nil {
		t.Fatal(err)
	}
	raw := dialNode(t, port)
	return &packetSession{t, raw, m.DialPacketConn(raw)}
}

func dialNode(t *testing.T, port int) net.Conn {
	t.Helper()
	raw, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	return raw
}

func (s *packetSession) send(data string, host string, port uint16) {
	s.t.Helper()
	b := B.NewSize(1024 + len(data))
	b.Resize(512, 0)
	b.WriteString(data)
	if err := s.conn.WritePacket(b, M.ParseSocksaddrHostPort(host, port)); err != nil {
		s.t.Fatal(err)
	}
}

// receive returns the next answer, and what the node says it is from.
func (s *packetSession) receive(wait time.Duration) (data, from string, err error) {
	b := B.NewPacket()
	defer b.Release()
	_ = s.raw.SetReadDeadline(time.Now().Add(wait))
	source, err := s.conn.ReadPacket(b)
	return string(b.Bytes()), source.String(), err
}

// ask sends a datagram, and wants it back from where it went.
func (s *packetSession) ask(data, host string, port uint16) error {
	s.t.Helper()
	s.send(data, host, port)
	got, from, err := s.receive(2 * time.Second)
	want := net.JoinHostPort(host, fmt.Sprint(port))
	switch {
	case err != nil:
		return fmt.Errorf("%.20q to %s: %w", data, want, err)
	case got != data:
		return fmt.Errorf("%.20q to %s: %.20q came", data, want, got)
	case from != want:
		return fmt.Errorf("%.20q to %s was answered by %s", data, want, from)
	}
	return nil
}

// 🔴 A session knew only the first name that its client used, and gave that for
// whatever came from the address behind it. A second name for the same address,
// or that itself, was answered by the first one, which no app takes for its
// answer.
func TestPackets_ToNames(t *testing.T) {
	names, first, second := startNameServer(t), echoPort(t), echoPort(t)
	_, _, port := xrayNode(t, 0)
	for opening, order := range map[string][]string{
		"a name":     {"one.test", "two.test", "127.0.0.1", "one.test", "127.0.0.1"},
		"an address": {"127.0.0.1", "three.test", "four.test", "127.0.0.1", "three.test"},
	} {
		s := openSession(t, port)
		for round := range 5 {
			for i, host := range order {
				for _, port := range []uint16{first, second} {
					if err := s.ask(fmt.Sprint(opening, round, i, port), host, port); err != nil {
						t.Fatalf("a session that began with %s: %v", opening, err)
					}
				}
			}
		}
	}
	for _, name := range []string{"one.test", "two.test", "three.test", "four.test"} {
		if n := names.Asked(name); n > 2 { // for either port
			t.Errorf("%s was looked up %d times", name, n)
		}
	}
}

// 🔴 The session waited for each lookup: with a name server that says nothing
// about one name, for as long as that takes to give up.
func TestPackets_ALookupHoldsUpNothingElse(t *testing.T) {
	startNameServer(t)
	echo := echoPort(t)
	_, _, port := xrayNode(t, 0)
	for _, first := range []string{"silent.test", "127.0.0.1"} {
		s := openSession(t, port)
		if first != "silent.test" {
			if err := s.ask("opens", first, echo); err != nil {
				t.Fatal(err)
			}
		}
		s.send("waits", "silent.test", echo)
		for _, host := range []string{"127.0.0.1", "other.test"} {
			if err := s.ask("goes on", host, echo); err != nil {
				t.Errorf("a session that began with %s: %v", first, err)
			}
		}
	}
}

// 🔴 A datagram that could not leave ended the session it came in, with all that
// the client had there: one to IPv6 on a node without it, to port 0, or to a
// name that does not exist.
func TestPackets_WhatCannotLeaveIsLost(t *testing.T) {
	names, echo := startNameServer(t), echoPort(t)
	_, _, port := xrayNode(t, 0)
	nowhere := []struct {
		host string
		port uint16
	}{{"2001:db8::1", 53}, {"127.0.0.1", 0}, {"nowhere.test", echo}, {"0.0.0.0", 0}, {"255.255.255.255", 9}}
	for _, first := range nowhere {
		s := openSession(t, port)
		s.send("lost", first.host, first.port)
		for i := range 3 {
			if err := s.ask(fmt.Sprint("goes on ", i), "127.0.0.1", echo); err != nil {
				t.Fatalf("a session that began with %s port %d: %v", first.host, first.port, err)
			}
			for _, to := range nowhere {
				s.send("lost", to.host, to.port)
			}
		}
		if err := s.ask("still", "somewhere.test", echo); err != nil {
			t.Fatalf("a session that began with %s port %d: %v", first.host, first.port, err)
		}
	}
	if n := names.Asked("nowhere.test"); n > len(nowhere) {
		t.Errorf("a name that does not exist was looked up %d times", n)
	}
}

// 🔴 A session whose first datagram went where the node lets nobody go was dead
// for a minute or more, for whatever came after it. Only that datagram is
// refused, and what comes from such an address, whether the client asks for it by
// address or by a name that leads there.
func TestPackets_ABlockedDestinationLosesOnlyItsOwn(t *testing.T) {
	startNameServer(t)
	echo := echoPort(t)
	blocked, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
	if err != nil {
		t.Skip(err)
	}
	defer blocked.Close()
	reached := make(chan string, 16)
	go func() {
		b := make([]byte, 2048)
		for {
			n, _, err := blocked.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			reached <- string(b[:n])
		}
	}()
	x, tag, port := xrayNode(t, 0)
	if err := x.removeOutbound(tag); err != nil {
		t.Fatal(err)
	}
	settings := json.RawMessage(`{"finalRules":[{"action":"allow","ip":["127.0.0.1"]},{"action":"block","ip":["127.0.0.0/8","10.0.0.0/8"]}]}`)
	ob, err := (&coreConf.OutboundDetourConfig{Protocol: "freedom", Tag: tag, Settings: &settings}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if err := x.addOutbound(ob); err != nil {
		t.Fatal(err)
	}
	private := blocked.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, first := range []string{private.Addr().String(), "mixed.test"} {
		s := openSession(t, port)
		s.send("refused", first, private.Port())
		for i := range 3 {
			if err := s.ask(fmt.Sprint("goes on ", i), "127.0.0.1", echo); err != nil {
				t.Fatalf("a session that began with %s: %v", first, err)
			}
			s.send("refused", private.Addr().String(), private.Port())
			s.send("refused", "mixed.test", echo) // 127.0.0.1 and 10.0.0.1
		}
		if data, from, err := s.receive(200 * time.Millisecond); err == nil {
			t.Errorf("%q came from %s", data, from)
		}
	}
	select {
	case data := <-reached:
		t.Errorf("%q reached a blocked address", data)
	default:
	}
}

// A datagram may be as large as Xray's buffers, 8 KB, and those behind it are
// still whole. Larger ones are lost, not cut.
func TestPackets_OfAllSizes(t *testing.T) {
	startNameServer(t)
	echo := echoPort(t)
	_, _, port := xrayNode(t, 0)
	s := openSession(t, port)
	for _, size := range []int{1, 1200, 2047, 2048, 2049, 7000, 8100, 9000, 20000, 60000, 10} {
		data := strings.Repeat("a", size-1) + "z"
		for _, host := range []string{"127.0.0.1", "one.test"} {
			if size > buf.Size {
				s.send(data, host, echo)
			} else if err := s.ask(data, host, echo); err != nil {
				t.Errorf("%d bytes: %v", size, err)
			}
		}
	}
}

// 🔴 What a client sent at once was read datagram by datagram, and 16 KB of it
// waited for the session: a fast client lost a third of its uploads. Everybody
// on the node shares that socket.
func TestPackets_ABurstArrives(t *testing.T) {
	const count, size = 300, 1200
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = server.SetReadBuffer(4 << 20)
	_, _, port := xrayNode(t, 0)
	s := openSession(t, port)
	to := server.LocalAddr().(*net.UDPAddr).AddrPort()
	for i := range count {
		s.send(fmt.Sprintf("%0*d", size, i), to.Addr().String(), to.Port())
	}
	b, arrived := make([]byte, 2*size), 0
	for {
		_ = server.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := server.ReadFromUDPAddrPort(b)
		if err != nil {
			break
		}
		if number, err := strconv.Atoi(string(b[:n])); err != nil || n != size || number >= count {
			t.Fatalf("%.30q... came", b[:n])
		}
		arrived++
	}
	if arrived < count {
		t.Errorf("%d datagrams of %d arrived", arrived, count)
	}
}

// What strangers send leaves nothing behind.
func TestPackets_OfStrangersLeaveNothing(t *testing.T) {
	_, _, port := xrayNode(t, 0)
	echo := echoPort(t)
	before := runtime.NumGoroutine()
	for range 100 {
		if _, err := dialNode(t, port).Write([]byte(strings.Repeat("stranger", 20))); err != nil {
			t.Fatal(err)
		}
	}
	goroutinesFallTo(t, before+10)
	if err := openSession(t, port).ask("a user", "127.0.0.1", echo); err != nil {
		t.Error(err)
	}
}

func goroutinesFallTo(t *testing.T, most int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > most; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines, not %d", runtime.NumGoroutine(), most)
		}
	}
}

// 🔴 Each session of a node that was removed kept its goroutine, and what that
// held, for good: whoever looked for idle ones was gone with the node.
func TestPackets_SessionsEndWithTheirNode(t *testing.T) {
	echo := echoPort(t)
	for _, cipher := range []string{"aes-128-gcm", "2022-blake3-aes-128-gcm"} {
		t.Run(cipher, func(t *testing.T) {
			x, tag, port := xrayNodeWith(t, 0, func(info *panel.NodeInfo) { setCipher(info, cipher) })
			before := runtime.NumGoroutine()
			for range 20 {
				raw := dialNode(t, port)
				s := &packetSession{t, raw, clientOf(t, cipher).DialPacketConn(raw)}
				if err := s.ask("opens", "127.0.0.1", echo); err != nil {
					t.Fatal(err)
				}
			}
			if n := runtime.NumGoroutine(); n < before+20 {
				t.Fatalf("%d goroutines with 20 sessions, %d without", n, before)
			}
			if err := x.DelNode(tag); err != nil {
				t.Fatal(err)
			}
			goroutinesFallTo(t, before+2)
		})
	}
}

// movingConn is a client's socket, which is another one after a move.
type movingConn struct {
	net.Conn
	latest net.Conn
}

func (c *movingConn) Read(b []byte) (int, error)        { return c.latest.Read(b) }
func (c *movingConn) Write(b []byte) (int, error)       { return c.latest.Write(b) }
func (c *movingConn) SetReadDeadline(t time.Time) error { return c.latest.SetReadDeadline(t) }

// 🔴 The answers of a Shadowsocks 2022 session went to the address that it began
// at, although its client was at another one by now: behind a NAT that forgets a
// quiet client, or on another network.
func TestPackets_OfAClientThatMoves(t *testing.T) {
	const cipher = "2022-blake3-aes-128-gcm"
	echo := echoPort(t)
	_, _, port := xrayNodeWith(t, 0, func(info *panel.NodeInfo) { setCipher(info, cipher) })
	raw := &movingConn{latest: dialNode(t, port)}
	s := &packetSession{t, raw, clientOf(t, cipher).DialPacketConn(raw)}
	for i := range 4 {
		for j := range 3 {
			if err := s.ask(fmt.Sprint("at the address ", i, j), "127.0.0.1", echo); err != nil {
				t.Fatal(err)
			}
		}
		raw.latest = dialNode(t, port)
	}
}

const serverKey2022 = "MDEyMzQ1Njc4OWFiY2RlZg=="

func setCipher(info *panel.NodeInfo, cipher string) {
	info.Shadowsocks.Cipher = cipher
	if strings.HasPrefix(cipher, "2022") {
		info.Shadowsocks.ServerKey = serverKey2022
	}
}

func clientOf(t *testing.T, cipher string) shadowsocks.Method {
	t.Helper()
	if !strings.HasPrefix(cipher, "2022") {
		m, err := shadowaead.New(cipher, nil, e2eUUID)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	m, err := shadowaead_2022.NewWithPassword(cipher, serverKey2022+":"+base64.StdEncoding.EncodeToString([]byte(e2eUUID[:16])), nil)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// 🔴 Xray asked the machine's resolvers for each name that it connected to, past
// the node's own forwarder, which keeps answers and copes with lost packets.
func TestNamesAreLookedUpByTheNodesResolver(t *testing.T) {
	if xnet.DefaultResolver != net.DefaultResolver {
		t.Error("Xray has a resolver of its own")
	}
	names := startNameServer(t)
	_, echo, _ := net.SplitHostPort(echoServer(t))
	_, _, port := xrayNode(t, 0)
	conn, ok := dialThrough(t, port, "tcp.test:"+echo)
	if !ok {
		t.Fatal("a name was not reached")
	}
	conn.Close()
	if names.Asked("tcp.test") == 0 {
		t.Error("the node's resolver was not asked")
	}
}
