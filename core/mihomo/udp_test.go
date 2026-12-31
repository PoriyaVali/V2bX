package mihomo

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/format"
	C "github.com/metacubex/mihomo/constant"
	S "github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/transport/trojan"
	"github.com/metacubex/sing-vmess/vless"
	"github.com/metacubex/sing/common/logger"
	metaM "github.com/metacubex/sing/common/metadata"
)

// udpKinds are the ways to a node's UDP: every protocol that carries any, and
// those that VLESS and VMess have besides. The client of plain VMess can take an
// answer only for one of its one destination.
var udpKinds = []struct {
	name, protocol string
	options        map[string]any
	named          string // what its client makes of an answer from a.test; "" if it cannot ask for a name
	one            bool
}{
	{name: "trojan", protocol: "trojan"}, // see TestTrojanDatagrams
	{name: "tuic", protocol: "tuic", named: "?06612e74657374"},
	{name: "hysteria2", protocol: "hysteria2", named: "a.test"},
	{name: "anytls", protocol: "anytls", named: ":"},
	{name: "vless", protocol: "vless", named: "a.test"},
	{name: "vless, packetaddr", protocol: "vless", options: map[string]any{"packet-encoding": "packetaddr"}},
	{name: "vmess", protocol: "vmess", one: true},
	{name: "vmess, xudp", protocol: "vmess", options: map[string]any{"packet-encoding": "xudp"}, named: "a.test"},
	{name: "vmess, packetaddr", protocol: "vmess", options: map[string]any{"packet-encoding": "packetaddr"}},
	{name: "vmess, smux", protocol: "vmess", options: map[string]any{"smux": map[string]any{"enabled": true, "protocol": "smux"}}, named: "a.test"},
	{name: "mieru", protocol: "mieru", named: "127.0.0.1"},
	{name: "sudoku", protocol: "sudoku", named: "127.0.0.1"},
	{name: "snell", protocol: "snell", named: "127.0.0.1"},
	{name: "shadowquic", protocol: "shadowquic", named: "a.test"},
	{name: "socks5", protocol: "socks5", named: "127.0.0.1"},
	{name: "trusttunnel", protocol: "trusttunnel"},
}

// udpMirror tells whoever sends it a datagram where that came from.
func udpMirror(t *testing.T) *net.UDPAddr {
	t.Helper()
	c := listenUDP(t)
	go func() {
		b := make([]byte, 65535)
		for {
			_, from, e := c.ReadFromUDPAddrPort(b)
			if e != nil {
				return
			}
			_, _ = c.WriteToUDPAddrPort([]byte(from.String()), from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr)
}

// localNames has every name below .test lead to this host.
func localNames(_ context.Context, _, host string) ([]netip.Addr, error) {
	if strings.HasSuffix(host, ".test") {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return nil, errors.New("no such host")
}

func openPackets(t *testing.T, p C.Proxy, first net.Addr) C.PacketConn {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	m := metadata(t, first.String())
	m.NetWork = C.UDP
	pc, e := p.ListenPacketContext(ctx, m)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = pc.Close() })
	return pc
}

// All that comes through an association leaves from one port, wherever it goes,
// and whoever learns of that port gets through to the client. Games and calls
// find each other that way. An answer says whom it is from: by name, if that is
// how the client asked, and if its protocol's clients take that.
func TestAssociationsKeepOnePort(t *testing.T) {
	for _, kind := range udpKinds {
		t.Run(kind.name, func(t *testing.T) {
			c, info, _ := fixture(t, kind.protocol, []panel.UserInfo{subscriber})
			n, _ := c.get(t.Name())
			n.lookup = localNames
			first, second, stranger := udpMirror(t), udpMirror(t), listenUDP(t)
			pc := openPackets(t, client(t, info, subscriber, kind.options), first)
			read := func() (string, string) {
				t.Helper()
				b := make([]byte, 2048)
				_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
				count, from, e := pc.ReadFrom(b)
				if e != nil {
					t.Fatal(e)
				}
				return string(b[:count]), from.String()
			}
			ask := func(to net.Addr) (string, string) {
				t.Helper()
				if _, e := pc.WriteTo([]byte("where from?"), to); e != nil {
					t.Fatal(e)
				}
				return read()
			}
			port, from := ask(first)
			if from != first.String() {
				t.Fatalf("%s answered as %s", first, from)
			}
			if kind.one {
				if _, e := stranger.WriteToUDPAddrPort([]byte("forged"), netip.MustParseAddrPort(port)); e != nil {
					t.Fatal(e)
				}
				if answer, _ := ask(first); answer != port {
					t.Fatalf("the client was given %q for an answer", answer)
				}
				return
			}
			if again, from := ask(second); again != port || from != second.String() {
				t.Fatalf("to %s from %s, and to %s, known as %s, from %s", first, port, second, from, again)
			}
			if _, e := stranger.WriteToUDPAddrPort([]byte("hello"), netip.MustParseAddrPort(port)); e != nil {
				t.Fatal(e)
			}
			if payload, from := read(); payload != "hello" || from != stranger.LocalAddr().String() {
				t.Fatalf("%q from %s", payload, from)
			}
			if kind.named == "" {
				return
			}
			for range 2 {
				name := longAddress(fmt.Sprint("a.test:", second.Port))
				if again, from := ask(name); again != port || !strings.HasPrefix(from, kind.named) || !strings.HasSuffix(from, fmt.Sprint(":", second.Port)) {
					t.Fatalf("%s was asked from %s and answered as %s", name, again, from)
				}
				// The last of the names for an address is the one that counts.
				if again, from := ask(second); again != port || from != second.String() {
					t.Fatalf("%s was asked from %s and answered as %s", second, again, from)
				}
			}
		})
	}
}

// Trojan's own frames. Its associations ended at the first name, and at the
// first datagram that is larger than what some clients cut.
func TestTrojanDatagrams(t *testing.T) {
	c, info, _ := fixture(t, "trojan", []panel.UserInfo{subscriber})
	n, _ := c.get(t.Name())
	n.lookup = localNames
	conn, e := tls.Dial("tcp", fmt.Sprint("127.0.0.1:", info.Common.ServerPort), &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	peer := listenUDP(t)
	port := peer.LocalAddr().(*net.UDPAddr).Port
	if e = trojan.WriteHeader(conn, trojan.Key(subscriber.Uuid), trojan.CommandUDP, S.ParseAddr("0.0.0.0:0")); e != nil {
		t.Fatal(e)
	}
	pc := trojan.NewPacketConn(conn)
	b := make([]byte, 65535)
	for _, to := range []string{fmt.Sprint("a.test:", port), peer.LocalAddr().String(), fmt.Sprint("b.test:", port)} {
		for _, size := range []int{5, 1400, 8193, 60000} {
			payload := bytes.Repeat([]byte{byte(size)}, size)
			frame := binary.BigEndian.AppendUint16(append([]byte(nil), S.ParseAddr(to)...), uint16(size))
			if _, e = conn.Write(append(append(frame, "\r\n"...), payload...)); e != nil {
				t.Fatal(e)
			}
			_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
			count, from, e := peer.ReadFrom(b)
			if e != nil || !bytes.Equal(b[:count], payload) {
				t.Fatalf("%d bytes to %s arrived as %d: %v", size, to, count, e)
			}
			// The client gets what it takes, and never a part.
			for _, answer := range [][]byte{payload, []byte("the last")} {
				if _, e = peer.WriteTo(answer, from); e != nil {
					t.Fatal(e)
				}
			}
			for {
				data, _, from, e := pc.WaitReadPacket()
				if e != nil {
					t.Fatalf("after %d bytes to %s: %v", size, to, e)
				}
				if from.String() != to {
					t.Fatalf("%s answered as %s", to, from)
				}
				if string(data) == "the last" {
					break
				}
				if size > 8192 || !bytes.Equal(data, payload) {
					t.Fatalf("%d bytes of %d", len(data), size)
				}
			}
		}
	}
}

// Plain VLESS says nowhere whom a datagram is from, as Xray's clients use it
// for port 53 and 443. Its client gets those of its destination.
func TestPlainVLESSAnswers(t *testing.T) {
	c, info, _ := fixture(t, "vless", []panel.UserInfo{subscriber})
	n, _ := c.get(t.Name())
	n.lookup = localNames
	mirror, stranger := udpMirror(t), listenUDP(t)
	for _, to := range []string{mirror.String(), fmt.Sprint("a.test:", mirror.Port)} {
		conn, e := net.Dial("tcp", fmt.Sprint("127.0.0.1:", info.Common.ServerPort))
		if e != nil {
			t.Fatal(e)
		}
		defer conn.Close()
		client, e := vless.NewClient(subscriber.Uuid, "", logger.NOP())
		if e != nil {
			t.Fatal(e)
		}
		pc, e := client.DialPacketConn(conn, metaM.ParseSocksaddr(to))
		if e != nil {
			t.Fatal(e)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 128)
		for i := range 3 {
			if _, e = pc.Write([]byte("where from?")); e != nil {
				t.Fatal(e)
			}
			count, e := pc.Read(b)
			if e != nil {
				t.Fatal(e)
			}
			port, e := netip.ParseAddrPort(string(b[:count]))
			if e != nil {
				t.Fatalf("answer %d of %s: %q", i, to, b[:count])
			}
			if _, e = stranger.WriteToUDPAddrPort([]byte("forged"), port); e != nil {
				t.Fatal(e)
			}
		}
	}
}

// udpState is what the node has of its clients' associations.
func (n *node) udpState() (associations, flows int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.udp), len(n.flows)
}

// patient has the node keep idle associations as long as it does by default. It
// serves already, with a goroutine for each client.
func (n *node) patient() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.config.UDPTimeout = 120
}

// 🔴 An association that its client had closed stayed for as long as an idle one
// may, two minutes, and counted for the user's connection limit all that time.
func TestAssociationsEndWithTheirClient(t *testing.T) {
	for _, kind := range udpKinds {
		t.Run(kind.name, func(t *testing.T) {
			if kind.protocol == "hysteria2" {
				t.Skip("Hysteria 2 does not tell when a session ends")
			}
			c, info, _ := fixture(t, kind.protocol, []panel.UserInfo{subscriber})
			n, _ := c.get(t.Name())
			n.patient()
			p, mirror := client(t, info, subscriber, kind.options), udpMirror(t)
			for i := range 3 {
				pc := openPackets(t, p, mirror)
				if _, e := pc.WriteTo([]byte("where from?"), mirror); e != nil {
					t.Fatal(e)
				}
				_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, _, e := pc.ReadFrom(make([]byte, 2048)); e != nil {
					t.Fatalf("association %d: %v", i, e)
				}
				if associations, _ := n.udpState(); associations != 1 {
					t.Fatalf("%d associations of one", associations)
				}
				_ = pc.Close()
				await(t, func() bool { associations, _ := n.udpState(); return associations == 0 })
			}
		})
	}
}

// testPacket comes from a client that no protocol stands between.
type testPacket struct {
	ctx     context.Context
	source  string
	payload []byte
	answer  func(payload []byte, from net.Addr)
}

func (p *testPacket) Data() []byte             { return p.payload }
func (p *testPacket) Drop()                    {}
func (p *testPacket) LocalAddr() net.Addr      { return longAddress(p.source) }
func (p *testPacket) Context() context.Context { return p.ctx }
func (p *testPacket) WriteBack(b []byte, from net.Addr) (int, error) {
	if p.answer != nil {
		p.answer(b, from)
	}
	return len(b), nil
}

// packetNode is a node with a user, for whom send has a datagram go out, as from
// the association that source names.
func packetNode(t *testing.T) (n *node, send func(source, to string, payload []byte)) {
	t.Helper()
	c, _, _ := fixture(t, "socks5", []panel.UserInfo{subscriber})
	n, _ = c.get(t.Name())
	n.lookup = localNames
	name := ""
	for name = range n.users {
	}
	tunnel := &nodeTunnel{node: n, generation: n.generation}
	return n, func(source, to string, payload []byte) {
		m := metadata(t, to)
		m.NetWork, m.InUser, m.SrcIP, m.SrcPort = C.UDP, name, netip.MustParseAddr("192.0.2.1"), 1024
		tunnel.HandleUDPPacket(&testPacket{ctx: t.Context(), source: source, payload: payload}, m)
	}
}

// only is the node's one association.
func (n *node) only(t *testing.T) *association {
	t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, a := range n.udp {
		if len(n.udp) == 1 {
			return a
		}
	}
	t.Fatalf("%d associations", len(n.udp))
	return nil
}

func receive(t *testing.T, c *net.UDPConn) string {
	t.Helper()
	b := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	count, _, e := c.ReadFrom(b)
	if e != nil {
		t.Fatal(e)
	}
	return string(b[:count])
}

// Who talks to a thousand peers has one socket for it, and the node remembers a
// bounded number of them.
func TestManyDestinationsShareASocket(t *testing.T) {
	n, send := packetNode(t)
	peer := listenUDP(t)
	port := peer.LocalAddr().(*net.UDPAddr).Port
	send("client", peer.LocalAddr().String(), []byte("first"))
	receive(t, peer)
	a := n.only(t)
	socket := a.socket
	for i := range 5000 {
		send("client", fmt.Sprintf("127.0.%d.%d:9", 1+i/250, 1+i%250), []byte("anyone there?"))
		if i%10 == 0 {
			send("client", fmt.Sprintf("n%d.test:%d", i, port), []byte("a name"))
			receive(t, peer)
		}
	}
	send("client", peer.LocalAddr().String(), []byte("last"))
	if got := receive(t, peer); got != "last" {
		t.Fatalf("%q", got)
	}
	if again := n.only(t); again != a || a.socket != socket {
		t.Fatal("the association was replaced")
	}
	a.upload.Lock()
	defer a.upload.Unlock()
	if known := len(a.recent) + len(a.older); known > 2*maxRoutes || len(a.names) > known {
		t.Fatalf("%d destinations are known, %d of them by name", known, len(a.names))
	}
}

// What waits for a name goes out in its order once that is found, and is bounded.
// Nothing else waits for it.
func TestDatagramsWaitForTheirName(t *testing.T) {
	n, send := packetNode(t)
	found := make(chan struct{})
	n.lookup = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if host == "slow.test" {
			<-found
		}
		return localNames(ctx, network, host)
	}
	slow, prompt := listenUDP(t), listenUDP(t)
	to := fmt.Sprint("slow.test:", slow.LocalAddr().(*net.UDPAddr).Port)
	for i := range 2 * maxWaiting {
		send("client", to, []byte(fmt.Sprint(i)))
	}
	send("client", prompt.LocalAddr().String(), []byte("prompt"))
	if got := receive(t, prompt); got != "prompt" {
		t.Fatalf("%q", got)
	}
	if queued := n.queuedBytes.Load(); queued != 10+2*(maxWaiting-10) {
		t.Fatalf("%d bytes wait", queued)
	}
	close(found)
	for i := range maxWaiting {
		if got := receive(t, slow); got != fmt.Sprint(i) {
			t.Fatalf("datagram %d is %q", i, got)
		}
	}
	await(t, func() bool { return n.queuedBytes.Load() == 0 })
	send("client", to, []byte("known"))
	if got := receive(t, slow); got != "known" {
		t.Fatalf("%q", got)
	}
}

// A destination that is refused, or not found, costs a lookup now and then, not
// one for each datagram, and the association goes on.
func TestRefusedDestinationsDoNotEndAnAssociation(t *testing.T) {
	n, send := packetNode(t)
	var lookups atomic.Int64
	n.lookup = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		lookups.Add(1)
		return localNames(ctx, network, host)
	}
	if e := n.limiter.UpdateRule(&panel.Rules{Domain: []string{"domain:blocked.test"}}); e != nil {
		t.Fatal(e)
	}
	peer := listenUDP(t)
	port := peer.LocalAddr().(*net.UDPAddr).Port
	reaches := func() {
		t.Helper()
		send("client", peer.LocalAddr().String(), []byte("still there"))
		if got := receive(t, peer); got != "still there" {
			t.Fatalf("%q", got)
		}
	}
	reaches()
	a := n.only(t)
	refused := func(host string) (until time.Duration) {
		await(t, func() bool {
			a.upload.Lock()
			defer a.upload.Unlock()
			r := a.recent[target{host: host, port: uint16(port)}]
			until = r.refused - a.now()
			return !r.looking && until > 0
		})
		return until
	}
	for host, patience := range map[string]time.Duration{"missing.example": failedAgain, "blocked.test": blockedAgain} {
		lookups.Store(0)
		for range 20 {
			send("client", fmt.Sprint(host, ":", port), []byte("nobody gets this"))
		}
		if until := refused(host); until > patience || until < patience/2 {
			t.Fatalf("%s is looked at again in %v", host, until)
		}
		if count := lookups.Load(); count != map[string]int64{"missing.example": 1}[host] {
			t.Fatalf("%d lookups of %s", count, host)
		}
		reaches()
	}
	if n.only(t) != a {
		t.Fatal("the association was replaced")
	}
	time.Sleep(failedAgain)
	send("client", fmt.Sprint("missing.example:", port), []byte("nobody gets this"))
	await(t, func() bool { return lookups.Load() == 1 })
}

// What the user's speed limit holds back leaves in its order, and holds up nobody.
func TestLimitedDatagramsKeepTheirOrder(t *testing.T) {
	n, send := packetNode(t)
	peer := listenUDP(t)
	_ = peer.SetReadBuffer(4 << 20)
	if e := n.limiter.UpdateDynamicSpeedLimit(n.tag, subscriber.Uuid, 1, time.Now().Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	// 64 KB are there at once. What does not fit into the queue then is lost.
	const size, count = 1000, 400
	started := time.Now()
	for i := range count {
		send("client", peer.LocalAddr().String(), binary.BigEndian.AppendUint32(make([]byte, 0, size), uint32(i))[:size])
	}
	if took := time.Since(started); took > 500*time.Millisecond {
		t.Fatalf("the client was held up for %v", took)
	}
	b, last, got := make([]byte, 2048), -1, 0
	for {
		_ = peer.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		size, _, e := peer.ReadFrom(b)
		if e != nil {
			break
		}
		if i := int(binary.BigEndian.Uint32(b)); size != 1000 || i <= last {
			t.Fatalf("datagram %d of %d bytes comes after %d", i, size, last)
		} else {
			last = i
		}
		got++
	}
	if at := 65536/1000 + maxWaiting; got < at-1 || got > at+60 {
		t.Fatalf("%d datagrams arrived", got)
	}
	await(t, func() bool { return n.queuedBytes.Load() == 0 })
	key := format.UserTag(n.tag, subscriber.Uuid)
	if n.limiter.RateLimiter(key).Take(1<<30) == 0 {
		t.Fatal("there was no limit")
	}
}

// Datagrams that come at once for an association nobody has made yet make one.
func TestOneAssociationForDatagramsAtOnce(t *testing.T) {
	n, send := packetNode(t)
	peer := listenUDP(t)
	for i := range 20 {
		source := fmt.Sprint("client ", i)
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { send(source, peer.LocalAddr().String(), []byte("hello")) })
		}
		wg.Wait()
		ports := map[string]bool{}
		for range 8 {
			_ = peer.SetReadDeadline(time.Now().Add(3 * time.Second))
			_, from, e := peer.ReadFrom(make([]byte, 128))
			if e != nil {
				t.Fatal(e)
			}
			ports[from.String()] = true
		}
		if len(ports) != 1 {
			t.Fatalf("one association sent from %v", ports)
		}
	}
	if associations, flows := n.udpState(); associations != 20 || flows != 20 {
		t.Fatalf("%d associations and %d flows of 20", associations, flows)
	}
	// They are idle now. The fixture's timeout is two seconds.
	await(t, func() bool { associations, flows := n.udpState(); return associations == 0 && flows == 0 })
	if left := n.queuedBytes.Load(); left != 0 {
		t.Fatalf("%d bytes wait for nobody", left)
	}
}

// A device asks its name server from a new port each time.
func TestNameServerAssociationsEndSooner(t *testing.T) {
	n, send := packetNode(t)
	n.patient()
	peer := listenUDP(t)
	send("client", "127.0.0.1:53", []byte("a question"))
	a := n.only(t)
	if patience := a.patience(); patience != dnsTimeout {
		t.Fatalf("it waits for %v", patience)
	}
	send("client", peer.LocalAddr().String(), []byte("anything else"))
	if patience := a.patience(); patience != 2*time.Minute {
		t.Fatalf("it waits for %v", patience)
	}
}

// The address that a node sends from decides which of a name's it can reach.
func TestDestinationOfTheSendingAddressFamily(t *testing.T) {
	n, _ := packetNode(t)
	four, six := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")
	both := []netip.Addr{six, four}
	for _, c := range []struct {
		from      string
		addresses []netip.Addr
		want      netip.Addr
	}{
		// With no other to try when a datagram is lost, it is IPv4.
		{"", both, four}, {"", []netip.Addr{six}, six}, {"", []netip.Addr{four, six}, four},
		{"127.0.0.1", both, four}, {"::1", both, six},
	} {
		n.options.SendIP = c.from
		n.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return c.addresses, nil }
		if got, e := n.address(t.Context(), target{host: "a.test", port: 53}); e != nil || got != c.want {
			t.Errorf("from %q to one of %v: %v, %v", c.from, c.addresses, got, e)
		}
	}
	n.options.SendIP = ""
}

// Nobody listens at the name's IPv6 address, which the system names first.
func TestDatagramsToANameOfBothFamilies(t *testing.T) {
	n, send := packetNode(t)
	n.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")}, nil
	}
	peer := listenUDP(t)
	send("client", fmt.Sprintf("a.test:%d", peer.LocalAddr().(*net.UDPAddr).Port), []byte("hello"))
	if got := receive(t, peer); got != "hello" {
		t.Fatalf("%q", got)
	}
}
