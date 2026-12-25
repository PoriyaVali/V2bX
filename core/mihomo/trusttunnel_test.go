package mihomo

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	vCore "github.com/PoriyaVali/V2bX/core"
	mhttp "github.com/metacubex/http"
	"github.com/metacubex/quic-go/http3"
	mtls "github.com/metacubex/tls"
	"golang.org/x/net/http2"
)

// tunnelClient speaks TrustTunnel as its own clients do. They differ from
// Mihomo's: they insist on ALPN, wait to be told that they are connected, and
// tell the flows of their one stream for datagrams apart by both addresses.
type tunnelClient struct {
	t       *testing.T
	version string
	send    func(method, authority string, header http.Header, body io.Reader) (*http.Response, error)
	user    panel.UserInfo
}

func newTunnelClient(t *testing.T, info *panel.NodeInfo, version string, user panel.UserInfo) *tunnelClient {
	t.Helper()
	c := &tunnelClient{t: t, version: version, user: user}
	server := &url.URL{Scheme: "https", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(info.Common.ServerPort)), Path: "/"}
	if version == "http3" {
		transport := &http3.Transport{TLSClientConfig: &mtls.Config{InsecureSkipVerify: true, ServerName: "localhost"}}
		t.Cleanup(func() { _ = transport.Close() })
		c.send = func(method, authority string, header http.Header, body io.Reader) (*http.Response, error) {
			r := &mhttp.Request{Method: method, URL: server, Host: authority, Header: mhttp.Header(header)}
			if body != nil {
				r.Body = io.NopCloser(body)
			}
			answer, e := transport.RoundTrip(r)
			if e != nil {
				return nil, e
			}
			return &http.Response{StatusCode: answer.StatusCode, Header: http.Header(answer.Header), Body: answer.Body}, nil
		}
		return c
	}
	transport := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}}
	t.Cleanup(transport.CloseIdleConnections)
	c.send = func(method, authority string, header http.Header, body io.Reader) (*http.Response, error) {
		r := &http.Request{Method: method, URL: server, Host: authority, Header: header}
		if body != nil {
			r.Body = io.NopCloser(body)
		}
		return transport.RoundTrip(r)
	}
	return c
}

func (c *tunnelClient) credentials() http.Header {
	return http.Header{"Proxy-Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(c.user.Uuid+":"+c.user.Uuid))}}
}

// tunnel is one CONNECT request, open in both directions.
type tunnel struct {
	*io.PipeWriter
	in io.ReadCloser
}

func (c *tunnelClient) connect(authority string) (*tunnel, *http.Response, error) {
	body, out := io.Pipe()
	answer, e := c.send(http.MethodConnect, authority, c.credentials(), body)
	if e != nil {
		return nil, nil, e
	}
	if answer.StatusCode != http.StatusOK {
		_ = answer.Body.Close()
		return nil, answer, nil
	}
	c.t.Cleanup(func() { _ = out.Close(); _ = answer.Body.Close() })
	return &tunnel{out, answer.Body}, answer, nil
}

func (c *tunnelClient) open(authority string) *tunnel {
	c.t.Helper()
	tunnel, answer, e := c.connect(authority)
	if e != nil {
		c.t.Fatal(e)
	}
	if tunnel == nil {
		c.t.Fatalf("%s was answered with %d", authority, answer.StatusCode)
	}
	return tunnel
}

// within fails the test when f takes longer than any of these should.
func within(t *testing.T, what string, f func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case e := <-done:
		if e != nil {
			t.Fatalf("%s: %v", what, e)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: nothing after five seconds", what)
	}
}

func (s *tunnel) echo(payload []byte) error {
	written := make(chan error, 1)
	go func() { _, e := s.Write(payload); written <- e }()
	back := make([]byte, len(payload))
	if _, e := io.ReadFull(s.in, back); e != nil {
		return e
	}
	if !bytes.Equal(back, payload) {
		return errors.New("the echo differs")
	}
	return <-written
}

func paddedAddress(a netip.AddrPort) (b [18]byte) {
	if a.Addr().Is4() {
		ip := a.Addr().As4()
		copy(b[12:], ip[:])
	} else {
		ip := a.Addr().As16()
		copy(b[:], ip[:])
	}
	binary.BigEndian.PutUint16(b[16:], a.Port())
	return b
}

func (s *tunnel) sendDatagram(from, to netip.AddrPort, application string, payload []byte) error {
	source, destination := paddedAddress(from), paddedAddress(to)
	b := binary.BigEndian.AppendUint32(nil, uint32(37+len(application)+len(payload)))
	b = append(append(append(b, source[:]...), destination[:]...), byte(len(application)))
	_, e := s.Write(append(append(b, application...), payload...))
	return e
}

func (s *tunnel) readDatagram() (from, to netip.AddrPort, payload []byte, e error) {
	var header [40]byte
	if _, e = io.ReadFull(s.in, header[:]); e != nil {
		return
	}
	payload = make([]byte, binary.BigEndian.Uint32(header[:])-36)
	_, e = io.ReadFull(s.in, payload)
	return tunnelEndpoint([18]byte(header[4:22])), tunnelEndpoint([18]byte(header[22:40])), payload, e
}

func TestTrustTunnelServesItsOwnClients(t *testing.T) {
	for _, version := range []string{"http2", "http3"} {
		t.Run(version, func(t *testing.T) {
			core, info, _ := fixture(t, "trusttunnel", []panel.UserInfo{subscriber})
			c := newTunnelClient(t, info, version, subscriber)
			target, destination := tcpEcho(t), udpEcho(t).(*net.UDPAddr).AddrPort()

			first, second := c.open(target), c.open(target)
			large := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
			within(t, "large echo", func() error { return first.echo(large) })
			within(t, "small echo", func() error { return second.echo([]byte("hello")) })

			// Two applications ask the same server, a third one asks from the
			// port of the first.
			datagrams := c.open("_udp2")
			one, two := netip.MustParseAddrPort("10.0.0.2:5000"), netip.MustParseAddrPort("[fd00::2]:5001")
			three := netip.MustParseAddrPort("10.0.0.3:5000")
			sent := map[netip.AddrPort]string{one: "from one", two: "from two", three: "from three"}
			for from, payload := range sent {
				if e := datagrams.sendDatagram(from, destination, "app "+payload, []byte(payload)); e != nil {
					t.Fatal(e)
				}
			}
			within(t, "answers", func() error {
				for range sent {
					from, to, payload, e := datagrams.readDatagram()
					if e != nil {
						return e
					}
					if from != destination || sent[to] != string(payload) || sent[to] == "" {
						return fmt.Errorf("%q from %v came for %v", payload, from, to)
					}
				}
				return nil
			})
			for _, size := range []int{0, 1, 1200, 16335, 16336, 40000, 65507} {
				payload := bytes.Repeat([]byte{byte(size)}, size)
				if e := datagrams.sendDatagram(one, destination, "", payload); e != nil {
					t.Fatal(e)
				}
				within(t, strconv.Itoa(size)+" bytes", func() error {
					_, to, back, e := datagrams.readDatagram()
					if e == nil && (to != one || !bytes.Equal(back, payload)) {
						e = fmt.Errorf("%d bytes came back for %v", len(back), to)
					}
					return e
				})
			}

			if _, answer, e := c.connect("_check"); e != nil || answer.StatusCode != http.StatusOK {
				t.Errorf("health check: %v, %v", answer, e)
			}
			// It is told why a destination was not reached, and goes on.
			closed, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			_ = closed.Close()
			_, answer, e := c.connect(closed.Addr().String())
			if e != nil || answer == nil || answer.StatusCode != http.StatusBadGateway || !strings.HasPrefix(answer.Header.Get("X-Warning"), "300") {
				t.Errorf("a closed port was answered with %+v, %v", answer, e)
			}
			for authority, status := range map[string]int{"_icmp": 501, "example.com": 400, "example.com:0": 400} {
				if _, answer, e = c.connect(authority); e != nil || answer.StatusCode != status {
					t.Errorf("%s was answered with %+v, %v", authority, answer, e)
				}
			}
			within(t, "echo after them", func() error { return second.echo([]byte("again")) })

			bytesOf := func() (up, down int64) {
				traffic, _ := core.GetUserTrafficSlice(t.Name(), false)
				for _, v := range traffic {
					up, down = up+v.Upload, down+v.Download
				}
				return
			}
			want := int64(len(large) + len("hello") + len("again") + len("from onefrom twofrom three") + 1 + 1200 + 16335 + 16336 + 40000 + 65507)
			await(t, func() bool { up, down := bytesOf(); return up >= want && down >= want })
			if up, down := bytesOf(); up != want || down != want {
				t.Errorf("billed %d and %d bytes of %d", up, down, want)
			}
		})
	}
}

// A tunnel ends in one direction at a time.
func TestTrustTunnelHalfClose(t *testing.T) {
	for _, version := range []string{"http2", "http3"} {
		t.Run(version, func(t *testing.T) {
			core, info, _ := fixture(t, "trusttunnel", []panel.UserInfo{subscriber})
			server, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer server.Close()
			go func() {
				conn, e := server.Accept()
				if e != nil {
					return
				}
				defer conn.Close()
				question, _ := io.ReadAll(conn)
				_, _ = conn.Write(append([]byte("answer to "), question...))
			}()
			tunnel := newTunnelClient(t, info, version, subscriber).open(server.Addr().String())
			_, _ = tunnel.Write([]byte("the question"))
			_ = tunnel.PipeWriter.Close()
			within(t, "answer", func() error {
				answer, e := io.ReadAll(tunnel.in)
				if e == nil && string(answer) != "answer to the question" {
					e = fmt.Errorf("%q", answer)
				}
				return e
			})
			await(t, func() bool { online, _ := core.OnlineDevices(t.Name()); return len(online) == 0 })
		})
	}
}

// The answer waits for the destination, which may take its time.
func TestTrustTunnelAnswersOnceConnected(t *testing.T) {
	for _, version := range []string{"http2", "http3"} {
		t.Run(version, func(t *testing.T) {
			proceed := make(chan struct{})
			_, info := lookupFixture(t, "trusttunnel", func(ctx context.Context, _, host string) ([]netip.Addr, error) {
				select {
				case <-proceed:
					return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			})
			_, port, _ := net.SplitHostPort(tcpEcho(t))
			c := newTunnelClient(t, info, version, subscriber)
			opened := make(chan error, 1)
			go func() {
				tunnel, answer, e := c.connect("slow.example:" + port)
				if e == nil && tunnel == nil {
					e = fmt.Errorf("answered with %d", answer.StatusCode)
				}
				if e == nil {
					e = tunnel.echo([]byte("hello"))
				}
				opened <- e
			}()
			select {
			case e := <-opened:
				t.Fatalf("answered before the destination was looked up: %v", e)
			case <-time.After(200 * time.Millisecond):
			}
			close(proceed)
			within(t, "connection", func() error { return <-opened })
			// One that never comes is reported as such: the fixture waits for
			// three seconds.
			_, info = lookupFixture(t, "trusttunnel", func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			})
			within(t, "timeout", func() error {
				_, answer, e := newTunnelClient(t, info, version, subscriber).connect("silent.example:80")
				if e == nil && (answer.StatusCode != http.StatusBadGateway || !strings.HasPrefix(answer.Header.Get("X-Warning"), "302")) {
					e = fmt.Errorf("%+v", answer)
				}
				return e
			})
		})
	}
}

type recordedAnswer struct {
	tunnelStream
	status int
	header http.Header
}

func (r *recordedAnswer) Respond(status int, header http.Header, _ bool) error {
	r.status, r.header = status, header
	return nil
}

func TestTrustTunnelFailuresTheClientsTellApart(t *testing.T) {
	dial := func(e error) error { return &net.OpError{Op: "dial", Err: e} }
	for warning, failures := range map[string][]error{
		"300": {dial(syscall.ECONNREFUSED), errors.New("no such host"), errGatewayDial, net.ErrClosed},
		"301": {dial(syscall.EHOSTUNREACH), errors.Join(dial(syscall.ENETUNREACH), dial(syscall.ECONNREFUSED))},
		"302": {dial(syscall.ETIMEDOUT), context.DeadlineExceeded, fmt.Errorf("lookup: %w", context.DeadlineExceeded)},
	} {
		for _, e := range failures {
			answer := &recordedAnswer{}
			c := &waitingConn{tunnelStream: answer}
			c.failed(e)
			if answer.status != 502 || !strings.HasPrefix(answer.header.Get("X-Warning"), warning) {
				t.Errorf("%v: answered with %d, %v", e, answer.status, answer.header)
			}
			if c.failed(errors.New("again")); c.connected() != nil || answer.status != 502 {
				t.Error("answered twice")
			}
		}
	}
	for status, e := range map[int]error{503: refusedError{reason: "device limit"}, 403: blockedError{"a rule"}} {
		answer := &recordedAnswer{}
		(&waitingConn{tunnelStream: answer}).failed(e)
		if answer.status != status {
			t.Errorf("%v: answered with %d", e, answer.status)
		}
	}
}

// Whoever is not a subscriber finds a web site, or with DecoySite off a proxy
// that wants a password. TrustTunnel's clients are told when theirs is wrong.
func TestTrustTunnelStrangers(t *testing.T) {
	stranger := panel.UserInfo{Id: 99, Uuid: "0f3c7a5e-8d41-4b2a-9c6e-2a7d1e4b9f30"}
	for _, site := range []bool{true, false} {
		core, info, options := fixture(t, "trusttunnel", nil)
		if !site {
			options.DecoySite = &site
			if e := core.DelNode(t.Name()); e != nil {
				t.Fatal(e)
			}
			if e := core.AddNode(t.Name(), info, options); e != nil {
				t.Fatal(e)
			}
		}
		addUsers(t, core, subscriber)
		visit := map[bool]int{true: http.StatusOK, false: http.StatusProxyAuthRequired}[site]
		proxied := map[bool]int{true: http.StatusMethodNotAllowed, false: http.StatusProxyAuthRequired}[site]
		check := func(version, what string, answer *http.Response, e error, status int) {
			t.Helper()
			if e != nil {
				t.Errorf("site %v, %s, %s: %v", site, version, what, e)
				return
			}
			body, e := io.ReadAll(answer.Body)
			_ = answer.Body.Close()
			if e != nil || answer.StatusCode != status || status == http.StatusOK && !bytes.Contains(body, []byte("<html")) {
				t.Errorf("site %v, %s, %s: %d, %d bytes, %v", site, version, what, answer.StatusCode, len(body), e)
			}
			if challenge := answer.Header.Get("Proxy-Authenticate"); (status == http.StatusProxyAuthRequired) != (challenge != "") {
				t.Errorf("site %v, %s, %s: status %d with challenge %q", site, version, what, status, challenge)
			}
		}
		for _, version := range []string{"http2", "http3"} {
			c := newTunnelClient(t, info, version, stranger)
			answer, e := c.send("GET", "localhost", http.Header{}, nil)
			check(version, "a visitor", answer, e, visit)
			answer, e = c.send("CONNECT", "example.com:443", http.Header{}, nil)
			check(version, "a proxy's client without credentials", answer, e, proxied)
			answer, e = c.send("GET", "localhost", newTunnelClient(t, info, version, subscriber).credentials(), nil)
			check(version, "a subscriber who asks for a page", answer, e, visit)
			for _, credentials := range []string{c.credentials().Get("Proxy-Authorization"), "Basic x", "Bearer " + subscriber.Uuid} {
				answer, e = c.send("CONNECT", "example.com:443", http.Header{"Proxy-Authorization": {credentials}}, nil)
				check(version, "credentials "+credentials, answer, e, http.StatusProxyAuthRequired)
			}
		}
		old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}, Timeout: 5 * time.Second}
		answer, e := old.Get("https://127.0.0.1:" + strconv.Itoa(info.Common.ServerPort) + "/")
		check("http/1.1", "a visitor", answer, e, visit)
		// One that offers no version of HTTP at all.
		conn, e := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(info.Common.ServerPort), &tls.Config{InsecureSkipVerify: true})
		if e != nil {
			t.Fatal(e)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		answer, e = http.ReadResponse(bufio.NewReader(conn), nil)
		check("no ALPN", "a visitor", answer, e, visit)
		_ = conn.Close()
		if e := core.DelNode(t.Name()); e != nil {
			t.Fatal(e)
		}
	}
}

// A user who leaves loses the stream of their datagrams too, others keep it.
func TestTrustTunnelDatagramsEndWithTheirUser(t *testing.T) {
	other := panel.UserInfo{Id: 18, Uuid: "5b0c5bb7-3c2f-4d0e-8a44-5f7b9a5f2e11"}
	for _, version := range []string{"http2", "http3"} {
		t.Run(version, func(t *testing.T) {
			core, info, _ := fixture(t, "trusttunnel", nil)
			addUsers(t, core, subscriber, other)
			destination := udpEcho(t).(*net.UDPAddr).AddrPort()
			here := netip.MustParseAddrPort("10.0.0.2:5000")
			stays, leaves := newTunnelClient(t, info, version, subscriber).open("_udp2"), newTunnelClient(t, info, version, other).open("_udp2")
			echo := func(s *tunnel) error {
				if e := s.sendDatagram(here, destination, "", []byte("hello")); e != nil {
					return e
				}
				_, _, _, e := s.readDatagram()
				return e
			}
			for _, s := range []*tunnel{stays, leaves} {
				within(t, "echo", func() error { return echo(s) })
			}
			delUsers(t, core, info, other)
			within(t, "end", func() error {
				if _, _, _, e := leaves.readDatagram(); e == nil {
					return errors.New("a removed user still has datagrams")
				}
				return nil
			})
			within(t, "echo of the one who stays", func() error { return echo(stays) })
			// The flows end with the stream that they belong to.
			_ = stays.PipeWriter.Close()
			_ = stays.in.Close()
			await(t, func() bool { online, _ := core.OnlineDevices(t.Name()); return len(online) == 0 })
		})
	}
}

// Another program on the port that subscribers are not told to use is no reason
// to refuse them.
func TestTrustTunnelBesideAnotherProgram(t *testing.T) {
	for _, variant := range []struct {
		protocol, busy string
		serves         bool
	}{
		{"http2", "udp", true}, {"", "udp", true}, {"http3", "udp", false},
		{"http2", "tcp", false}, {"", "tcp", false}, {"http3", "tcp", true},
	} {
		t.Run(variant.protocol+" beside "+variant.busy, func(t *testing.T) {
			core, info, _ := fixture(t, "trusttunnel", nil)
			info.TrustTunnel.UpstreamProtocol = variant.protocol
			address := net.JoinHostPort("127.0.0.1", strconv.Itoa(info.Common.ServerPort))
			var holder io.Closer
			var e error
			if variant.busy == "udp" {
				holder, e = net.ListenPacket("udp", address)
			} else {
				holder, e = net.Listen("tcp", address)
			}
			if e != nil {
				t.Fatal(e)
			}
			defer holder.Close()
			_, e = core.AddUsers(&vCore.AddUsersParams{Tag: t.Name(), Users: []panel.UserInfo{subscriber}, NodeInfo: info})
			if !variant.serves {
				if e == nil || strings.Count(e.Error(), "already in use on this server") != 1 || !strings.Contains(e.Error(), variant.busy+" "+address) {
					t.Fatalf("adding users returned %v", e)
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			n, _ := core.get(t.Name())
			n.limiter.UpdateUser(t.Name(), []panel.UserInfo{subscriber}, nil)
			version := map[string]string{"udp": "http2", "tcp": "http3"}[variant.busy]
			tunnel := newTunnelClient(t, info, version, subscriber).open(tcpEcho(t))
			within(t, "echo", func() error { return tunnel.echo([]byte("hello")) })
		})
	}
}

// Rules on what a connection carries need its first bytes, which these clients
// send only once they are told that they are connected.
func TestTrustTunnelClientsAreSniffed(t *testing.T) {
	for _, version := range []string{"http2", "http3"} {
		t.Run(version, func(t *testing.T) {
			core, info, _ := fixture(t, "trusttunnel", []panel.UserInfo{subscriber})
			n, _ := core.get(t.Name())
			if e := n.limiter.UpdateRule(&panel.Rules{Protocol: []string{"bittorrent"}}); e != nil {
				t.Fatal(e)
			}
			target := tcpEcho(t)
			c := newTunnelClient(t, info, version, subscriber)
			allowed, refused := c.open(target), c.open(target)
			within(t, "echo", func() error { return allowed.echo([]byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")) })
			within(t, "refusal", func() error {
				if e := refused.echo(append([]byte("\x13BitTorrent protocol"), make([]byte, 48)...)); e == nil {
					return errors.New("the rule let it through")
				}
				return nil
			})
		})
	}
}

// A client that takes nothing must not keep the answers of others, or its own,
// in memory.
func TestTrustTunnelDropsDatagramsNobodyTakes(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	d := &datagramStream{tunnelStream: &pipeStream{Conn: right}}
	d.ctx, d.cancel = context.WithCancel(t.Context())
	sent := 0
	for range 1000 {
		n, e := d.send(&[36]byte{}, make([]byte, 1200))
		if e != nil {
			t.Fatal(e)
		}
		sent += n
	}
	if sent < maxDatagramWait/2 || sent > maxDatagramWait {
		t.Fatalf("%d bytes wait for a client that takes nothing", sent)
	}
	// Those that wait arrive whole once it does.
	in := &tunnel{in: left}
	for ; sent > 0; sent -= 1200 {
		within(t, "a datagram that waited", func() error {
			_, _, payload, e := in.readDatagram()
			if e == nil && len(payload) != 1200 {
				e = fmt.Errorf("%d bytes", len(payload))
			}
			return e
		})
	}
	await(t, func() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.queued == 0 && !d.writing && d.queue == nil })
	_, _ = d.send(&[36]byte{}, make([]byte, 1200))
	_ = d.Close()
	if _, e := d.send(&[36]byte{}, nil); !errors.Is(e, net.ErrClosed) {
		t.Fatal("a datagram for a stream that is closed:", e)
	}
	await(t, func() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.queued == 0 && !d.writing })
}

type pipeStream struct{ net.Conn }

func (*pipeStream) CloseWrite() error                    { return nil }
func (*pipeStream) Respond(int, http.Header, bool) error { return nil }

func TestTrustTunnelAddressesOnTheWire(t *testing.T) {
	for _, address := range []string{"192.0.2.1:53", "[2001:db8::1]:443", "[::1]:53", "0.0.0.0:0"} {
		want := netip.MustParseAddrPort(address)
		if got := tunnelEndpoint(paddedAddress(want)); got != want {
			t.Errorf("%v became %v", want, got)
		}
	}
	mapped := [18]byte{10: 0xff, 11: 0xff, 12: 192, 13: 0, 14: 2, 15: 1, 17: 53}
	if got := tunnelEndpoint(mapped); got != netip.MustParseAddrPort("192.0.2.1:53") {
		t.Errorf("a mapped address became %v", got)
	}
}
