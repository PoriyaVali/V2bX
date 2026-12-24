package xray

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/PoriyaVali/V2bX/limiter"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/grpc"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
)

const grpcService = "a service/of our own"

func grpcNode(t *testing.T, security int, edit func(*panel.VAllssNode, *conf.Options)) xhttpTestNode {
	t.Helper()
	n, err := startVLESSNode(t, "grpc", security, `{"serviceName":"`+grpcService+`"}`, edit)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func xrayGRPC(t *testing.T, n xhttpTestNode, multi bool, do func(net.Conn) error) error {
	t.Helper()
	return throughXray(t, n, fmt.Sprintf(`"network":"grpc","grpcSettings":{"serviceName":%q,"multiMode":%v}`, grpcService, multi), do)
}

// echoBulk sends random data through conn in pieces of all sizes and wants it
// back.
func echoBulk(conn net.Conn) error {
	watchdog := time.AfterFunc(30*time.Second, func() { _ = conn.Close() })
	defer watchdog.Stop()
	sent := make([]byte, 5<<20)
	for i := range sent {
		sent[i] = byte(rand.Uint32())
	}
	go func() {
		for left := sent; len(left) > 0; {
			size := min(1+rand.IntN(70000), len(left))
			if _, err := conn.Write(left[:size]); err != nil {
				return
			}
			left = left[size:]
		}
	}()
	got := make([]byte, len(sent))
	if n, err := io.ReadFull(conn, got); err != nil {
		return fmt.Errorf("after %d bytes: %w", n, err)
	}
	if !bytes.Equal(got, sent) {
		return fmt.Errorf("%d bytes came back changed", len(got))
	}
	return nil
}

// A gRPC node serves its clients, whichever of the two calls they use, and
// forgets them when they are gone.
func TestGRPCNodesServeTheirClients(t *testing.T) {
	for name, security := range map[string]int{"plain": panel.None, "tls": panel.Tls, "reality": panel.Reality} {
		t.Run(name, func(t *testing.T) {
			n := grpcNode(t, security, nil)
			tuned := n.x.dispatcher.NotSentLowatSet()
			if err := xrayGRPC(t, n, false, echoBulk); err != nil {
				t.Error("xray:", err)
			}
			if _, ok := n.x.dispatcher.NotSentLowat.Load(n.tag); ok && n.x.dispatcher.NotSentLowatSet() == tuned {
				t.Error("the client's socket never got TCP_NOTSENT_LOWAT")
			}
			if err := xrayGRPC(t, n, true, echoBulk); err != nil {
				t.Error("xray with multiMode:", err)
			}
			if err := throughMihomo(t, n, "grpc", map[string]any{"grpc-service-name": grpcService}, "bulk", "3000000"); err != nil {
				t.Error("mihomo:", err)
			}
			waitLinks(t, n.x, n.tag, 0)
		})
	}
}

// Behind a load balancer that says who a connection is from, that is who the
// node counts, and REALITY still finds the connection to pass strangers on.
func TestGRPCNodesBehindALoadBalancer(t *testing.T) {
	for name, security := range map[string]int{"plain": panel.None, "tls": panel.Tls, "reality": panel.Reality} {
		t.Run(name, func(t *testing.T) {
			n := grpcNode(t, security, func(_ *panel.VAllssNode, o *conf.Options) { o.XrayOptions.EnableProxyProtocol = true })
			n.port = balance(t, n.port, "PROXY TCP4 192.0.2.7 192.0.2.1 5678 443\r\n")
			if err := xrayGRPC(t, n, false, echoBulk); err != nil {
				t.Fatal(err)
			}
			l, err := limiter.GetLimiter(n.tag)
			if err != nil {
				t.Fatal(err)
			}
			if online, err := l.GetOnlineDevice(); err != nil || len(*online) != 1 || (*online)[0].IP != "192.0.2.7" {
				t.Errorf("online: %+v, %v", *online, err)
			}
		})
	}
}

// balance passes connections on to port, each with header in front, and returns
// where it takes them.
func balance(t *testing.T, port int, header string) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			node, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				_ = client.Close()
				continue
			}
			_, _ = io.WriteString(node, header)
			pass := func(to, from net.Conn) {
				_, _ = io.Copy(to, from)
				_ = to.(*net.TCPConn).CloseWrite()
			}
			go pass(client, node)
			go pass(node, client)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// Strangers at a REALITY node are at the site that it hides behind.
func TestStrangersAtAGRPCNodeSeeTheCoverSite(t *testing.T) {
	page := strings.Repeat("the cover site ", 50000)
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		question, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, page+strconv.Itoa(len(question)))
	}))
	site.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	site.StartTLS()
	defer site.Close()
	for _, proxied := range []bool{false, true} {
		n := grpcNode(t, panel.Reality, func(v *panel.VAllssNode, o *conf.Options) {
			v.TlsSettings.Dest, v.TlsSettings.ServerPort, _ = net.SplitHostPort(site.Listener.Addr().String())
			o.XrayOptions.EnableProxyProtocol = proxied
		})
		port := n.port
		if proxied {
			port = balance(t, port, "PROXY TCP4 192.0.2.7 192.0.2.1 5678 443\r\n")
		}
		for _, name := range []string{realityTestSNI, "another.example"} {
			c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &tls.Config{InsecureSkipVerify: true, ServerName: name})
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			question := strings.Repeat("?", 1<<20)
			go func() {
				_, _ = fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", name, len(question), question)
				_ = c.NetConn().(*net.TCPConn).CloseWrite() // says no more, and still reads
			}()
			answer, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatalf("PROXY protocol: %v, %s: %v", proxied, name, err)
			}
			if got, err := io.ReadAll(answer.Body); err != nil || string(got) != page+strconv.Itoa(len(question)) {
				t.Errorf("PROXY protocol: %v, %s: %d bytes, %v", proxied, name, len(got), err)
			}
			_ = c.Close()
		}
	}
}

// A port that is taken is an error, as it is on every other transport. A gRPC
// node used to start without a word, and served nobody.
func TestAGRPCNodeNeedsItsPort(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	if _, err := startVLESSNode(t, "grpc", panel.None, `{"serviceName":"gun"}`, func(v *panel.VAllssNode, _ *conf.Options) {
		v.ServerPort = taken.Addr().(*net.TCPAddr).Port
	}); err == nil {
		t.Error("the node started on a port that was taken")
	}
}

// Whoever is in front of a node is believed about where a connection is from
// only if the node was told to.
func TestGRPCBelievesWhoItWasToldTo(t *testing.T) {
	remotes := make(chan net.Addr, 1)
	for name, test := range map[string]struct {
		trusted []string
		want    string
	}{"no": {nil, "127.0.0.1"}, "yes": {[]string{"X-From-The-CDN"}, "192.0.2.1"}, "another": {[]string{"X-Another"}, "127.0.0.1"}} {
		s := grpc.NewServer(grpc.ServerOptions{Paths: []string{"/gun/Tun"}, TrustedXForwardedFor: test.trusted, Handler: func(c stat.Connection) {
			remotes <- c.RemoteAddr()
			_ = c.Close()
		}})
		l, err := xnet.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = s.Serve(l) }()
		transport := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, address string, _ *tls.Config) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, address)
		}}
		r, _ := http.NewRequest("POST", "http://"+l.Addr().String()+"/gun/Tun", nil)
		r.Header = http.Header{"Content-Type": {"application/grpc"}, "X-Forwarded-For": {"192.0.2.1"}, "X-From-The-Cdn": {"yes"}}
		if answer, err := transport.RoundTrip(r); err != nil || answer.StatusCode != 200 {
			t.Error(name, answer, err)
		}
		if host, _, _ := net.SplitHostPort((<-remotes).String()); host != test.want {
			t.Errorf("%s: from %s", name, host)
		}
		transport.CloseIdleConnections()
		s.Stop()
	}
}
