package sing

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
	"github.com/PoriyaVali/V2bX/limiter"
	"github.com/sagernet/sing-box/option"
	"golang.org/x/net/http2"
)

const grpcService = "a service/of our own"

// coverSite answers every request with a page and how much it was sent.
func coverSite(t *testing.T) (site *httptest.Server, page string) {
	t.Helper()
	page = strings.Repeat("the cover site ", 50000)
	site = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		question, _ := io.ReadAll(r.Body)
		_, _ = io.WriteString(w, page+strconv.Itoa(len(question)))
	}))
	site.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	site.StartTLS()
	t.Cleanup(site.Close)
	return site, page
}

func behind(t *testing.T, site *httptest.Server) func(*panel.TlsSettings) {
	return func(s *panel.TlsSettings) {
		var err error
		if s.Dest, s.ServerPort, err = net.SplitHostPort(site.Listener.Addr().String()); err != nil {
			t.Fatal(err)
		}
	}
}

func echoBulk(conn net.Conn) error {
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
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

func onlineIPs(t *testing.T, tag string) (ips []string) {
	t.Helper()
	l, err := limiter.GetLimiter(tag)
	if err != nil {
		t.Fatal(err)
	}
	online, err := l.GetOnlineDevice()
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range *online {
		ips = append(ips, user.IP)
	}
	return ips
}

// A gRPC node serves both clients that sing-box has, counts them where they are
// from, also behind a relay on the same machine, and cuts them off when the
// panel takes them away.
func TestSing_GRPCNodesServeTheirClients(t *testing.T) {
	b, echo := transportSing(t)
	site, _ := coverSite(t)
	for _, tc := range []struct {
		protocol string
		security int
	}{{"vless", panel.None}, {"vless", panel.Tls}, {"vless", panel.Reality}, {"vmess", panel.None}, {"vmess", panel.Tls}, {"trojan", panel.Tls}} {
		t.Run(fmt.Sprintf("%s/%d", tc.protocol, tc.security), func(t *testing.T) {
			n := addTransportNode(t, b, tc.protocol, "grpc", `{"serviceName":"`+grpcService+`"}`, tc.security, behind(t, site))
			var last net.Conn
			for _, lite := range []bool{false, true} {
				if lite && tc.security == panel.None {
					continue // that client says it is on TLS, whether it is or not
				}
				n.edit = func(o *option.V2RayTransportOptions) { o.GRPCOptions.ForceLite = lite }
				last = n.client(t, fmt.Sprintf(`{"type":"grpc","service_name":%q}`, grpcService), echo)
				if err := echoBulk(last); err != nil {
					t.Fatalf("lite: %v: %v", lite, err)
				}
			}
			if err := echoBulk(n.relayed(t).client(t, fmt.Sprintf(`{"type":"grpc","service_name":%q}`, grpcService), echo)); err != nil {
				t.Fatal("behind a relay:", err)
			}
			if ips := onlineIPs(t, n.tag); len(ips) != 1 || ips[0] != relayedClient {
				t.Error("online:", ips)
			}
			if err := b.DelUsers([]panel.UserInfo{transportUser}, n.tag, n.info); err != nil {
				t.Fatal(err)
			}
			_ = last.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := last.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
				t.Error("the connection of a user who was removed:", err)
			}
		})
	}
}

// Strangers at a REALITY node are at the site that it hides behind.
func TestSing_StrangersAtAGRPCNodeSeeTheCoverSite(t *testing.T) {
	b, _ := transportSing(t)
	site, page := coverSite(t)
	n := addTransportNode(t, b, "vless", "grpc", `{"serviceName":"gun"}`, panel.Reality, behind(t, site))
	for _, name := range []string{"cover.test", "another.example"} {
		c, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(n.port)), &tls.Config{InsecureSkipVerify: true, ServerName: name})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		question := strings.Repeat("?", 1<<20)
		go func() {
			_, _ = fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", name, len(question), question)
		}()
		answer, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, err := io.ReadAll(answer.Body); err != nil || string(got) != page+strconv.Itoa(len(question)) {
			t.Errorf("%s: %d bytes, %v", name, len(got), err)
		}
		_ = c.Close()
	}
}

// A CDN says who a connection is from in X-Forwarded-For.
func TestSing_GRPCNodesBehindACDN(t *testing.T) {
	b, echo := transportSing(t)
	n := addTransportNode(t, b, "vless", "grpc", `{"serviceName":"gun"}`, panel.None, nil)
	transport := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, address string, _ *tls.Config) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, address)
	}}
	defer transport.CloseIdleConnections()
	front := &http2.Server{}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go front.ServeConn(c, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				up, _ := http.NewRequestWithContext(r.Context(), r.Method, "http://127.0.0.1:"+strconv.Itoa(n.port)+r.URL.Path, r.Body)
				up.Header = r.Header.Clone()
				up.Header.Set("X-Forwarded-For", "192.0.2.9")
				answer, err := transport.RoundTrip(up)
				if err != nil {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				defer answer.Body.Close()
				w.Header().Set("Content-Type", answer.Header.Get("Content-Type"))
				w.WriteHeader(answer.StatusCode)
				_ = http.NewResponseController(w).Flush()
				b := make([]byte, 32<<10)
				for {
					size, err := answer.Body.Read(b)
					_, _ = w.Write(b[:size])
					_ = http.NewResponseController(w).Flush()
					if err != nil {
						break
					}
				}
				for name, values := range answer.Trailer {
					w.Header()[http.TrailerPrefix+name] = values
				}
			})})
		}
	}()
	fronted := n
	fronted.port = l.Addr().(*net.TCPAddr).Port
	if err := echoBulk(fronted.client(t, `{"type":"grpc","service_name":"gun"}`, echo)); err != nil {
		t.Fatal(err)
	}
	if ips := onlineIPs(t, n.tag); len(ips) != 1 || ips[0] != "192.0.2.9" {
		t.Error("online:", ips)
	}
}
