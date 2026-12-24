package xray

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/PoriyaVali/V2bX/limiter"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const xhttpAuto = `{"path":"/xh","mode":"auto"}`

func bulkXHTTP(t *testing.T, n xhttpTestNode, mode string) error {
	t.Helper()
	return throughXray(t, n, fmt.Sprintf(`"network":"xhttp","xhttpSettings":{"path":"/xh","mode":%q}`, mode), echoBulk)
}

// An XHTTP node serves its clients in every mode and forgets them when they are
// gone.
func TestXHTTPNodesCarryEverythingBothWays(t *testing.T) {
	for name, security := range map[string]int{"plain": panel.None, "tls": panel.Tls, "reality": panel.Reality} {
		for _, mode := range []string{"packet-up", "stream-up", "stream-one"} {
			if security == panel.None && mode == "stream-one" {
				continue // Xray's client uses HTTP/1.1, where the answer comes after the request
			}
			t.Run(name+"/"+mode, func(t *testing.T) {
				n := xhttpNode(t, security, xhttpAuto)
				tuned := n.x.dispatcher.NotSentLowatSet()
				if err := bulkXHTTP(t, n, mode); err != nil {
					t.Error("xray:", err)
				}
				if _, ok := n.x.dispatcher.NotSentLowat.Load(n.tag); ok && n.x.dispatcher.NotSentLowatSet() == tuned {
					t.Error("the client's socket never got TCP_NOTSENT_LOWAT")
				}
				if err := throughMihomo(t, n, "xhttp", map[string]any{"path": "/xh", "mode": mode}, "bulk", "3000000"); err != nil {
					t.Error("mihomo:", err)
				}
				waitLinks(t, n.x, n.tag, 0)
				nothingLeft(t)
			})
		}
	}
}

// nothingLeft fails if goroutines of a node's connections go on after them.
func nothingLeft(t *testing.T) {
	t.Helper()
	var stacks []byte
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		all := make([]byte, 4<<20)
		stacks = nil
		for g := range bytes.SplitSeq(all[:runtime.Stack(all, true)], []byte("\n\n")) {
			if bytes.Contains(g, []byte("splithttp.(*requestHandler)")) || bytes.Contains(g, []byte("splithttp.(*uploadQueue)")) ||
				bytes.Contains(g, []byte("h2tunnel.(*Stream)")) {
				stacks = append(append(stacks, g...), "\n\n"...)
			}
		}
		if len(stacks) == 0 {
			return
		}
	}
	t.Errorf("still running:\n%s", stacks)
}

// cdn passes requests on to the node, which has no TLS, over HTTP/1.1 or HTTP/2
// that it uses for everybody, and returns the node as its clients see it.
func cdn(t *testing.T, n xhttpTestNode, version int) xhttpTestNode {
	t.Helper()
	protocols := new(http.Protocols)
	protocols.SetHTTP1(version == 1)
	protocols.SetUnencryptedHTTP2(version == 2)
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(n.port))})
	proxy.FlushInterval = -1
	transport := &http.Transport{Protocols: protocols, MaxIdleConnsPerHost: 100}
	proxy.Transport = transport
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) }
	front := httptest.NewUnstartedServer(proxy)
	front.EnableHTTP2 = true
	front.StartTLS()
	t.Cleanup(func() {
		front.CloseClientConnections()
		front.Close()
		transport.CloseIdleConnections()
	})
	sum := sha256.Sum256(front.Certificate().Raw)
	n.certSHA256, n.security, n.port = hex.EncodeToString(sum[:]), panel.Tls, front.Listener.Addr().(*net.TCPAddr).Port
	return n
}

func TestXHTTPNodesBehindACDN(t *testing.T) {
	for version, modes := range map[int][]string{1: {"packet-up", "stream-up"}, 2: {"packet-up", "stream-up", "stream-one"}} {
		for _, mode := range modes {
			t.Run(fmt.Sprintf("HTTP %d/%s", version, mode), func(t *testing.T) {
				n := cdn(t, xhttpNode(t, panel.None, xhttpAuto), version)
				failed := make(chan error, 4)
				for range cap(failed) {
					go func() { failed <- bulkXHTTP(t, n, mode) }()
				}
				for range cap(failed) {
					if err := <-failed; err != nil {
						t.Error(err)
					}
				}
				waitLinks(t, n.x, n.tag, 0)
				nothingLeft(t)
			})
		}
	}
}

func TestXHTTPNodesBehindALoadBalancer(t *testing.T) {
	for name, security := range map[string]int{"plain": panel.None, "tls": panel.Tls, "reality": panel.Reality} {
		t.Run(name, func(t *testing.T) {
			n, err := startVLESSNode(t, "xhttp", security, xhttpAuto, func(_ *panel.VAllssNode, o *conf.Options) { o.XrayOptions.EnableProxyProtocol = true })
			if err != nil {
				t.Fatal(err)
			}
			n.port = balance(t, n.port, "PROXY TCP4 192.0.2.7 192.0.2.1 5678 443\r\n")
			if err := bulkXHTTP(t, n, "auto"); err != nil {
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

// stuck accepts connections and reads next to nothing from them, until release
// closes them.
func stuck(t *testing.T) (address string, release func()) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 10)
	go func() {
		defer close(accepted)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.(*net.TCPConn).SetReadBuffer(4096)
			_, _ = io.ReadFull(c, make([]byte, 1000))
			accepted <- c
		}
	}()
	release = sync.OnceFunc(func() {
		_ = l.Close()
		for c := range accepted {
			_ = c.Close()
		}
	})
	t.Cleanup(release)
	return l.Addr().String(), release
}

// Posts were read whole before they waited for their turn, by the hundred: one
// upload to a server that is slower than its client held 250 MB.
func TestAnUploadThatNobodyTakesIsHeldBack(t *testing.T) {
	for _, mode := range []string{"packet-up", "stream-up", "stream-one"} {
		t.Run(mode, func(t *testing.T) {
			n := xhttpNode(t, panel.Tls, xhttpAuto)
			var release func()
			n.echo, release = stuck(t)
			if err := throughXray(t, n, `"network":"xhttp","xhttpSettings":{"path":"/xh","mode":"`+mode+`"}`, func(c net.Conn) error {
				var sent atomic.Int64
				go func() {
					for b := make([]byte, 1<<16); ; {
						n, err := c.Write(b)
						if sent.Add(int64(n)); err != nil {
							return
						}
					}
				}()
				before := int64(-1)
				for same := 0; same < 5; time.Sleep(100 * time.Millisecond) {
					now := sent.Load()
					if now > 64<<20 {
						return fmt.Errorf("%d MB were taken for nobody", now>>20)
					}
					if same++; now != before {
						before, same = now, 0
					}
				}
				if before < 1<<20 {
					return fmt.Errorf("only %d KB were taken", before>>10)
				}
				return nil
			}); err != nil {
				t.Error(err)
			}
			release()
			waitLinks(t, n.x, n.tag, 0)
			nothingLeft(t)
		})
	}
}

// Connections outlived the node that they were opened to, and were served by
// what was left of it.
func TestConnectionsEndWithTheirXHTTPNode(t *testing.T) {
	for name, security := range map[string]int{"plain": panel.None, "tls": panel.Tls, "reality": panel.Reality} {
		t.Run(name, func(t *testing.T) {
			n := xhttpNode(t, security, xhttpAuto)
			if err := throughXray(t, n, `"network":"xhttp","xhttpSettings":`+xhttpAuto, func(c net.Conn) error {
				if err := echoThrough(c); err != nil {
					return err
				}
				if err := n.x.DelNode(n.tag); err != nil {
					return err
				}
				ended := make(chan error, 1)
				go func() { ended <- echoThrough(c) }()
				select {
				case err := <-ended:
					if err == nil {
						return errors.New("it is still served")
					}
				case <-time.After(5 * time.Second):
					return errors.New("it stays open")
				}
				return nil
			}); err != nil {
				t.Error(err)
			}
			nothingLeft(t)
		})
	}
}

// ask sends a request, as it is, over a connection to address and returns all of
// the answer. Without anything to ask it sends HTTP/2 frames.
func ask(t *testing.T, address string, secure *tls.Config, question string, fields ...string) string {
	t.Helper()
	c, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	said := ""
	if secure != nil {
		conn := tls.Client(c, secure)
		if err := conn.Handshake(); err != nil {
			t.Fatal(err)
		}
		said = "TLS with " + conn.ConnectionState().NegotiatedProtocol + "\n"
		c = conn
	}
	if question != "" {
		go func() { _, _ = io.WriteString(c, question) }()
		answer, _ := io.ReadAll(c)
		return said + string(answer)
	}
	f := http2.NewFramer(c, c)
	f.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	var block bytes.Buffer
	e := hpack.NewEncoder(&block)
	for i := 0; i < len(fields); i += 2 {
		_ = e.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]})
	}
	_, _ = io.WriteString(c, http2.ClientPreface)
	_ = f.WriteSettings()
	_ = f.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true})
	for {
		frame, err := f.ReadFrame()
		if err != nil {
			return said + err.Error()
		}
		ended := false
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			if frame.IsAck() {
				continue
			}
			_ = frame.ForeachSetting(func(s http2.Setting) error { said += s.String() + "\n"; return nil })
		case *http2.WindowUpdateFrame:
			said += fmt.Sprintln("window", frame.StreamID, frame.Increment)
		case *http2.MetaHeadersFrame:
			for _, field := range frame.Fields {
				said += field.Name + ": " + field.Value + "\n"
			}
			ended = frame.StreamEnded()
		case *http2.DataFrame:
			said += string(frame.Data()) + "\n"
			ended = frame.StreamEnded()
		default:
			said += frame.Header().String() + "\n"
		}
		if ended {
			return said + "ended"
		}
	}
}

// What a stranger hears must not tell a node of ours from any other that runs
// Xray.
func TestStrangersAtAnXHTTPNodeHearNetHTTP(t *testing.T) {
	address := func(security int, ours bool) string {
		server := splithttp.NewServer
		if !ours {
			splithttp.NewServer = nil
			defer func() { splithttp.NewServer = server }()
		}
		n := xhttpNode(t, security, `{"path":"/xh","host":"cdn.example","mode":"auto"}`)
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(n.port))
	}
	// When it hears nonsense, net/http may or may not have sent the frame that
	// widens the connection's window.
	varying := regexp.MustCompile(`(?i)(date: )[^\r\n]*|(x-padding: )X+|\x00\x00\x04\x08\x00{6}\x0f\x00\x01`)
	normal := func(answer string) string { return varying.ReplaceAllString(answer, "$1$2") }
	for name, security := range map[string]int{"plain": panel.None, "tls": panel.Tls} {
		ours, theirs := address(security, true), address(security, false)
		compare := func(what string, protocols []string, question string, fields ...string) {
			t.Helper()
			var secure *tls.Config
			if security == panel.Tls && protocols != nil {
				secure = &tls.Config{InsecureSkipVerify: true, ServerName: xhttpTestHost, NextProtos: protocols}
			}
			got, want := normal(ask(t, ours, secure, question, fields...)), normal(ask(t, theirs, secure, question, fields...))
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s, %s:\n%q\n\nnet/http:\n%q", name, what, got, want)
			} else if len(want) < 20 {
				t.Errorf("%s, %s: no answer to compare: %q", name, what, want)
			}
		}
		for _, r := range []struct{ method, host, path string }{
			{"GET", "a", "/"}, {"HEAD", "a", "/"}, {"GET", "cdn.example", "/"}, {"GET", "cdn.example", "/xh"}, {"GET", "cdn.example", "/xh/"},
			{"HEAD", "cdn.example", "/xh/"}, {"POST", "cdn.example", "/xh/"}, {"OPTIONS", "cdn.example", "/xh/"}, {"OPTIONS", "cdn.example", "*"},
			{"GET", "cdn.example", "/xh/session"}, {"POST", "cdn.example", "/xh/session/1"}, {"GET", "cdn.example", "/xh/?x_padding=X"},
		} {
			what := r.method + " " + r.host + r.path
			compare(what+" over HTTP/1.1", []string{"http/1.1"}, fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", r.method, r.path, r.host))
			compare(what+" over HTTP/2", []string{"h2"}, "", ":method", r.method, ":scheme", "https", ":authority", r.host, ":path", r.path)
		}
		compare("nonsense", []string{"http/1.1"}, "nonsense\r\n\r\n")
		compare("HTTP/2 after HTTP/1.1 was agreed on", []string{"http/1.1"}, http2.ClientPreface+strings.Repeat("\x00", 100))
		compare("HTTP/2 after nothing was agreed on", []string{}, http2.ClientPreface+strings.Repeat("\x00", 100))
		compare("a long header", []string{"http/1.1"}, "GET / HTTP/1.1\r\nHost: a\r\nX: "+strings.Repeat("x", 20000)+"\r\n\r\n")
		if security == panel.Tls {
			compare("no TLS", nil, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
		}
	}
}

// client is one that does what it is told to with the requests of a session.
type xhttpClient struct {
	http    http.Client
	address string
}

func (c *xhttpClient) request(ctx context.Context, method, path string, body io.Reader) *http.Request {
	r, _ := http.NewRequestWithContext(ctx, method, "http://"+c.address+"/xh/"+path, body)
	r.Header.Set("Referer", "http://"+c.address+"/xh/?x_padding="+strings.Repeat("X", 200))
	return r
}

func (c *xhttpClient) do(r *http.Request) (int, error) {
	answer, err := c.http.Do(r)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, answer.Body)
	return answer.StatusCode, answer.Body.Close()
}

// The posts of a session come in as they please, over several connections, and a
// CDN may send one again.
func TestPostsThatGoAstray(t *testing.T) {
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprint("HTTP ", version), func(t *testing.T) {
			accepted := make(chan stat.Connection, 1)
			port := freePort(t)
			l, err := splithttp.ListenXH(context.Background(), xnet.LocalHostIP, xnet.Port(port), &internet.MemoryStreamConfig{
				ProtocolName: "splithttp", ProtocolSettings: &splithttp.Config{Path: "/xh", ScMaxEachPostBytes: &splithttp.RangeConfig{From: 1 << 20, To: 1 << 20}},
			}, func(c stat.Connection) { accepted <- c })
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			protocols := new(http.Protocols)
			protocols.SetHTTP1(version == 1)
			protocols.SetUnencryptedHTTP2(version == 2)
			c := &xhttpClient{address: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), http: http.Client{Transport: &http.Transport{Protocols: protocols}}}
			defer c.http.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()

			data := make([]byte, 6_000_000)
			for i := range data {
				data[i] = byte(rand.Uint32())
			}
			const size = 200_000
			sent := make(chan error, 2*len(data)/size)
			send := func(seq int) {
				status, err := c.do(c.request(ctx, "POST", "session/"+strconv.Itoa(seq), bytes.NewReader(data[seq*size:(seq+1)*size])))
				if err == nil && status != http.StatusOK {
					err = fmt.Errorf("post %d was answered with %d", seq, status)
				}
				sent <- err
			}
			go send(1) // before there is anything else
			time.Sleep(50 * time.Millisecond)
			down, err := c.http.Do(c.request(ctx, "GET", "session", nil))
			if err != nil || down.StatusCode != http.StatusOK {
				t.Fatal(down, err)
			}
			conn := <-accepted
			got := make(chan []byte, 1)
			go func() {
				b, err := io.ReadAll(io.LimitReader(conn, int64(len(data))))
				if err != nil {
					t.Error(len(b), err)
				}
				got <- b
			}()

			// One that breaks off is not a part of the upload, and may come again.
			broken, breakOff := context.WithCancel(ctx)
			r, w := io.Pipe()
			go func() {
				_, _ = w.Write(data[:size/2])
				time.Sleep(50 * time.Millisecond)
				breakOff()
				_ = w.CloseWithError(context.Canceled)
			}()
			if status, err := c.do(c.request(broken, "POST", "session/0", r)); err == nil {
				t.Error("a post that broke off was answered with", status)
			}
			posts := 1
			for _, first := range rand.Perm(len(data) / size / 5) {
				for _, i := range rand.Perm(5) {
					if seq := 5*first + i; seq != 1 {
						posts++
						go send(seq)
					}
				}
			}
			go send(7) // once more
			for range posts + 1 {
				if err := <-sent; err != nil {
					t.Error(err)
				}
			}
			if b := <-got; !bytes.Equal(b, data) {
				t.Errorf("%d bytes were read, and not those that were sent", len(b))
			}

			// What is too large is said to be, and taken by nobody.
			if status, err := c.do(c.request(ctx, "POST", "session/30", bytes.NewReader(make([]byte, 1<<20+1)))); status != http.StatusRequestEntityTooLarge {
				t.Error("a post that is too large:", status, err)
			}
			if status, err := c.do(c.request(ctx, "POST", "session/30", io.MultiReader(bytes.NewReader(make([]byte, 1<<20+1))))); err == nil && status != http.StatusRequestEntityTooLarge {
				t.Error("a post that does not say how large it is:", status, err)
			}

			go func() {
				_, _ = conn.Write([]byte("over"))
				_ = conn.Close()
			}()
			if b, err := io.ReadAll(down.Body); err != nil || string(b) != "over" {
				t.Errorf("the answer ended with %q, %v", b, err)
			}
			down.Body.Close()
			nothingLeft(t)
		})
	}
}

// The header of the answer has to arrive before there is anything in it, and
// each part of it at once: whoever speaks first may be the client.
func TestAnswersAreNotHeldBack(t *testing.T) {
	n := xhttpNode(t, panel.Tls, xhttpAuto)
	for _, mode := range []string{"packet-up", "stream-up", "stream-one"} {
		if err := throughXray(t, n, `"network":"xhttp","xhttpSettings":{"path":"/xh","mode":"`+mode+`"}`, func(c net.Conn) error {
			r := bufio.NewReader(c)
			begun := time.Now()
			for i := range 20 {
				if _, err := fmt.Fprintln(c, i); err != nil {
					return err
				}
				if line, err := r.ReadString('\n'); err != nil || line != fmt.Sprintln(i) {
					return fmt.Errorf("%q, %v", line, err)
				}
			}
			if took := time.Since(begun); took > 2*time.Second {
				return fmt.Errorf("20 round trips took %v", took)
			}
			return nil
		}); err != nil {
			t.Error(mode, err)
		}
	}
}
