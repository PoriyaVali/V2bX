package panel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PoriyaVali/V2bX/conf"
)

// The nodes of one process ask the panel over the same connections, each with
// its own node ID and, where configured, from its own address.
func TestNodesShareTheirConnectionsToThePanel(t *testing.T) {
	var connections atomic.Int64
	var mu sync.Mutex
	asked := map[string]bool{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.URL.Query().Get("node_id")+" from "+r.RemoteAddr[:len("127.0.0.1")]] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"alive":{}}`)
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	for round := 0; round < 3; round++ {
		for id := 1; id <= 5; id++ {
			sendIP := ""
			if id == 5 {
				sendIP = "127.0.0.2"
			}
			c, err := New(&conf.ApiConfig{APIHost: srv.URL, APISendIP: sendIP, NodeType: "vless", NodeID: id, Key: "k", Timeout: id})
			if err != nil {
				t.Fatal(err)
			}
			if got := c.client.GetClient().Timeout; got != time.Duration(id)*time.Second {
				t.Errorf("timeout of node %d = %s", id, got)
			}
			if _, err := c.GetUserAlive(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := connections.Load(); n != 2 {
		t.Errorf("%d connections for 5 nodes with 2 source addresses, want 2", n)
	}
	for _, want := range []string{"1 from 127.0.0.1", "2 from 127.0.0.1", "3 from 127.0.0.1", "4 from 127.0.0.1", "5 from 127.0.0.2"} {
		if !asked[want] {
			t.Errorf("no request of node %s; got %v", want, asked)
		}
	}
}

// A connection over which nothing arrives any more, without having been closed,
// must not be used for the rest of its life. Runs on synctest's clock.
func TestADeadConnectionToThePanelIsReplaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := httptest.NewUnstartedServer(nil)
		srv.StartTLS() // only for its certificate
		certificate := srv.TLS.Certificates[0]
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		srv.Close()

		var dead atomic.Pointer[silentConn]
		accept := make(chan net.Conn)
		var dials int
		transport := transportFrom("").Clone()
		transport.Proxy = nil
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "example.com"}
		transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
			dials++
			client, server := net.Pipe()
			accept <- server
			silent := &silentConn{Conn: client}
			dead.Store(silent)
			return silent, nil
		}
		server := &http.Server{
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{"h2"}},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Errorf("asked with %s, this test is about HTTP/2", r.Proto)
				}
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"alive":{}}`)
			}),
		}
		listener := &pipeListener{accept: accept, closed: make(chan struct{})}
		go server.ServeTLS(listener, "", "")
		defer server.Close()
		defer transport.CloseIdleConnections()

		c, err := New(&conf.ApiConfig{APIHost: "https://panel.example.com", NodeType: "vless", NodeID: 1, Key: "k", Timeout: 5})
		if err != nil {
			t.Fatal(err)
		}
		c.client.SetTransport(transport)
		if _, err := c.GetUserAlive(); err != nil {
			t.Fatal(err)
		}
		// Kept while it is alive, for longer than a poll interval.
		for i := 0; i < 3; i++ {
			time.Sleep(time.Minute)
			if _, err := c.GetUserAlive(); err != nil {
				t.Fatal(err)
			}
		}
		if dials != 1 {
			t.Fatalf("%d connections while the first one was fine", dials)
		}
		dead.Load().silent.Store(true)
		time.Sleep(time.Minute)
		if _, err := c.GetUserAlive(); err != nil {
			t.Fatalf("the poll a minute after the connection died: %v", err)
		}
		if dials != 2 {
			t.Fatalf("%d connections, want a second one in place of the dead one", dials)
		}
	})
}

// silentConn swallows what is written and delivers nothing once silent is set,
// as a connection whose packets are dropped on the way.
type silentConn struct {
	net.Conn
	silent atomic.Bool
}

func (c *silentConn) Write(b []byte) (int, error) {
	if c.silent.Load() {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

type pipeListener struct {
	accept chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.accept:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }
