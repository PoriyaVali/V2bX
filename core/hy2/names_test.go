package hy2

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/internal/udpecho"
	"github.com/apernet/hysteria/core/v2/client"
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

// hyClient is hysteria's own client, connected to a node.
func hyClient(t *testing.T) client.Client {
	t.Helper()
	r := newHyRig(t)
	r.h.allowPrivate = true // the test's own servers
	r.addNode(t, "names", panel.UserInfo{Id: 1, Uuid: "user"})
	c, _, err := client.NewClient(&client.Config{
		ServerAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: r.infos["names"].Common.ServerPort},
		Auth:       "user",
		TLSConfig:  client.TLSConfig{ServerName: "node.test", InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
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

// ask sends a datagram over a session and waits for the answer.
func ask(s client.HyUDPConn, data, to string) (from string, err error) {
	if err = s.Send([]byte(data), to); err != nil {
		return "", err
	}
	type answer struct {
		data []byte
		from string
		err  error
	}
	got := make(chan answer, 1)
	go func() {
		data, from, err := s.Receive()
		got <- answer{data, from, err}
	}()
	select {
	case a := <-got:
		if a.err == nil && string(a.data) != data {
			a.err = fmt.Errorf("%q came, not %q", a.data, data)
		}
		return a.from, a.err
	case <-time.After(2 * time.Second):
		return "", fmt.Errorf("%q to %s is not answered in 2 seconds", data, to)
	}
}

// 🔴 A datagram to a name had the name looked up, every one of them, and the
// answer came from an address that the client had never asked for: the app
// behind it, which knows another address for that name or a made-up one (sniffed
// names, FakeIP), does not take it.
func TestHy2_DatagramsToNames(t *testing.T) {
	names, first, second := startNameServer(t), echoPort(t), echoPort(t)
	c := hyClient(t)
	for opening, order := range map[string][]string{
		"a name":     {"one.test", "two.test", "127.0.0.1", "one.test", "127.0.0.1"},
		"an address": {"127.0.0.1", "three.test", "four.test", "127.0.0.1", "three.test"},
	} {
		session, err := c.UDP()
		if err != nil {
			t.Fatal(err)
		}
		for round := range 5 {
			for i, host := range order {
				for _, port := range []uint16{first, second} {
					to := net.JoinHostPort(host, fmt.Sprint(port))
					from, err := ask(session, fmt.Sprint(opening, round, i, port), to)
					if err != nil {
						t.Fatalf("a session that began with %s: %v", opening, err)
					}
					if from != to {
						t.Fatalf("a session that began with %s: asked %s, %s answered", opening, to, from)
					}
				}
			}
		}
		session.Close()
	}
	for _, name := range []string{"one.test", "two.test", "three.test", "four.test"} {
		if n := names.Asked(name); n > 2 { // for either port
			t.Errorf("%s was looked up %d times", name, n)
		}
	}
}

// 🔴 One goroutine reads all that a client sends. It waited for each lookup: a
// name server that does not answer for one name held up all of the client's UDP.
func TestHy2_ALookupHoldsUpNothingElse(t *testing.T) {
	startNameServer(t)
	port := echoPort(t)
	to := func(host string) string { return net.JoinHostPort(host, fmt.Sprint(port)) }
	c := hyClient(t)
	for _, first := range []string{"silent.test", "127.0.0.1"} {
		waits, err := c.UDP()
		if err != nil {
			t.Fatal(err)
		}
		if first != "silent.test" {
			if _, err := ask(waits, "opens", to(first)); err != nil {
				t.Fatal(err)
			}
		}
		if err := waits.Send([]byte("waits"), to("silent.test")); err != nil {
			t.Fatal(err)
		}
		// Another session, and the same one.
		other, err := c.UDP()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = ask(other, "another session", to("other.test")); err != nil {
			t.Error(err)
		}
		if _, err = ask(waits, "the same session", to("127.0.0.1")); err != nil {
			t.Error(err)
		}
		other.Close()
		waits.Close()
	}
}

// A name that leads nowhere is no end to a session, nor looked up for every
// datagram.
func TestHy2_NamesThatLeadNowhere(t *testing.T) {
	names, port := startNameServer(t), fmt.Sprint(echoPort(t))
	c := hyClient(t)
	session, err := c.UDP()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		if err := session.Send([]byte("lost"), "nowhere.test:"+port); err != nil {
			t.Fatal(err)
		}
		if i == 10 {
			if _, err := ask(session, "goes on", "somewhere.test:"+port); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := ask(session, "still", "127.0.0.1:"+port); err != nil {
		t.Fatal(err)
	}
	if n := names.Asked("nowhere.test"); n != 1 {
		t.Errorf("looked up %d times", n)
	}
}

// Where a name leads is held against the rules, once for the session.
func TestGuard_ChecksWhereNamesLead(t *testing.T) {
	names := startNameServer(t)
	g, next := guardFor(t, "hy-names", false, nil)
	for _, opening := range []string{"8.8.8.8", "inside.test"} {
		conn, err := g.UDP(addr(opening, 53))
		if err != nil {
			t.Fatal(err)
		}
		for range 5 {
			_, _ = conn.WriteTo([]byte("x"), addr("inside.test", 53)) // 127.0.0.1
			time.Sleep(20 * time.Millisecond)
		}
		_ = conn.Close()
	}
	if len(next.writes) != 0 {
		t.Errorf("%v went to a name with a private address", next.writes)
	}
	if n := names.Asked("inside.test"); n > 2 {
		t.Errorf("looked up %d times for two sessions", n)
	}
}

// What a client sends as an address may be anything, in a session's first
// datagram and after a real one. None of it leads anywhere, or ends the node's
// process.
func TestHy2_AddressesThatAreNone(t *testing.T) {
	startNameServer(t)
	port := fmt.Sprint(echoPort(t))
	c := hyClient(t)
	none := []string{":0", ":" + port, "[]:0", "0:0", "no\x00such:" + port, " :" + port, strings.Repeat("a", 300) + ":" + port, "[::1%x]:0", "[fe80::1%eth9]:" + port}
	for i, first := range append([]string{"127.0.0.1:" + port, "one.test:" + port}, none...) {
		session, err := c.UDP()
		if err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			if _, err := ask(session, "opens", first); err != nil {
				t.Fatalf("%q: %v", first, err)
			}
		} else if err := session.Send([]byte("lost"), first); err != nil {
			t.Fatalf("%q: %v", first, err)
		}
		for _, to := range none {
			if err := session.Send([]byte("lost"), to); err != nil {
				t.Fatalf("%q: %v", to, err)
			}
		}
		if _, err := ask(session, "goes on", "127.0.0.1:"+port); err != nil {
			t.Errorf("a session that began with %q: %v", first, err)
		}
		session.Close()
	}
}
