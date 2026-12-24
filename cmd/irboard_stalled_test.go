package cmd

import (
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// flood sends without an end to whoever connects. Its channel says when it could
// not any more.
func flood(t *testing.T) (string, <-chan time.Time) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	over := make(chan time.Time, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for b := make([]byte, 64<<10); ; {
					if _, err := c.Write(b); err != nil {
						over <- time.Now()
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), over
}

// stalledCases are the nodes that were held up by a removed user, or kept the
// user's connection, and one more of each kind.
var stalledCases = []string{
	// The core neither reported traffic nor changed another user until the
	// client was gone.
	"vless/tcp-tls/xray", "vless/grpc-tls/xray", "vless/xhttp-tls-padding/xray",
	// Three seconds, and fifteen until the connection was closed.
	"vless/ws-tls/sing",
	"anytls/tls/sing",
	// Ten seconds, half a minute, and with Snell for as long as the client liked.
	"vless/ws-tls/mihomo", "anytls/tls/mihomo", "hysteria2/salamander/mihomo", "tuic/bbr/mihomo",
	"mieru/tcp/mihomo", "snell/shadow-tls/mihomo",
	"trusttunnel/http2/mihomo",
}

// TestIrboardServedNodesLetAStalledUserGo removes a user while one of their
// downloads waits for a client that takes nothing, as a phone that has lost its
// network does. The node has to go on: it asks the panel for its users and
// reports traffic as before, and the download ends.
//
// With LEDGER_SURVEY=1 it takes every node on every core; LEDGER_ONLY and
// LEDGER_CORE choose among them, as for TestIrboardServedNodesLedgerSurvey.
func TestIrboardServedNodesLetAStalledUserGo(t *testing.T) {
	survey, only, onlyCore := os.Getenv("LEDGER_SURVEY") != "", os.Getenv("LEDGER_ONLY"), os.Getenv("LEDGER_CORE")
	cert := servedCertificate(t)
	mihomo := buildMihomoClient(t)
	for name, served := range ledgerNodes(t) {
		n := ledgerConfig(t, served, ledgerPush)
		info := servedNodeInfo(t, n)
		for _, core := range servedCores {
			switch chosen := slices.Contains(stalledCases, name+"/"+core); {
			case !survey && !chosen, survey && (!strings.HasPrefix(name, only) || onlyCore != "" && onlyCore != core):
				continue
			case validateSetupCore(core, info) != nil:
				continue
			}
			t.Run(name+"/"+core, func(t *testing.T) {
				t.Parallel()
				letAStalledUserGo(t, n, core, cert, mihomo)
			})
		}
	}
}

func letAStalledUserGo(t *testing.T, n servedNode, core string, cert servedCert, mihomo string) {
	p := newLedgerPanel(n)
	port, err := startServedNodeWith(t, n, core, cert, p.handler)
	if notInThisBuild(err) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatalf("the node did not start: %v", err)
	}
	clients := ledgerClients(t, n, port, cert, newLedgerTargets(t, cert), mihomo)
	if len(clients) == 0 {
		t.Skip("no client could be configured for the node")
	}
	target, over := flood(t)
	end, err := clients[0].stall(target)
	if err != nil {
		t.Fatalf("%s: %v", clients[0].name, err)
	}
	defer end()
	time.Sleep(700 * time.Millisecond) // which fills all buffers on the way

	p.setUsers(0, false)
	state := func() (served bool, polls, pushes int) {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.served == p.users.ETag, p.polls, p.pushes
	}
	served, polls, pushes := state()
	for deadline := time.Now().Add(5 * time.Second); !served; served, polls, pushes = state() {
		if time.Now().After(deadline) {
			t.Fatal("the node never asked for the new list of users")
		}
		time.Sleep(5 * time.Millisecond)
	}
	removed := time.Now()
	// The node polls every second and reports every three.
	const patience = 12 * time.Second
	poll, report, ended := patience, patience, patience
	for time.Since(removed) < patience && (poll == patience || report == patience || ended == patience) {
		if _, now, _ := state(); poll == patience && now > polls {
			poll = time.Since(removed)
		}
		if _, _, now := state(); report == patience && now > pushes+1 { // one may have been under way
			report = time.Since(removed)
		}
		select {
		case at := <-over:
			ended = max(at.Sub(removed), 0)
		case <-time.After(5 * time.Millisecond):
		}
	}
	t.Logf("%-8s next poll %4.1f s, next report %4.1f s, download over %4.1f s", clients[0].name, poll.Seconds(), report.Seconds(), ended.Seconds())
	if poll > 3500*time.Millisecond {
		t.Errorf("the node asked for its users only %.1f s after it had removed one", poll.Seconds())
		t.Logf("it waits here:\n%s", goroutinesIn("DelUsers"))
	}
	if report > 8*time.Second {
		t.Errorf("the node reported traffic only %.1f s after it had removed a user", report.Seconds())
	}
	// The Hysteria2 core has no way to end a connection but to refuse what goes
	// through it, and nothing does before the client reads on.
	if ended > 4*time.Second && core != "hysteria2" {
		t.Errorf("the removed user's download went on for %.1f s", ended.Seconds())
	}
}

// goroutinesIn is where the goroutines are that have called what.
func goroutinesIn(what string) string {
	all := make([]byte, 16<<20)
	var found []string
	for g := range strings.SplitSeq(string(all[:runtime.Stack(all, true)]), "\n\n") {
		if strings.Contains(g, what) {
			found = append(found, g)
		}
	}
	return strings.Join(found, "\n\n")
}
