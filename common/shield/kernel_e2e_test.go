//go:build linux

package shield

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/conf"
)

// TestKernelE2E runs the real rules against real traffic. It needs root and
// two network namespaces, so it only runs when SHIELD_E2E names the client
// namespace and the test binary itself runs inside the server's:
//
//	ip netns exec srv env SHIELD_E2E=cli ./shield.test -test.run KernelE2E -test.v
//
// The server namespace has 203.0.113.1, the client 203.0.113.2-.5.
func TestKernelE2E(t *testing.T) {
	cli := os.Getenv("SHIELD_E2E")
	if cli == "" {
		t.Skip("set SHIELD_E2E (see the comment)")
	}
	for _, port := range []int{8443, 3306} {
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(port))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { time.Sleep(30 * time.Second); c.Close() }()
			}
		}()
	}
	nft := execNft{}
	defer nft.Apply("delete table inet " + table + "\n")
	base := params{TCPPorts: []int{8443}, UDPPorts: []int{8443}, Rate: 5, Burst: 5, MaxConn: 400, BanSeconds: 60,
		Firewall: true, OpenTCP: []portRange{{22, 22}, {8443, 8443}}, OpenUDP: []portRange{{8443, 8443}}}
	apply := func(p params) {
		t.Helper()
		if err := nft.Apply(render(p)); err != nil {
			t.Fatal(err)
		}
	}
	// connect opens n connections from src, held open, and counts the ones
	// that got through.
	connect := func(src string, port, n int) int {
		t.Helper()
		script := `
import socket, sys
src, port, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
ok, keep = 0, []
for _ in range(n):
    s = socket.socket()
    s.settimeout(0.5)
    s.bind((src, 0))
    try:
        s.connect(("203.0.113.1", port)); ok += 1; keep.append(s)
    except OSError:
        s.close()
print(ok)
`
		out, err := exec.Command("ip", "netns", "exec", cli, "python3", "-c", script, src, strconv.Itoa(port), strconv.Itoa(n)).CombinedOutput()
		if err != nil {
			t.Fatalf("client: %v: %s", err, out)
		}
		got, _ := strconv.Atoi(strings.TrimSpace(string(out)))
		return got
	}
	banned := func(addr string) bool {
		data, err := nft.List("set", "inet", table, "ban4")
		if err != nil {
			t.Fatal(err)
		}
		elems, _ := parseSet(data)
		for _, e := range elems {
			if e.addr.String() == addr {
				return true
			}
		}
		return false
	}

	enableAccounting()
	apply(base)
	apply(base) // idempotent
	if got := connect("203.0.113.2", 8443, 3); got != 3 {
		t.Fatalf("node port: %d of 3 connected", got)
	}
	if got := connect("203.0.113.2", 3306, 2); got != 0 {
		t.Fatalf("closed port: %d of 2 connected", got)
	}
	t.Log("port firewall: node port open, other listener closed")

	// Warm-up: over the rate loses the excess, no ban.
	if got := connect("203.0.113.4", 8443, 40); got >= 40 || banned("203.0.113.4") {
		t.Fatalf("warm-up: %d of 40, banned=%v", got, banned("203.0.113.4"))
	}
	base.Ban = true
	apply(base)
	if got := connect("203.0.113.2", 8443, 40); got >= 40 {
		t.Fatalf("flood: all %d connected", got)
	}
	if !banned("203.0.113.2") {
		t.Fatal("flooding address not banned")
	}
	if got := connect("203.0.113.2", 8443, 1); got != 0 {
		t.Fatal("banned address still connects")
	}
	t.Log("flood: banned, and stays out")

	if err := nft.Apply(refresh("trust", []netip.Addr{mustAddr("203.0.113.3")}, 600)); err != nil {
		t.Fatal(err)
	}
	if got := connect("203.0.113.3", 8443, 40); got != 40 {
		t.Fatalf("trusted address: %d of 40 connected", got)
	}
	t.Log("trusted address: no limits")

	// A CDN edge: one connection carries real traffic, then the edge opens
	// connections faster than any single address may.
	heavy := `
import socket, sys
s = socket.socket(); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
s.bind(("203.0.113.6", 0)); s.connect(("203.0.113.1", 8443))
import time
for _ in range(2600):
    s.send(b"x"); time.sleep(0.0005)
time.sleep(0.5)
print("ok")
`
	if out, err := exec.Command("ip", "netns", "exec", cli, "python3", "-c", heavy).CombinedOutput(); err != nil {
		t.Fatalf("heavy client: %v: %s", err, out)
	}
	data, _ := nft.List("set", "inet", table, "busy4")
	if !strings.Contains(string(data), "203.0.113.6") {
		t.Fatalf("busy address not learned: %s", data)
	}
	if got := connect("203.0.113.6", 8443, 60); got != 60 || banned("203.0.113.6") {
		t.Fatalf("busy address limited: %d of 60, banned=%v", got, banned("203.0.113.6"))
	}
	t.Log("CDN or relay edge: learned from real traffic, never limited")

	base.Lockdown = true
	apply(base)
	if got := connect("203.0.113.5", 8443, 1); got != 0 {
		t.Fatal("unknown address connected during lockdown")
	}
	if err := nft.Apply(refresh("known", []netip.Addr{mustAddr("203.0.113.5")}, 600)); err != nil {
		t.Fatal(err)
	}
	if got := connect("203.0.113.5", 8443, 1); got != 1 {
		t.Fatal("known address refused during lockdown")
	}
	t.Log("lockdown: only known addresses")

	// Unban, as a user signing in does.
	if err := nft.Apply(remove("ban", []netip.Addr{mustAddr("203.0.113.2")})); err != nil {
		t.Fatal(err)
	}
	if banned("203.0.113.2") {
		t.Fatal("unban failed")
	}
	// Rendering again keeps bans and trust.
	if err := nft.Apply(refresh("ban", []netip.Addr{mustAddr("203.0.113.4")}, 60)); err != nil {
		t.Fatal(err)
	}
	apply(base)
	if !banned("203.0.113.4") {
		t.Fatal("re-rendering dropped a ban")
	}
	t.Log("re-rendering keeps bans")
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// TestKernelE2EManager runs the whole shield as the server does.
func TestKernelE2EManager(t *testing.T) {
	if os.Getenv("SHIELD_E2E") == "" {
		t.Skip("set SHIELD_E2E (see TestKernelE2E)")
	}
	oldWarm, oldTick, oldScan := warmup, tickEvery, scanEvery
	warmup, tickEvery, scanEvery = 0, 50*time.Millisecond, 200*time.Millisecond
	defer func() { warmup, tickEvery, scanEvery = oldWarm, oldTick, oldScan }()
	state := t.TempDir() + "/state.json"
	Start(conf.ShieldConfig{OpenPorts: []string{"9000/tcp"}}, state)
	if current.Load() == nil {
		t.Fatal("not started")
	}
	SetNode("n", 8443, "vless", "")
	Trust("203.0.113.3:40000", "user")
	time.Sleep(time.Second)
	s, err := Status()
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + s)
	for _, want := range []string{"Node ports:      tcp 8443 | udp 8443", "22", "9000", "Trusted now:     1"} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if err := Unban("203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	Stop()
	if _, err := Status(); err == nil {
		t.Fatal("table left behind")
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatal("state not saved: ", err)
	}
}
