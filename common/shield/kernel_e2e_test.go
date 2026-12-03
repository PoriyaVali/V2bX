//go:build linux

package shield

import (
	"io"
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
	SetNode("n", 8443, "vless", "", "", "")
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

// TestKernelE2EManagerMDNS: the running shield picks how MDNS skips
// connection tracking from the real ruleset: untracked on a clean machine,
// the short timeout once an iptables-nft rule redirects another port to the
// MDNS one, and answers through the redirect then arrive.
func TestKernelE2EManagerMDNS(t *testing.T) {
	if os.Getenv("SHIELD_E2E") == "" {
		t.Skip("set SHIELD_E2E (see TestKernelE2E)")
	}
	oldWarm, oldTick, oldScan := warmup, tickEvery, scanEvery
	warmup, tickEvery, scanEvery = 0, 50*time.Millisecond, 200*time.Millisecond
	defer func() { warmup, tickEvery, scanEvery = oldWarm, oldTick, oldScan }()
	chains := func() string {
		out, err := exec.Command("nft", "list", "table", "inet", table).CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		return string(out)
	}
	waitFor := func(want string) string {
		var got string
		for i := 0; i < 40; i++ {
			if got = chains(); strings.Contains(got, want) {
				return got
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("no %q in\n%s", want, got)
		return ""
	}
	dns, err := net.ListenPacket("udp", ":53")
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := dns.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = dns.WriteTo(buf[:n], from)
		}
	}()
	// ask sends 20 queries to port from a connected socket, which takes an
	// answer only from that port, and counts the answers.
	ask := func(port int) int {
		t.Helper()
		script := `
import socket, sys
got = 0
for i in range(20):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.5)
    s.bind(("203.0.113.2", 0)); s.connect(("203.0.113.1", int(sys.argv[1])))
    try:
        s.send(b"q%d" % i)
        if s.recv(100) == b"q%d" % i: got += 1
    except OSError: pass
    s.close()
print(got)
`
		out, err := exec.Command("ip", "netns", "exec", os.Getenv("SHIELD_E2E"), "python3", "-c", script, strconv.Itoa(port)).CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
		return n
	}
	Start(conf.ShieldConfig{}, t.TempDir()+"/state.json")
	defer Stop()
	SetNode("m", 53, "mdns", "", "", "mdns:13")
	got := waitFor("udp dport @untrack_udp fib daddr type local notrack")
	if !strings.Contains(got, `oifname != "lo" udp sport @untrack_udp notrack`) || strings.Contains(got, "ct timeout set") {
		t.Fatalf("clean machine: not untracked both ways\n%s", got)
	}
	t.Log("clean machine: MDNS queries and answers untracked")

	if got := ask(53); got != 20 {
		t.Fatalf("untracked: %d of 20 queries to 53 answered", got)
	}

	// iptables-nft (as Docker or a port forward writes it) sends 5353 to the
	// MDNS port. The query arrives tracked on 5353, so its answer from 53
	// must stay tracked to be translated back to 5353.
	if out, err := exec.Command("iptables-nft", "-t", "nat", "-A", "PREROUTING", "-p", "udp", "--dport", "5353", "-j", "REDIRECT", "--to-ports", "53").CombinedOutput(); err != nil {
		t.Skipf("iptables-nft unavailable: %v %s", err, out)
	}
	defer exec.Command("nft", "delete", "table", "ip", "nat").Run()
	if got := ask(5353); got != 0 {
		t.Fatalf("the answer through a redirect arrived although untracked (%d); the test proves nothing", got)
	}
	// A new MDNS port makes the shield check again; it finds the redirect.
	SetNode("m2", 5300, "mdns", "", "", "mdns:14")
	got = waitFor(`ct timeout set "mdns4"`)
	if strings.Contains(got, "notrack") {
		t.Fatalf("a redirect to the MDNS port: still untracked\n%s", got)
	}
	if got := ask(5353); got != 20 {
		t.Fatalf("through the redirect: %d of 20 answered", got)
	}
	if got := ask(53); got != 20 {
		t.Fatalf("direct, short timeout: %d of 20 answered", got)
	}
	t.Log("a redirect to the MDNS port: kept tracked (5 s), and answers come back through it")
}

// TestKernelE2EMDNSForwarded: a DNS query the server only routes (a VPN
// client's or a container's, to a resolver elsewhere) keeps its entry, which
// masquerade needs; only queries to the server itself skip tracking.
func TestKernelE2EMDNSForwarded(t *testing.T) {
	cli := os.Getenv("SHIELD_E2E")
	if cli == "" {
		t.Skip("set SHIELD_E2E (see TestKernelE2E)")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatal(args, err, string(out))
		}
	}
	// A resolver at 198.51.100.2 behind the server, with no route back to the
	// client: only a masqueraded query can be answered.
	run("ip", "netns", "add", "e2eup")
	defer exec.Command("ip", "netns", "del", "e2eup").Run()
	run("ip", "link", "add", "vu", "type", "veth", "peer", "name", "vup")
	run("ip", "link", "set", "vup", "netns", "e2eup")
	run("ip", "addr", "add", "198.51.100.1/24", "dev", "vu")
	run("ip", "link", "set", "vu", "up")
	run("ip", "-n", "e2eup", "addr", "add", "198.51.100.2/24", "dev", "vup")
	run("ip", "-n", "e2eup", "link", "set", "vup", "up")
	run("sysctl", "-qw", "net.ipv4.ip_forward=1")
	run("ip", "-n", cli, "route", "add", "198.51.100.0/24", "via", "203.0.113.1")
	defer exec.Command("ip", "-n", cli, "route", "del", "198.51.100.0/24").Run()
	nft := execNft{}
	if err := nft.Apply("add table ip e2emasq\nadd chain ip e2emasq post { type nat hook postrouting priority 100; }\nadd rule ip e2emasq post oifname \"vu\" masquerade\n"); err != nil {
		t.Fatal(err)
	}
	defer nft.Apply("delete table ip e2emasq\n")
	echo := exec.Command("ip", "netns", "exec", "e2eup", "python3", "-c", `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("198.51.100.2", 53))
while True:
    d, a = s.recvfrom(1500)
    try: s.sendto(d, a)
    except OSError: pass  # an unmasqueraded query: no route back
`)
	if err := echo.Start(); err != nil {
		t.Fatal(err)
	}
	defer echo.Process.Kill()
	time.Sleep(300 * time.Millisecond)
	ask := func() int {
		t.Helper()
		out, err := exec.Command("ip", "netns", "exec", cli, "python3", "-c", `
import socket
got = 0
for i in range(10):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.5)
    s.bind(("203.0.113.2", 0)); s.connect(("198.51.100.2", 53))
    try:
        s.send(b"q%d" % i)
        if s.recv(100) == b"q%d" % i: got += 1
    except OSError: pass
    s.close()
print(got)
`).CombinedOutput()
		if err != nil {
			t.Fatal(err, string(out))
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
		return n
	}
	if got := ask(); got != 10 {
		t.Fatalf("without the shield: %d of 10 forwarded queries answered; the setup is wrong", got)
	}
	defer nft.Apply("delete table inet " + table + "\n")
	p := params{UDPPorts: []int{53}, Exempt: []int{53}, Untrack: []int{53}, UntrackMode: untrackNotrack,
		Rate: 50, Burst: 100, MaxConn: 400, BanSeconds: 60, Ban: true}
	rendered := render(p)
	// Untracking every packet to port 53, the forwarded query loses its
	// masquerade: this is what the rule must not do.
	if err := nft.Apply(strings.Replace(rendered, " fib daddr type local notrack", " notrack", 1)); err != nil {
		t.Fatal(err)
	}
	if got := ask(); got != 0 {
		t.Fatalf("untracked forwarded queries were answered (%d); the test proves nothing", got)
	}
	if err := nft.Apply(rendered); err != nil {
		t.Fatal(err)
	}
	if got := ask(); got != 10 {
		t.Fatalf("forwarded DNS through the shield: %d of 10 answered", got)
	}
	t.Log("a routed DNS query stays tracked and masqueraded; only queries to the server skip tracking")
}

// TestKernelE2EScanners: the scanner trap against real traffic.
func TestKernelE2EScanners(t *testing.T) {
	cli := os.Getenv("SHIELD_E2E")
	if cli == "" {
		t.Skip("set SHIELD_E2E (see TestKernelE2E)")
	}
	for _, port := range []int{8443, 22} {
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
				go func() { time.Sleep(10 * time.Second); c.Close() }()
			}
		}()
	}
	nft := execNft{}
	defer nft.Apply("delete table inet " + table + "\n")
	p := params{TCPPorts: []int{8443}, UDPPorts: []int{8443}, Rate: 50, Burst: 100, MaxConn: 400, BanSeconds: 60, Ban: true,
		Trap: true, LitTCP: []portRange{{22, 22}, {8443, 8443}}, LitUDP: []portRange{{8443, 8443}},
		SSH: []portRange{{22, 22}}, Ephemeral: portRange{32768, 60999}, ScanSeconds: 600}
	if err := nft.Apply(render(p)); err != nil {
		t.Fatal(err)
	}
	// The machine's own firewall drops closed ports first (ufw and iptables
	// sit at priority 0): the trap must still see the knocks.
	if err := nft.Apply("add table inet e2e_other\nadd chain inet e2e_other in { type filter hook input priority 0; policy accept; }\nadd rule inet e2e_other in tcp dport 1000-1010 drop\n"); err != nil {
		t.Fatal(err)
	}
	defer nft.Apply("delete table inet e2e_other\n")
	knock := func(src string, ports ...int) {
		t.Helper()
		var list []string
		for _, p := range ports {
			list = append(list, strconv.Itoa(p))
		}
		script := `
import socket, sys
src = sys.argv[1]
for p in sys.argv[2].split(","):
    s = socket.socket(); s.settimeout(0.3); s.bind((src, 0))
    try: s.connect(("203.0.113.1", int(p)))
    except OSError: pass
    s.close()
`
		if out, err := exec.Command("ip", "netns", "exec", cli, "python3", "-c", script, src, strings.Join(list, ",")).CombinedOutput(); err != nil {
			t.Fatalf("knock: %v: %s", err, out)
		}
	}
	connects := func(src string, port int) bool {
		t.Helper()
		script := `
import socket, sys
s = socket.socket(); s.settimeout(1); s.bind((sys.argv[1], 0))
try: s.connect(("203.0.113.1", int(sys.argv[2]))); print("yes")
except OSError: print("no")
`
		out, err := exec.Command("ip", "netns", "exec", cli, "python3", "-c", script, src, strconv.Itoa(port)).CombinedOutput()
		if err != nil {
			t.Fatalf("connect: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out)) == "yes"
	}
	scanner := func(addr string) bool {
		data, err := nft.List("set", "inet", table, "scan4")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(data), `"`+addr+`"`)
	}

	knock("203.0.113.7", 1001, 1002, 1003)
	if scanner("203.0.113.7") {
		t.Fatal("banned after three dark ports")
	}
	knock("203.0.113.6", 1001, 1001, 1001, 1001, 1001, 1001)
	knock("203.0.113.5", 40001, 40002, 40003, 40004, 40005)
	if err := nft.Apply(refresh("trust", []netip.Addr{mustAddr("203.0.113.3")}, 600)); err != nil {
		t.Fatal(err)
	}
	knock("203.0.113.3", 1001, 1002, 1003, 1004, 1005, 1006)
	for _, a := range []string{"203.0.113.6", "203.0.113.5", "203.0.113.3"} {
		if scanner(a) {
			t.Fatalf("%s banned (one port again and again, the ephemeral range, or trusted)", a)
		}
	}
	if !connects("203.0.113.7", 8443) {
		t.Fatal("node port refused before the ban")
	}
	knock("203.0.113.7", 1004)
	if !scanner("203.0.113.7") {
		t.Fatal("not banned after a fourth dark port")
	}
	if connects("203.0.113.7", 8443) {
		t.Fatal("a banned scanner reached the node port")
	}
	if !connects("203.0.113.7", 22) {
		t.Fatal("a banned scanner lost SSH")
	}
	if exec.Command("ip", "netns", "exec", cli, "ping", "-c1", "-W1", "-I", "203.0.113.7", "203.0.113.1").Run() == nil {
		t.Fatal("a banned scanner got an answer to its ping")
	}
	if exec.Command("ip", "netns", "exec", cli, "ping", "-c1", "-W1", "-I", "203.0.113.6", "203.0.113.1").Run() != nil {
		t.Fatal("ping from a stranger got no answer")
	}
	// A known user sharing a scanner's address (carrier NAT) still gets in.
	if err := nft.Apply(refresh("scan", []netip.Addr{mustAddr("203.0.113.4")}, 600) + refresh("known", []netip.Addr{mustAddr("203.0.113.4")}, 600)); err != nil {
		t.Fatal(err)
	}
	if !connects("203.0.113.4", 8443) {
		t.Fatal("a known user was dropped with the scanner sharing their address")
	}
	t.Log("trap: fourth dark port bans; repeats, ephemeral ports and users never do; SSH stays open, pings go unanswered")

	// The server's own connection to a banned address still works: replies
	// are never dropped.
	srv := exec.Command("ip", "netns", "exec", cli, "python3", "-c", `
import socket
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
l.bind(("203.0.113.7", 9999)); l.listen(1)
c, _ = l.accept(); c.sendall(c.recv(100)); c.close()
`)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()
	time.Sleep(300 * time.Millisecond)
	c, err := net.DialTimeout("tcp", "203.0.113.7:9999", 2*time.Second)
	if err != nil {
		t.Fatal("the server could not reach a banned address: ", err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("reply from a banned address dropped: %v", err)
	}
	c.Close()
	t.Log("replies from a banned scanner to the server's own connection pass")

	// An nmap Xmas probe (FIN, PSH, URG) to the node port marks a scanner.
	xmas := `
import socket, struct, sys
src, dst = sys.argv[1], "203.0.113.1"
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b)//2), b))
    s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
hdr = struct.pack("!HHIIBBHHH", 40000, 8443, 1, 0, 5 << 4, 0x29, 1024, 0, 0)
pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(hdr))
hdr = hdr[:16] + struct.pack("!H", csum(pseudo + hdr)) + hdr[18:]
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP); s.bind((src, 0))
s.sendto(hdr, (dst, 0))
`
	if out, err := exec.Command("ip", "netns", "exec", cli, "python3", "-c", xmas, "203.0.113.8").CombinedOutput(); err != nil {
		t.Fatalf("xmas: %v: %s", err, out)
	}
	time.Sleep(200 * time.Millisecond)
	if !scanner("203.0.113.8") {
		t.Fatal("an Xmas probe did not mark a scanner")
	}
	t.Log("Xmas probe: dropped and its sender banned")
	s, err := Status()
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + s)
}

// TestKernelE2EIPv6 needs the client namespace to hold 2001:db8:1:5::a,
// 2001:db8:1:5::b, 2001:db8:1:6::a and 2001:db8:1:7::2, the server
// 2001:db8:1::1. A ban, a flood limit or trust holds for the whole /64.
func TestKernelE2EIPv6(t *testing.T) {
	cli := os.Getenv("SHIELD_E2E")
	if cli == "" {
		t.Skip("set SHIELD_E2E (see TestKernelE2E)")
	}
	for _, port := range []int{8443, 22} {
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
				go func() { time.Sleep(10 * time.Second); c.Close() }()
			}
		}()
	}
	nft := execNft{}
	defer nft.Apply("delete table inet " + table + "\n")
	p := params{TCPPorts: []int{8443}, UDPPorts: []int{8443}, Rate: 50, Burst: 100, MaxConn: 400, BanSeconds: 60, Ban: true,
		Trap: true, LitTCP: []portRange{{22, 22}, {8443, 8443}}, LitUDP: []portRange{{8443, 8443}},
		SSH: []portRange{{22, 22}}, Ephemeral: portRange{32768, 60999}, ScanSeconds: 600}
	if err := nft.Apply(render(p)); err != nil {
		t.Fatal(err)
	}
	inSet := func(set, addr string) bool {
		data, err := nft.List("set", "inet", table, set)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(data), `"`+addr+`"`)
	}
	// What userspace writes lands in the kernel as the /64.
	if err := nft.Apply(refresh("ban", []netip.Addr{mustAddr("2001:db8:1:9::99")}, 600)); err != nil {
		t.Fatal(err)
	}
	if !inSet("ban6", "2001:db8:1:9::") {
		t.Fatal("ban6 does not hold the /64")
	}
	if err := nft.Apply(remove("ban", []netip.Addr{mustAddr("2001:db8:1:9::1")})); err != nil || inSet("ban6", "2001:db8:1:9::") {
		t.Fatal("unbanning another address of the /64 left the ban: ", err)
	}
	if ln, err := net.Listen("tcp6", "[::1]:0"); err != nil {
		t.Skip("no IPv6 in this kernel; only the sets were checked")
	} else {
		ln.Close()
	}
	run := func(src, ports string) string {
		t.Helper()
		script := `
import socket, sys
src = sys.argv[1]
for p in sys.argv[2].split(","):
    s = socket.socket(socket.AF_INET6); s.settimeout(0.5); s.bind((src, 0))
    try: s.connect(("2001:db8:1::1", int(p))); print("yes")
    except OSError: print("no")
    s.close()
`
		out, err := exec.Command("ip", "netns", "exec", cli, "python3", "-c", script, src, ports).CombinedOutput()
		if err != nil {
			t.Fatalf("connect: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	connects := func(src string, port int) bool { return run(src, strconv.Itoa(port)) == "yes" }

	if !connects("2001:db8:1:5::b", 8443) {
		t.Fatal("node port refused before the ban")
	}
	// Two dark ports from each of two addresses in one /64: four in all.
	run("2001:db8:1:5::a", "1001,1002")
	run("2001:db8:1:5::b", "1003,1004")
	if !inSet("scan6", "2001:db8:1:5::") {
		t.Fatal("rotating inside a /64 escaped the scanner trap")
	}
	if connects("2001:db8:1:5::a", 8443) || connects("2001:db8:1:5::c", 8443) {
		t.Fatal("an address in a banned /64 reached the node port")
	}
	if !connects("2001:db8:1:5::a", 22) {
		t.Fatal("a banned /64 lost SSH")
	}
	if !connects("2001:db8:1:6::a", 8443) {
		t.Fatal("the neighbouring /64 was banned too")
	}

	// Trust from one address covers the user's next address.
	if err := nft.Apply(refresh("trust", []netip.Addr{mustAddr("2001:db8:1:7::1")}, 600)); err != nil {
		t.Fatal(err)
	}
	run("2001:db8:1:7::2", "1001,1002,1003,1004,1005")
	if inSet("scan6", "2001:db8:1:7::") {
		t.Fatal("a trusted /64 was banned")
	}

	// A ban written by userspace for one address holds for its /64.
	if err := nft.Apply(refresh("ban", []netip.Addr{mustAddr("2001:db8:1:6::99")}, 600)); err != nil {
		t.Fatal(err)
	}
	if connects("2001:db8:1:6::a", 8443) {
		t.Fatal("a ban on 2001:db8:1:6::99 did not cover 2001:db8:1:6::a")
	}
	t.Log("IPv6: scanner trap, trust and bans all hold per /64")
}

// TestKernelE2EMDNSUntracked: resolvers' queries to an MDNS port, each
// from a fresh source port, must not fill the connection tracking table, and
// must still be answered, beside a tracked node whose limits still hold.
func TestKernelE2EMDNSUntracked(t *testing.T) {
	cli := os.Getenv("SHIELD_E2E")
	if cli == "" {
		t.Skip("set SHIELD_E2E (see TestKernelE2E)")
	}
	dns, err := net.ListenPacket("udp", ":53")
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := dns.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = dns.WriteTo(buf[:n], from)
		}
	}()
	ln, err := net.Listen("tcp", ":2053")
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
			go func() { time.Sleep(10 * time.Second); c.Close() }()
		}
	}()
	nft := execNft{}
	defer nft.Apply("delete table inet " + table + "\n")
	base := params{TCPPorts: []int{2053}, UDPPorts: []int{53, 2053}, Exempt: []int{53}, Untrack: []int{53},
		Rate: 50, Burst: 100, MaxConn: 400, BanSeconds: 60, Ban: true,
		Firewall: true, OpenTCP: []portRange{{22, 22}, {2053, 2053}}, OpenUDP: []portRange{{53, 53}, {2053, 2053}},
		Trap: true, LitTCP: []portRange{{22, 22}, {2053, 2053}}, LitUDP: []portRange{{53, 53}, {2053, 2053}},
		SSH: []portRange{{22, 22}}, Ephemeral: portRange{32768, 60999}, ScanSeconds: 600}
	apply := func(p params) {
		t.Helper()
		if err := nft.Apply(render(p)); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		data, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count")
		if err != nil {
			t.Fatal(err)
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(data)))
		return n
	}
	// queries sends n queries from src, each from a new socket (a new
	// source port, as resolvers do), and counts the answers.
	queries := func(src string, n int) int {
		t.Helper()
		script := `
import socket, sys
src, n, got = sys.argv[1], int(sys.argv[2]), 0
for i in range(n):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.5); s.bind((src, 0))
    try:
        s.sendto(b"q%d" % i, ("203.0.113.1", 53))
        if s.recv(100) == b"q%d" % i: got += 1
    except OSError: pass
    s.close()
print(got)
`
		out, err := exec.Command("ip", "netns", "exec", cli, "python3", "-c", script, src, strconv.Itoa(n)).CombinedOutput()
		if err != nil {
			t.Fatalf("queries: %v: %s", err, out)
		}
		got, _ := strconv.Atoi(strings.TrimSpace(string(out)))
		return got
	}
	connects := func(src string, port int) bool {
		t.Helper()
		script := `
import socket, sys
s = socket.socket(); s.settimeout(1); s.bind((sys.argv[1], 0))
try: s.connect(("203.0.113.1", int(sys.argv[2]))); print("yes")
except OSError: print("no")
`
		out, _ := exec.Command("ip", "netns", "exec", cli, "python3", "-c", script, src, strconv.Itoa(port)).CombinedOutput()
		return strings.TrimSpace(string(out)) == "yes"
	}

	// Tracked, as before: every query is an entry for 30 seconds.
	p := base
	p.UntrackMode = untrackOff
	apply(p)
	before := count()
	if got := queries("203.0.113.2", 300); got != 300 {
		t.Fatalf("tracked: %d of 300 answered", got)
	}
	tracked := count() - before
	if tracked < 290 {
		t.Fatalf("tracked: only %d new entries for 300 queries; the measurement is wrong", tracked)
	}

	// Untracked: no entry at all, every query answered, through the port
	// firewall and the scanner trap.
	p.UntrackMode = untrackNotrack
	apply(p)
	before = count()
	if got := queries("203.0.113.3", 1000); got != 1000 {
		t.Fatalf("untracked: %d of 1000 answered", got)
	}
	if grew := count() - before; grew > 10 {
		t.Fatalf("untracked: 1000 queries still made %d entries", grew)
	}
	t.Logf("300 tracked queries made %d entries; 1000 untracked queries made %d", tracked, count()-before)
	// Banned addresses and scanners stay out, untracked or not.
	if err := nft.Apply(refresh("ban", []netip.Addr{mustAddr("203.0.113.4")}, 600) + refresh("scan", []netip.Addr{mustAddr("203.0.113.5")}, 600)); err != nil {
		t.Fatal(err)
	}
	if got := queries("203.0.113.4", 5); got != 0 {
		t.Fatalf("a banned address got %d answers", got)
	}
	if got := queries("203.0.113.5", 5); got != 0 {
		t.Fatalf("a scanner got %d answers", got)
	}
	// The tracked node beside it is unchanged: connects, and lockdown
	// shuts it to strangers but not to the allow list (the panel).
	if !connects("203.0.113.6", 2053) {
		t.Fatal("the TCP node beside the MDNS one refused a connection")
	}
	p.Lockdown = true
	p.Allow = []netip.Prefix{netip.MustParsePrefix("203.0.113.8/32")}
	apply(p)
	if connects("203.0.113.6", 2053) {
		t.Fatal("lockdown let a stranger in")
	}
	if !connects("203.0.113.8", 2053) {
		t.Fatal("lockdown shut out the panel")
	}
	if got := queries("203.0.113.6", 20); got != 20 {
		t.Fatalf("lockdown: MDNS answered %d of 20", got)
	}
	t.Log("banned and scanner addresses dropped; lockdown shuts strangers out of the TCP node but not the panel, and MDNS keeps answering")

	// The fallback: tracked, but gone in seconds.
	p.Lockdown, p.Allow = false, nil
	p.UntrackMode = untrackTimeout
	apply(p)
	time.Sleep(time.Second)
	before = count()
	if got := queries("203.0.113.7", 300); got != 300 {
		t.Fatalf("short timeout: %d of 300 answered", got)
	}
	if grew := count() - before; grew < 290 {
		t.Fatalf("short timeout: %d entries; the queries were not tracked", grew)
	}
	// nf_conntrack_count still counts an expired entry until the garbage
	// collector reaps it, so count the MDNS entries the kernel still lists
	// (the other tests leave TCP entries from the same addresses).
	listed := func(src string) int {
		data, err := os.ReadFile("/proc/net/nf_conntrack")
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, " udp ") && strings.Contains(line, " src="+src+" ") && strings.Contains(line, " dport=53 ") {
				n++
			}
		}
		return n
	}
	if n := listed("203.0.113.7"); n < 290 {
		t.Fatalf("short timeout: %d listed entries for 300 queries", n)
	}
	time.Sleep(time.Duration(untrackTimeoutSeconds+2) * time.Second)
	if left := listed("203.0.113.7"); left > 0 {
		t.Fatalf("short timeout: %d entries left after %d seconds", left, untrackTimeoutSeconds+2)
	}
	if listed("203.0.113.2") < 290 {
		t.Fatal("the tracked entries from before expired too; the measurement is wrong")
	}
	t.Logf("short timeout: 300 entries gone within %d seconds", untrackTimeoutSeconds+2)
}
