package mihomo

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
	vCore "github.com/PoriyaVali/V2bX/core"
	"github.com/PoriyaVali/V2bX/limiter"
	C "github.com/metacubex/mihomo/constant"
	"golang.org/x/crypto/ssh"
)

func gatewayNode(t *testing.T, typ string, params map[string]any) (*Core, *panel.NodeInfo) {
	t.Helper()
	core, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	c := core.(*Core)
	tag := t.Name()
	users := []panel.UserInfo{subscriber}
	limiter.AddLimiter(tag, &conf.LimitConfig{ConnLimit: 64}, users, map[int]int{})
	t.Cleanup(func() { _ = c.Close(); limiter.DeleteLimiter(tag) })
	m := &panel.MihomoNode{CommonNode: panel.CommonNode{ServerPort: freePort(t)}, Username: "{{uuid}}", Password: "{{uuid}}", TLS: true, Gateway: params}
	info := &panel.NodeInfo{Type: typ, Common: &m.CommonNode, Mihomo: m, Security: panel.Tls}
	opt := &conf.Options{ListenIP: "127.0.0.1", CertConfig: certificate(t)}
	if err = c.AddNode(tag, info, opt); err != nil {
		t.Fatal(err)
	}
	if _, err = c.AddUsers(&vCore.AddUsersParams{Tag: tag, Users: users, NodeInfo: info}); err != nil {
		t.Fatal(err)
	}
	return c, info
}

// Optional contract exported by Irboard's MihomoNodesTest. Construct all
// seven real adapters and listeners without joining anyone's network.
func TestPanelGatewayContract(t *testing.T) {
	dir := os.Getenv("IRBOARD_GATEWAY_CONTRACT_DIR")
	if dir == "" {
		t.Skip("set IRBOARD_GATEWAY_CONTRACT_DIR to test Irboard payloads")
	}
	data, err := os.ReadFile(dir + "/gateways.json")
	if err != nil {
		t.Fatal(err)
	}
	var contracts map[string]*panel.MihomoNode
	if err = json.Unmarshal(data, &contracts); err != nil {
		t.Fatal(err)
	}
	home := C.Path.HomeDir()
	C.SetHomeDir(t.TempDir())
	defer C.SetHomeDir(home)
	for _, typ := range panel.GatewayTypes() {
		t.Run(typ, func(t *testing.T) {
			m := contracts[typ]
			if err := m.ValidateGateway(typ); err != nil {
				t.Fatal(err)
			}
			c, _ := gatewayNode(t, typ, m.Gateway)
			n, _ := c.get(t.Name())
			if n.gateway == nil || n.gatewayUDP != (typ != "ssh") {
				t.Fatal("unexpected adapter or UDP capability")
			}
		})
	}
}

func TestGatewayBoundaries(t *testing.T) {
	for _, typ := range panel.GatewayTypes() {
		m := &panel.MihomoNode{Gateway: map[string]any{"type": panel.GatewayType(typ)}, Username: "{{uuid}}", Password: "{{uuid}}"}
		if m.ValidateGateway(typ) == nil {
			t.Fatalf("accepted non-TLS %s", typ)
		}
		m.TLS = true
		if m.ValidateGateway("socks5") == nil {
			t.Fatal("unexpected gateway on native SOCKS node")
		}
		m.Gateway["type"] = "direct"
		if m.ValidateGateway(typ) == nil {
			t.Fatal("wrong upstream accepted")
		}
		for _, key := range []string{"dialer-proxy", "interface-name", "state-dir", "planet", "listeners", "proxy-networks"} {
			if _, err := gatewayOptions(t.Name(), typ, map[string]any{key: "bogus"}); err == nil {
				t.Fatalf("accepted %s on %s", key, typ)
			}
		}
	}
	for _, in := range []map[string]any{{"type": "ssh"}, {"type": "ssh", "host-key": []string{"key"}, "private-key": "/etc/test"}} {
		in["server"] = "127.0.0.1"
		in["port"] = 22
		if _, err := gatewayOptions(t.Name(), "ssh", in); err == nil {
			t.Fatal("missing pin or file key accepted")
		}
	}
}

// The test SSH host echoes direct-tcpip channels locally. It never dials
// the documentation address requested by the subscriber.
func TestSSHGatewayAccountingAndRevocation(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if m.User() == "service" && string(p) == "upstream-only" {
			return nil, nil
		}
		return nil, errors.New("unexpected credentials")
	}}
	config.AddHostKey(key)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		socket, e := l.Accept()
		if e != nil {
			return
		}
		defer socket.Close()
		conn, channels, requests, e := ssh.NewServerConn(socket, config)
		if e != nil {
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(requests)
		for ch := range channels {
			if ch.ChannelType() != "direct-tcpip" {
				_ = ch.Reject(ssh.Prohibited, "unsupported")
				continue
			}
			stream, reqs, e := ch.Accept()
			if e != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			go func() { defer stream.Close(); _, _ = io.Copy(stream, stream) }()
		}
	}()
	c, info := gatewayNode(t, "ssh", map[string]any{"type": "ssh", "server": "127.0.0.1", "port": l.Addr().(*net.TCPAddr).Port, "username": "service", "password": "upstream-only", "host-key": []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey())))}})
	p := client(t, info, subscriber, map[string]any{"type": "socks5", "tls": true})
	conn := dial(t, p, "192.0.2.77:443")
	payload := []byte("gateway round trip")
	if err = roundtrip(conn, payload); err != nil {
		t.Fatal(err)
	}
	await(t, func() bool {
		traffic, _ := c.GetUserTrafficSlice(t.Name(), false)
		return len(traffic) == 1 && traffic[0].Upload == int64(len(payload)) && traffic[0].Download == int64(len(payload))
	})
	if err = c.DelUsers([]panel.UserInfo{subscriber}, t.Name(), info); err != nil {
		t.Fatal(err)
	}
	if roundtrip(conn, payload) == nil {
		t.Fatal("removed user remained connected")
	}
}

func TestGatewayFailureNeverDialsDirect(t *testing.T) {
	c, _ := gatewayNode(t, "gostrelay", map[string]any{"type": "gost-relay", "server": "127.0.0.1", "port": freePort(t)})
	n, _ := c.get(t.Name())
	dst := netip.MustParseAddrPort(tcpEcho(t))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := n.dialTCP(ctx, []netip.Addr{dst.Addr()}, dst.Port()); !errors.Is(err, errGatewayDial) {
		t.Fatal("failed upstream allowed direct TCP")
	}
	if _, err := n.dialUDP(ctx, dst.String()); !errors.Is(err, errGatewayDial) {
		t.Fatal("unexpected UDP")
	}
}

// A local GOST Relay peer consumes the request header and echoes both raw
// streams and length-prefixed datagrams. Nothing reaches the requested IP.
func TestGOSTGatewayTCPAndUDP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer conn.Close()
				var h [4]byte
				if _, e := io.ReadFull(conn, h[:]); e != nil || h[0] != 1 || (h[1] != 1 && h[1] != 0x81) {
					return
				}
				if _, e := io.CopyN(io.Discard, conn, int64(h[2])<<8|int64(h[3])); e != nil {
					return
				}
				if _, e := conn.Write([]byte{1, 0, 0, 0}); e != nil {
					return
				}
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	c, info := gatewayNode(t, "gostrelay", map[string]any{"type": "gost-relay", "server": "127.0.0.1", "port": l.Addr().(*net.TCPAddr).Port, "udp": true})
	p := client(t, info, subscriber, map[string]any{"type": "socks5", "tls": true})
	payload := []byte("GOST gateway")
	dst := netip.MustParseAddrPort("192.0.2.77:443")
	if err = roundtrip(dial(t, p, dst.String()), payload); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	m := metadata(t, dst.String())
	m.NetWork = C.UDP
	pc, err := p.ListenPacketContext(ctx, m)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err = pc.WriteTo(payload, net.UDPAddrFromAddrPort(dst)); err != nil {
		t.Fatal(err)
	}
	var response [128]byte
	n, src, err := pc.ReadFrom(response[:])
	if err != nil || src.String() != dst.String() || string(response[:n]) != string(payload) {
		t.Fatalf("UDP relay failed: %v, %v", src, err)
	}
	await(t, func() bool {
		traffic, _ := c.GetUserTrafficSlice(t.Name(), false)
		return len(traffic) == 1 && traffic[0].Upload == 2*int64(len(payload)) && traffic[0].Download == 2*int64(len(payload))
	})
}
