package sing

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
	vCore "github.com/PoriyaVali/V2bX/core"
	"github.com/PoriyaVali/V2bX/limiter"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	sjson "github.com/sagernet/sing/common/json"
)

// socks5Connect opens a CONNECT to target, an IPv4 address and port, through
// a SOCKS5 inbound on port.
func socks5Connect(port int, target string) (net.Conn, error) {
	host, ps, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	p, _ := strconv.Atoi(ps)
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	reply := make([]byte, 10)
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		c.Close()
		return nil, err
	}
	if _, err := io.ReadFull(c, reply[:2]); err != nil {
		c.Close()
		return nil, err
	}
	req := append([]byte{5, 1, 0, 1}, net.ParseIP(host).To4()...)
	if _, err := c.Write(binary.BigEndian.AppendUint16(req, uint16(p))); err != nil {
		c.Close()
		return nil, err
	}
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		c.Close()
		return nil, fmt.Errorf("connect refused: %v", err)
	}
	return c, nil
}

// transportSing runs this core, which lets users go to loopback, and an echo
// server there.
func transportSing(t *testing.T) (*Sing, string) {
	t.Helper()
	limiter.Init()
	sc := conf.NewSingConfig()
	sc.AllowPrivateDestinations = true // the echo server is on loopback
	sc.LogConfig.Disabled = true
	c, err := New(&conf.CoreConfig{Type: "sing", SingConfig: sc})
	if err != nil {
		t.Fatal(err)
	}
	b := c.(*Sing)
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
		}
	}()
	return b, echo.Addr().String()
}

var transportUser = panel.UserInfo{Id: 7, Uuid: "3b1f6c1e-5d7a-4c55-9b0e-6f2d7e8a9c10"}

// transportNode is a node with that user, and what a sing-box client is told
// of it.
type transportNode struct {
	tag      string
	port     int
	info     *panel.NodeInfo
	outbound string // but for the server, its port and the transport
	edit     func(*option.V2RayTransportOptions)
}

func addTransportNode(t *testing.T, b *Sing, protocol, network, settings string, security int, edit func(*panel.TlsSettings)) transportNode {
	t.Helper()
	n := transportNode{
		tag: fmt.Sprintf("transport-%s-%s-%d", protocol, network, security), port: freeTCPPort(t),
		info: &panel.NodeInfo{Type: protocol, Security: security}, outbound: fmt.Sprintf(`"type":%q,"uuid":%q`, protocol, transportUser.Uuid),
	}
	options := &conf.Options{ListenIP: "127.0.0.1", SingOptions: conf.NewSingOptions()}
	var tls *panel.TlsSettings
	if protocol == "trojan" {
		tr := &panel.TrojanNode{Network: network, NetworkSettings: json.RawMessage(settings)}
		tr.ServerPort = n.port
		n.info.Trojan, n.info.Common = tr, &tr.CommonNode
		n.outbound = fmt.Sprintf(`"type":"trojan","password":%q`, transportUser.Uuid)
	} else {
		v := &panel.VAllssNode{Network: network, NetworkSettings: json.RawMessage(settings), Tls: security}
		v.ServerPort = n.port
		n.info.VAllss, n.info.Common, tls = v, &v.CommonNode, &v.TlsSettings
	}
	switch security {
	case panel.Tls:
		cert, key := decoyTestCert(t)
		options.CertConfig = &conf.CertConfig{CertMode: "file", CertDomain: "node.test", CertFile: cert, KeyFile: key}
		n.outbound += `,"tls":{"enabled":true,"server_name":"node.test","insecure":true}`
	case panel.Reality:
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		*tls = panel.TlsSettings{ServerName: "cover.test", ShortId: "0123abcd", PrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes())}
		edit(tls)
		n.outbound += fmt.Sprintf(`,"tls":{"enabled":true,"server_name":"cover.test","utls":{"enabled":true},"reality":{"enabled":true,"public_key":%q,"short_id":"0123abcd"}}`,
			base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()))
	}
	limiter.AddLimiter(n.tag, &conf.LimitConfig{}, []panel.UserInfo{transportUser}, nil)
	t.Cleanup(func() { limiter.DeleteLimiter(n.tag) })
	if err := b.AddNode(n.tag, n.info, options); err != nil {
		if security == panel.Reality && strings.Contains(err.Error(), "with_utls") {
			t.Skip("this build has no uTLS, and so no REALITY")
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.DelNode(n.tag) })
	if _, err := b.AddUsers(&vCore.AddUsersParams{Tag: n.tag, Users: []panel.UserInfo{transportUser}, NodeInfo: n.info}); err != nil {
		t.Fatal(err)
	}
	return n
}

const relayedClient = "192.0.2.7"

// relayed is the node behind a relay that names relayedClient as its client, in
// version 2 of the PROXY protocol.
func (n transportNode) relayed(t *testing.T) transportNode {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	node := net.JoinHostPort("127.0.0.1", strconv.Itoa(n.port))
	header := "\r\n\r\n\x00\r\nQUIT\n" + "\x21\x11\x00\x0c" + "\xc0\x00\x02\x07" + "\xc0\x00\x02\x01" + "\x16\x2e\x01\xbb"
	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			node, err := net.Dial("tcp", node)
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
	n.port = l.Addr().(*net.TCPAddr).Port
	return n
}

// client runs a sing-box client of the node, and returns a connection to target
// through it.
func (n transportNode) client(t *testing.T, transport, target string) net.Conn {
	t.Helper()
	socks := freeTCPPort(t)
	config := fmt.Sprintf(`{"log":{"disabled":true},
	  "inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":%d}],
	  "outbounds":[{%s,"tag":"proxy","server":"127.0.0.1","server_port":%d,"transport":%s}],
	  "route":{"final":"proxy"}}`, socks, n.outbound, n.port, transport)
	ctx := box.Context(context.Background(), include.InboundRegistry(), include.OutboundRegistry(),
		include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry())
	options, err := sjson.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	if n.edit != nil {
		switch o := options.Outbounds[0].Options.(type) {
		case *option.VLESSOutboundOptions:
			n.edit(o.Transport)
		case *option.VMessOutboundOptions:
			n.edit(o.Transport)
		case *option.TrojanOutboundOptions:
			n.edit(o.Transport)
		}
	}
	client, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	conn, err := socks5Connect(socks, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// 🔴 Users reach VLESS, VMess and Trojan nodes over WebSocket, and VLESS and
// VMess nodes over HTTPUpgrade. They were all refused from v1.10.0 on: these
// transports hand their connections on with a fresh context, which lost the
// node generation the hook requires, and the hook closed each connection
// without a word. TCP and gRPC nodes kept working, so only these nodes went
// dark.
func TestSing_WebSocketAndHTTPUpgradeNodesAdmitUsers(t *testing.T) {
	b, echo := transportSing(t)
	for _, tc := range []struct {
		protocol, network, settings, transport string
	}{
		{"vless", "ws", `{"path":"/ws","headers":{"Host":"node.test"}}`, `{"type":"ws","path":"/ws","headers":{"Host":["node.test"]}}`},
		{"vmess", "ws", `{"path":"/ws","headers":{"Host":"node.test"}}`, `{"type":"ws","path":"/ws","headers":{"Host":["node.test"]}}`},
		{"trojan", "ws", `{"path":"/ws","headers":{"Host":"node.test"}}`, `{"type":"ws","path":"/ws","headers":{"Host":["node.test"]}}`},
		{"vless", "httpupgrade", `{"path":"/up","host":"node.test"}`, `{"type":"httpupgrade","path":"/up","host":"node.test"}`},
		{"vmess", "httpupgrade", `{"path":"/up","host":"node.test"}`, `{"type":"httpupgrade","path":"/up","host":"node.test"}`},
	} {
		t.Run(tc.protocol+"/"+tc.network, func(t *testing.T) {
			security := panel.None
			if tc.protocol == "trojan" { // which always runs over TLS
				security = panel.Tls
			}
			n := addTransportNode(t, b, tc.protocol, tc.network, tc.settings, security, nil)
			ping := func(n transportNode) {
				t.Helper()
				conn := n.client(t, tc.transport, echo)
				if _, err := conn.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, 4)
				if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
					t.Fatalf("echo = %q, %v: the node refused its user", got, err)
				}
			}
			ping(n)
			// A relay on the same machine says who its clients are. These
			// transports accept their connections themselves, and took what it
			// said for the beginning of a request.
			ping(n.relayed(t))
			if ips := onlineIPs(t, n.tag); len(ips) != 1 || ips[0] != relayedClient {
				t.Error("online:", ips)
			}
		})
	}
}
