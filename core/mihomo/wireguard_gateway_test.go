//go:build with_gvisor

package mihomo

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// An independent userspace WireGuard peer and an echo service inside its
// virtual network. No OS tunnel interface, route changes or provider keys.
func TestWireGuardGatewayRoundTrip(t *testing.T) {
	dst := netip.MustParseAddrPort("192.0.2.77:443")
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{dst.Addr()}, nil, 1400)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(dev.Close)
	upstream, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	local, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = dev.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\npublic_key=%x\nallowed_ip=192.0.2.78/32\n", upstream.Bytes(), local.PublicKey().Bytes())); err != nil {
		t.Fatal(err)
	}
	if err = dev.Up(); err != nil {
		t.Fatal(err)
	}
	cfg, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	port := 0
	for line := range strings.SplitSeq(cfg, "\n") {
		if v, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, _ = strconv.Atoi(v)
		}
	}
	if port == 0 {
		t.Fatal("no WireGuard endpoint")
	}
	l, err := stack.ListenTCPAddrPort(dst)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		c, e := l.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	enc := base64.StdEncoding.EncodeToString
	_, info := gatewayNode(t, "wireguard", map[string]any{
		"type": "wireguard", "ip": "192.0.2.78/32", "private-key": enc(local.Bytes()), "udp": true,
		"peers": []any{map[string]any{"server": "127.0.0.1", "port": port, "public-key": enc(upstream.PublicKey().Bytes()), "allowed-ips": []string{"192.0.2.77/32"}}},
	})
	p := client(t, info, subscriber, map[string]any{"type": "socks5", "tls": true})
	if err = roundtrip(dial(t, p, dst.String()), []byte("WireGuard gateway round trip")); err != nil {
		t.Fatal(err)
	}
}
