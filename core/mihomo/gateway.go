package mihomo

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/adapter"
	C "github.com/metacubex/mihomo/constant"
	M "github.com/sagernet/sing/common/metadata"
)

// Deliberately omit local file paths, interface overrides, proxy chaining
// and incoming listeners. Do not pass an arbitrary proxy from the panel.
var gatewayFields = map[string]string{
	"wireguard": "server port public-key pre-shared-key reserved allowed-ips ip ipv6 private-key workers mtu udp persistent-keepalive ip-stack amnezia-wg-option peers remote-dns-resolve dns refresh-server-ip-interval",
	"gostrelay": "server port forward udp tls mux sni username password skip-cert-verify name-cert-verify fingerprint certificate private-key client-fingerprint",
	"ssh":       "server port username password private-key private-key-passphrase host-key host-key-algorithms",
	"openvpn":   "server port proto dev cipher data-ciphers data-ciphers-fallback auth comp-lzo ca cert key tls-auth key-direction tls-crypt tls-crypt-v2 username password peer-info ping ping-restart tran-window handshake-timeout mtu udp ip-stack remote-dns-resolve dns",
	"tailscale": "hostname auth-key control-url ephemeral udp accept-routes exit-node exit-node-allow-lan-access",
	"zerotier":  "network identity-secret mtu ip-stack physical-mtu udp remote-dns-resolve dns low-bandwidth encrypted-hello primary-port secondary-port tcp-fallback-mode tcp-fallback-relay orbit remote-trace-target remote-trace-level",
	"easytier":  "network-name network-secret hostname ipv4 dhcp peers no-listener exit-nodes instance-name udp accept-dns enable-encryption encryption-algorithm private-mode latency-first disable-p2p enable-kcp-proxy disable-kcp-input enable-quic-proxy disable-quic-input mtu tld-dns-zone secure-mode local-private-key local-public-key",
}

var errGatewayDial = errors.New("gateway upstream connection failed")

func gatewayOptions(tag, protocol string, in map[string]any) (map[string]any, error) {
	if protocol == "ssh" || protocol == "gostrelay" || protocol == "openvpn" {
		host, ok := in["server"].(string)
		port, e := strconv.ParseUint(fmt.Sprint(in["port"]), 10, 16)
		if !ok || strings.TrimSpace(host) == "" || e != nil || port == 0 {
			return nil, errors.New("gateway requires a fixed upstream host and port")
		}
	}
	allowed := map[string]bool{}
	for _, field := range strings.Fields("type tfo mptcp ip-version " + gatewayFields[protocol]) {
		allowed[field] = true
	}
	options := make(map[string]any, len(in)+2)
	for key, value := range in {
		if !allowed[key] {
			return nil, errors.New("unsupported gateway option")
		}
		options[key] = value
	}
	id := fmt.Sprintf("gateway-%x", sha256.Sum256([]byte(tag)))
	options["name"] = id
	switch protocol {
	case "tailscale", "zerotier", "easytier":
		options["state-dir"] = "v2bx/" + id
	}
	switch protocol {
	case "gostrelay":
		if in["certificate"] != nil || in["private-key"] != nil {
			cert, _ := in["certificate"].(string)
			key, _ := in["private-key"].(string)
			if _, err := tls.X509KeyPair([]byte(cert), []byte(key)); err != nil {
				return nil, errors.New("GOST gateway requires an embedded certificate and key pair")
			}
		}
	case "wireguard":
		if _, ok := in["allowed-ips"]; ok {
			return nil, errors.New("use the WireGuard peers form for explicit routes")
		}
	case "ssh":
		if !nonemptyList(in["host-key"]) {
			return nil, errors.New("SSH gateway requires a pinned host key")
		}
	case "easytier":
		if !nonemptyList(in["peers"]) {
			return nil, errors.New("EasyTier gateway requires a peer")
		}
		options["no-listener"] = true
	case "tailscale":
		if value, ok := in["control-url"]; ok && value != "" {
			u, e := url.Parse(fmt.Sprint(value))
			if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
				return nil, errors.New("Headscale requires HTTPS")
			}
		}
	}
	// Some adapters interpret a non-inline key or certificate as a filename.
	if protocol != "wireguard" {
		for _, field := range []string{"private-key", "certificate", "ca", "cert", "key"} {
			if value, ok := in[field]; ok && value != "" {
				s, ok := value.(string)
				if !ok || !strings.Contains(s, "-----BEGIN ") || (strings.HasSuffix(field, "key") && !strings.Contains(s, "PRIVATE KEY-----")) {
					return nil, errors.New("gateway certificates and keys must be embedded")
				}
			}
		}
	}
	return options, nil
}

func nonemptyList(v any) bool {
	switch list := v.(type) {
	case []string:
		return len(list) > 0 && strings.TrimSpace(list[0]) != ""
	case []any:
		if len(list) > 0 {
			s, _ := list[0].(string)
			return strings.TrimSpace(s) != ""
		}
	}
	return false
}

func (n *node) configureGateway() error {
	options, err := gatewayOptions(n.tag, n.info.Type, n.info.Mihomo.Gateway)
	if err != nil {
		return err
	}
	proxy, err := adapter.ParseProxy(options)
	if err != nil {
		// Parsing errors may include a key, a password or an entire profile.
		return fmt.Errorf("invalid or unsupported %s gateway profile", n.info.Type)
	}
	n.gateway = proxy
	udp, _ := options["udp"].(bool)
	n.gatewayUDP = udp && proxy.SupportUDP()
	return nil
}

// gatewayPacket is the way through the gateway to one destination, which the
// rules have approved.
func (n *node) gatewayPacket(ctx context.Context, peer netip.AddrPort) (*gatewaySocket, error) {
	if !n.gatewayUDP {
		return nil, errGatewayDial
	}
	pc, e := n.gateway.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: peer.Addr(), DstPort: peer.Port()})
	if e != nil {
		return nil, errGatewayDial
	}
	return &gatewaySocket{PacketConn: pc, peer: net.UDPAddrFromAddrPort(peer), from: [1]M.Socksaddr{M.SocksaddrFromNetIP(peer)}}, nil
}

// gatewaySocket is an association's socket behind a gateway. It takes datagrams
// for one peer, and gives those of this one only.
type gatewaySocket struct {
	net.PacketConn
	peer     net.Addr
	from     [1]M.Socksaddr
	buffer   []byte
	datagram [1][]byte
}

func (s *gatewaySocket) SendDatagrams(datagrams [][]byte, _ []M.Socksaddr) (sent int, err error) {
	for _, datagram := range datagrams {
		if _, err = s.WriteTo(datagram, s.peer); err != nil {
			break
		}
		sent++
	}
	return sent, err
}

func (s *gatewaySocket) ReadDatagrams() ([][]byte, []M.Socksaddr, error) {
	if s.buffer == nil {
		s.buffer = make([]byte, 65535)
	}
	for {
		count, source, err := s.ReadFrom(s.buffer)
		if err != nil {
			return nil, nil, err
		}
		if source != nil && M.SocksaddrFromNet(source).Unwrap() == s.from[0] {
			s.datagram[0] = s.buffer[:count]
			return s.datagram[:], s.from[:], nil
		}
	}
}
