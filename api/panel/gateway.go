package panel

import (
	"errors"
	"net/netip"
	"net/url"
	"slices"
)

// These node IDs belong to the upstream protocol's own table. A plain
// outbound (no gateway envelope) must never become a listener.
func GatewayTypes() []string {
	return []string{"wireguard", "gostrelay", "ssh", "openvpn", "tailscale", "zerotier", "easytier"}
}

func GatewayType(protocol string) string {
	if protocol == "gostrelay" {
		return "gost-relay"
	}
	if slices.Contains(GatewayTypes(), protocol) {
		return protocol
	}
	return ""
}

func (m *MihomoNode) ValidateGateway(protocol string) error {
	typ := GatewayType(protocol)
	if typ == "" {
		if m != nil && m.Gateway != nil {
			return errors.New("unexpected gateway configuration")
		}
		return nil
	}
	if m == nil || !m.TLS || m.Gateway["type"] != typ || m.Username != "{{uuid}}" || m.Password != "{{uuid}}" {
		return errors.New("expected a managed TLS gateway for this protocol")
	}
	return nil
}

// A managed gateway fetches provider secrets in addition to the user list.
// Cleartext panel links are suitable only for a local panel or test server.
func secureGatewayPanel(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	return u.Scheme == "http" && (ip.IsLoopback() || u.Hostname() == "localhost")
}
