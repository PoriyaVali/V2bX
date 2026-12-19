package conf

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ShieldConfig tunes V2bX's attack shield (see common/shield): kernel
// firewall rules on the nodes' own ports that drop floods, port scans and
// malformed packets, ban the addresses that send them, and never touch an
// address a user has signed in from.
//
// Every field is optional; the zero value is the default.
type ShieldConfig struct {
	// Enable turns the shield off when false. Default: on, wherever the
	// machine has nftables and V2bX may change the firewall.
	Enable *bool `json:"Enable"`
	// NewConnPerSecond and NewConnBurst bound the new connections one
	// address that has not signed in may open on a node port: past them it
	// is banned. Defaults 20 and 100.
	NewConnPerSecond int `json:"NewConnPerSecond"`
	NewConnBurst     int `json:"NewConnBurst"`
	// MaxConnPerIP caps the simultaneous connections of an address that has
	// not signed in. Default 400.
	MaxConnPerIP int `json:"MaxConnPerIP"`
	// BanMinutes is a first ban's length; each repeat lasts four times the
	// previous, up to MaxBanHours. Defaults 10 and 24.
	BanMinutes  int `json:"BanMinutes"`
	MaxBanHours int `json:"MaxBanHours"`
	// TrustMinutes is how long an address a user signed in from skips the
	// limits after its last sign-in. Default 30. An address several users
	// share (a relay, a mobile carrier's NAT) is trusted for a day.
	TrustMinutes int `json:"TrustMinutes"`
	// AllowList: addresses and networks never limited (monitoring, your own
	// relay servers). Private networks are always allowed.
	AllowList []string `json:"AllowList"`
	// Firewall closes every incoming port nothing needs. Open stay the
	// nodes' ports on every core, SSH, web servers and other proxy and VPN
	// programs running on the machine, port 80 while a node's certificate is
	// issued over HTTP, and OpenPorts; replies to the server's own
	// connections, loopback and private networks always pass.
	// "auto" (the default) does so unless the machine already has a
	// firewall (ufw, firewalld, a dropping input chain), which then keeps
	// deciding; "on" does so regardless; "off" never.
	Firewall string `json:"Firewall"`
	// OpenPorts are kept open as well: "8080", "8080/tcp", "5000-5100/udp".
	OpenPorts []string `json:"OpenPorts"`
	// BlockScanners bans scanner bots: an address that knocks on four ports
	// where nothing listens within a day, or sends a TCP packet no real
	// stack sends, may open no new connection to any port but SSH for
	// MaxBanHours. Users, shared addresses and CDN edges are never counted.
	// Default on.
	BlockScanners *bool `json:"BlockScanners"`
	// UntrackMDNS lets the public resolvers' queries to MDNS nodes, and
	// their answers, skip connection tracking: each query is a new entry
	// otherwise, and on a small server they fill the table. Where a NAT rule
	// or another firewall needs the entries, they are kept for 5 seconds
	// instead. Default on.
	UntrackMDNS *bool `json:"UntrackMDNS"`
	// Hardening raises the kernel's SYN backlog, connection tracking table
	// and SYN cookies when they are below what a flood needs; it never lowers
	// a setting. Default on.
	Hardening *bool `json:"Hardening"`
	// BlockOutboundSMTP blocks outbound TCP port 25 to public addresses across
	// every core so an abusive or infected subscriber cannot send raw SMTP spam
	// and get the server IP blacklisted on Spamhaus or hosting abuse feeds.
	// Authenticated mail submission (465/587), loopback, private networks and
	// AllowList remain untouched. Default on.
	BlockOutboundSMTP *bool `json:"BlockOutboundSMTP"`
	// BlockOutboundAbusePorts blocks outbound connections to high-abuse worm,
	// telnet and UDP amplification ports (TCP 23/135/137-139/445 and UDP
	// 17/19/135/137-139/445/1900/11211) on public addresses across every core
	// to protect server IP reputation. Loopback, private networks and AllowList
	// remain untouched. Default on.
	BlockOutboundAbusePorts *bool `json:"BlockOutboundAbusePorts"`
	// OutboundScanGuard dampens targeted outbound port-scanning and SYN-flood
	// bursts against individual external hosts on non-web/non-DNS ports across
	// every core without affecting normal HTTP/HTTPS/DNS/CDN traffic. Default on.
	OutboundScanGuard *bool `json:"OutboundScanGuard"`
	// StealthPing silently drops ICMP/ICMPv6 echo requests from untrusted
	// strangers when the shield firewall is active, while AllowList and trusted
	// subscribers still receive replies. Default off.
	StealthPing *bool `json:"StealthPing"`
}

func (s ShieldConfig) Enabled() bool          { return s.Enable == nil || *s.Enable }
func (s ShieldConfig) HardeningEnabled() bool { return s.Hardening == nil || *s.Hardening }
func (s ShieldConfig) ScannersBlocked() bool  { return s.BlockScanners == nil || *s.BlockScanners }
func (s ShieldConfig) MDNSUntracked() bool    { return s.UntrackMDNS == nil || *s.UntrackMDNS }
func (s ShieldConfig) BlockOutboundSMTPEnabled() bool {
	return s.BlockOutboundSMTP == nil || *s.BlockOutboundSMTP
}
func (s ShieldConfig) BlockOutboundAbusePortsEnabled() bool {
	return s.BlockOutboundAbusePorts == nil || *s.BlockOutboundAbusePorts
}
func (s ShieldConfig) OutboundScanGuardEnabled() bool {
	return s.OutboundScanGuard == nil || *s.OutboundScanGuard
}
func (s ShieldConfig) StealthPingEnabled() bool { return s.StealthPing != nil && *s.StealthPing }

// FirewallMode is Firewall normalised: "auto", "on" or "off".
func (s ShieldConfig) FirewallMode() string {
	if s.Firewall == "" {
		return "auto"
	}
	return strings.ToLower(strings.TrimSpace(s.Firewall))
}

// PortRange is OpenPorts parsed: To = From for one port.
type PortRange struct {
	From, To uint16
	TCP, UDP bool
}

// OpenPortRanges parses OpenPorts.
func (s ShieldConfig) OpenPortRanges() ([]PortRange, error) {
	var out []PortRange
	for _, item := range s.OpenPorts {
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "" {
			continue
		}
		r := PortRange{TCP: true, UDP: true}
		if spec, proto, ok := strings.Cut(item, "/"); ok {
			item = spec
			switch proto {
			case "tcp":
				r.UDP = false
			case "udp":
				r.TCP = false
			default:
				return nil, fmt.Errorf("Shield.OpenPorts: %q: the protocol is tcp or udp", proto)
			}
		}
		from, to, isRange := strings.Cut(item, "-")
		if !isRange {
			to = from
		}
		a, errA := strconv.ParseUint(strings.TrimSpace(from), 10, 16)
		b, errB := strconv.ParseUint(strings.TrimSpace(to), 10, 16)
		if errA != nil || errB != nil || a == 0 || b < a {
			return nil, fmt.Errorf("Shield.OpenPorts: %q is not a port or a port range", item)
		}
		r.From, r.To = uint16(a), uint16(b)
		out = append(out, r)
	}
	return out, nil
}

func orDefault(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

// WithDefaults fills in every unset number.
func (s ShieldConfig) WithDefaults() ShieldConfig {
	s.NewConnPerSecond = orDefault(s.NewConnPerSecond, 20)
	s.NewConnBurst = orDefault(s.NewConnBurst, 100)
	s.MaxConnPerIP = orDefault(s.MaxConnPerIP, 400)
	s.BanMinutes = orDefault(s.BanMinutes, 10)
	s.MaxBanHours = orDefault(s.MaxBanHours, 24)
	s.TrustMinutes = orDefault(s.TrustMinutes, 30)
	return s
}

// AllowPrefixes parses AllowList.
func (s ShieldConfig) AllowPrefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range s.AllowList {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("Shield.AllowList: %q is not an IP address or network", item)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func (s ShieldConfig) Validate() error {
	if s.NewConnPerSecond < 0 || s.NewConnBurst < 0 || s.MaxConnPerIP < 0 || s.BanMinutes < 0 || s.MaxBanHours < 0 || s.TrustMinutes < 0 {
		return fmt.Errorf("Shield: numbers must not be negative")
	}
	d := s.WithDefaults()
	if d.BanMinutes > d.MaxBanHours*60 {
		return fmt.Errorf("Shield: BanMinutes is longer than MaxBanHours")
	}
	switch s.FirewallMode() {
	case "auto", "on", "off":
	default:
		return fmt.Errorf("Shield.Firewall is auto, on or off, not %q", s.Firewall)
	}
	if _, err := s.OpenPortRanges(); err != nil {
		return err
	}
	_, err := s.AllowPrefixes()
	return err
}
