package xray

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	stdnet "net"
	"time"

	"encoding/json"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/certmanager"
	"github.com/PoriyaVali/V2bX/common/sockopt"
	"github.com/PoriyaVali/V2bX/conf"
	log "github.com/sirupsen/logrus"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	coreConf "github.com/xtls/xray-core/infra/conf"
)

// wantsDecoy reports whether a node should send unauthenticated connections to
// its decoy site: VLESS or Trojan over TCP with this node's own TLS, when the
// operator configured no fallbacks of their own. xray supports fallbacks only
// there - not for vmess or shadowsocks, not for VLESS with decryption, and
// REALITY relays strangers to the borrowed site already.
func wantsDecoy(option *conf.Options, nodeInfo *panel.NodeInfo) bool {
	if option == nil || option.XrayOptions == nil || nodeInfo == nil {
		return false
	}
	if !option.XrayOptions.DecoyEnabled() || option.XrayOptions.EnableFallback ||
		nodeInfo.Security != panel.Tls || option.CertConfig == nil {
		return false
	}
	switch option.CertConfig.CertMode {
	case "none", "":
		return false
	}
	switch nodeInfo.Type {
	case "vless":
		return nodeInfo.VAllss != nil && nodeInfo.VAllss.Network == "tcp" && nodeInfo.VAllss.Encryption == ""
	case "trojan":
		return nodeInfo.Trojan != nil && (nodeInfo.Trojan.Network == "" || nodeInfo.Trojan.Network == "tcp")
	}
	return false
}

// decoyFallbacks sends every unauthenticated connection to the decoy site at
// addr, whatever its ALPN: the site speaks HTTP/1.1 and h2c alike.
func decoyFallbacks(addr string) (json.RawMessage, error) {
	return json.Marshal(addr)
}

// BuildInbound build Inbound config for different protocol
func buildInbound(option *conf.Options, nodeInfo *panel.NodeInfo, tag string) (*core.InboundHandlerConfig, error) {
	return buildInboundWithDecoy(option, nodeInfo, tag, "")
}

// buildInboundWithDecoy is buildInbound with unauthenticated connections sent
// to the decoy site listening at decoyAddr, when it is not empty.
func buildInboundWithDecoy(option *conf.Options, nodeInfo *panel.NodeInfo, tag, decoyAddr string) (*core.InboundHandlerConfig, error) {
	if option == nil || option.XrayOptions == nil {
		return nil, errors.New("xray options are required")
	}
	if nodeInfo == nil || nodeInfo.Common == nil {
		return nil, errors.New("node common info is required")
	}
	in := &coreConf.InboundDetourConfig{}
	var err error
	var network string
	switch nodeInfo.Type {
	case "vmess", "vless":
		if nodeInfo.VAllss == nil {
			return nil, fmt.Errorf("missing %s node settings", nodeInfo.Type)
		}
		err = buildV2ray(option, nodeInfo, in, decoyAddr)
		network = nodeInfo.VAllss.Network
	case "trojan":
		if nodeInfo.Trojan == nil {
			return nil, errors.New("missing trojan node settings")
		}
		err = buildTrojan(option, nodeInfo, in, decoyAddr)
		if nodeInfo.Trojan.Network != "" {
			network = nodeInfo.Trojan.Network
		} else {
			network = "tcp"
		}
	case "shadowsocks":
		if nodeInfo.Shadowsocks == nil {
			return nil, errors.New("missing shadowsocks node settings")
		}
		err = buildShadowsocks(option, nodeInfo, in)
		network = "tcp"
	default:
		return nil, fmt.Errorf("unsupported node type: %s, Only support: V2ray, Trojan, Shadowsocks", nodeInfo.Type)
	}
	if err != nil {
		return nil, err
	}
	// Set network protocol
	// Set server port
	in.PortList = &coreConf.PortList{
		Range: []coreConf.PortRange{
			{
				From: uint32(nodeInfo.Common.ServerPort),
				To:   uint32(nodeInfo.Common.ServerPort),
			}},
	}
	// Set Listen IP address
	ipAddress := net.ParseAddress(option.ListenIP)
	in.ListenOn = &coreConf.Address{Address: ipAddress}
	// Set SniffingConfig
	sniffingConfig := &coreConf.SniffingConfig{
		Enabled:      true,
		DestOverride: coreConf.StringList{"http", "tls"},
	}
	if option.XrayOptions.DisableSniffing {
		sniffingConfig.Enabled = false
	}
	in.SniffingConfig = sniffingConfig
	switch network {
	case "tcp":
		if in.StreamSetting.TCPSettings != nil {
			in.StreamSetting.TCPSettings.AcceptProxyProtocol = option.XrayOptions.EnableProxyProtocol
		} else {
			tcpSetting := &coreConf.TCPConfig{
				AcceptProxyProtocol: option.XrayOptions.EnableProxyProtocol,
			} //Enable proxy protocol
			in.StreamSetting.TCPSettings = tcpSetting
		}
	case "ws":
		if in.StreamSetting.WSSettings != nil {
			in.StreamSetting.WSSettings.AcceptProxyProtocol = option.XrayOptions.EnableProxyProtocol
		} else {
			in.StreamSetting.WSSettings = &coreConf.WebSocketConfig{
				AcceptProxyProtocol: option.XrayOptions.EnableProxyProtocol,
			} //Enable proxy protocol
		}
	default:
		socketConfig := &coreConf.SocketConfig{
			AcceptProxyProtocol: option.XrayOptions.EnableProxyProtocol,
		} //Enable proxy protocol
		in.StreamSetting.SocketSettings = socketConfig
	}
	if in.StreamSetting.SocketSettings == nil {
		in.StreamSetting.SocketSettings = &coreConf.SocketConfig{}
	}
	// TCP Fast Open used to be set only in the branch above, so a tcp or ws
	// node - most of them - ignored EnableTFO entirely.
	if option.XrayOptions.EnableTFO {
		in.StreamSetting.SocketSettings.TFO = true
	}
	in.StreamSetting.SocketSettings.TCPKeepAliveIdle, in.StreamSetting.SocketSettings.TCPKeepAliveInterval =
		option.XrayOptions.KeepAlive()
	// Congestion control for the node's connections, set on the listener
	// (accepted connections inherit it) - bbr by default, as sing nodes do.
	// Only when this kernel accepts it: xray fails the whole listen on a
	// refused socket option, which would take the node down over a tuning.
	if cc := option.XrayOptions.TCPCongestionName(); cc != "" {
		if sockopt.Congestion(cc) {
			in.StreamSetting.SocketSettings.TCPCongestion = cc
		} else {
			log.WithFields(log.Fields{"tag": tag, "congestion": cc}).
				Warn("TCP congestion control not available on this kernel; keeping the system default")
		}
	}
	// Set TLS or Reality settings
	switch nodeInfo.Security {
	case panel.Tls:
		// Normal tls
		if option.CertConfig == nil {
			return nil, errors.New("the CertConfig is not valid")
		}
		switch option.CertConfig.CertMode {
		case "none", "":
			break // disable
		case "file", "http", "dns", "self":
			certificate := *option.CertConfig
			certificate.ExpandPaths()
			if err := certmanager.ValidCertificatePair(&certificate); err != nil {
				return nil, fmt.Errorf("invalid TLS certificate: %w", err)
			}
			in.StreamSetting.Security = "tls"
			in.StreamSetting.TLSSettings = &coreConf.TLSConfig{
				ServerName: certificate.CertDomain,
				Certs: []*coreConf.TLSCertConfig{
					{
						CertFile:     certificate.CertFile,
						KeyFile:      certificate.KeyFile,
						OcspStapling: 3600,
					},
				},
				RejectUnknownSNI: option.CertConfig.RejectUnknownSni,
			}
		default:
			return nil, fmt.Errorf("unsupported TLS certificate mode")
		}
	case panel.Reality:
		// Reality
		if nodeInfo.VAllss == nil {
			return nil, errors.New("reality requires VLESS/VMess settings")
		}
		in.StreamSetting.Security = "reality"
		v := nodeInfo.VAllss
		dest := v.TlsSettings.Dest
		if dest == "" {
			dest = v.TlsSettings.ServerName
		}
		xver := v.TlsSettings.Xver
		if xver == 0 {
			xver = v.RealityConfig.Xver
		}
		d, err := json.Marshal(stdnet.JoinHostPort(dest, v.TlsSettings.ServerPort))
		if err != nil {
			return nil, fmt.Errorf("marshal reality dest error: %s", err)
		}
		// xray reads maxTimeDiff as milliseconds. It was given microseconds,
		// which widened the operator's window a thousandfold: "90s" accepted a
		// client clock - or a replayed ClientHello - 25 hours off.
		mtd, _ := time.ParseDuration(v.RealityConfig.MaxTimeDiff)

		// 🔴 An empty minClientVer no longer means "no minimum".
		//
		// Xray v26 fills it in when the config leaves it blank:
		//
		//     config.MinClientVer = []byte{26, 3, 27}
		//     "The default minimal client version is Xray-core v26.3.27,
		//      other clients may be refused to connect"
		//
		// and the REALITY handshake then only authenticates a client whose
		// reported version reaches that (xtls/reality tls.go: the whole
		// `hs.c.conn = conn` assignment is gated on it). sing-box and mihomo do
		// not report an Xray-core version at all, so on v26 every one of their
		// users is refused - the server quietly falls back to the borrowed site
		// and the client reports "reality verification failed". Nothing logs a
		// rejection, and a prober still gets a perfect certificate, so the node
		// looks healthy from every angle.
		//
		// This was observed live: after upgrading to v26 the vless node stopped
		// accepting both app cores, while the anytls node on the same box kept
		// working - because sing-box implements REALITY itself and never sees
		// this default.
		//
		// "0.0.0" restores the old meaning. It is passed explicitly rather than
		// left empty because empty is exactly what triggers the new default.
		minClientVer := v.RealityConfig.MinClientVer
		if minClientVer == "" {
			minClientVer = "0.0.0"
		}

		in.StreamSetting.REALITYSettings = &coreConf.REALITYConfig{
			Dest:         d,
			Xver:         xver,
			Show:         false,
			ServerNames:  []string{v.TlsSettings.ServerName},
			PrivateKey:   v.TlsSettings.PrivateKey,
			MinClientVer: minClientVer,
			MaxClientVer: v.RealityConfig.MaxClientVer,
			MaxTimeDiff:  uint64(mtd.Milliseconds()),
			ShortIds:     []string{v.TlsSettings.ShortId},
			Mldsa65Seed:  v.TlsSettings.Mldsa65Seed,
		}
		if after, rate := option.XrayOptions.RealityFallbackLimit(); rate > 0 {
			limit := coreConf.LimitFallback{AfterBytes: after, BytesPerSec: rate, BurstBytesPerSec: 2 * rate}
			in.StreamSetting.REALITYSettings.LimitFallbackUpload = limit
			in.StreamSetting.REALITYSettings.LimitFallbackDownload = limit
		}
	default:
		break
	}
	in.Tag = tag
	return in.Build()
}

func buildV2ray(config *conf.Options, nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig, decoyAddr string) error {
	v := nodeInfo.VAllss
	if nodeInfo.Type == "vless" {
		//Set vless
		inbound.Protocol = "vless"
		if config.XrayOptions.EnableFallback {
			// Set fallback
			fallbackConfigs, err := buildVlessFallbacks(config.XrayOptions.FallBackConfigs)
			if err != nil {
				return err
			}
			s, err := json.Marshal(&coreConf.VLessInboundConfig{
				Decryption: "none",
				Fallbacks:  fallbackConfigs,
			})
			if err != nil {
				return fmt.Errorf("marshal vless fallback config error: %s", err)
			}
			inbound.Settings = (*json.RawMessage)(&s)
		} else {
			var err error
			decryption := "none"
			if nodeInfo.VAllss.Encryption != "" {
				switch nodeInfo.VAllss.Encryption {
				case "mlkem768x25519plus":
					decryption = nodeInfo.VAllss.EncryptionSettings.ServerDecryption()
				default:
					return fmt.Errorf("vless decryption method %s is not support", nodeInfo.VAllss.Encryption)
				}
			}
			settings := &coreConf.VLessInboundConfig{
				Decryption: decryption,
			}
			// xray refuses fallbacks together with decryption.
			if decoyAddr != "" && decryption == "none" {
				dest, err := decoyFallbacks(decoyAddr)
				if err != nil {
					return fmt.Errorf("marshal decoy fallback error: %s", err)
				}
				settings.Fallbacks = []*coreConf.VLessInboundFallback{{Dest: dest}}
			}
			s, err := json.Marshal(settings)
			if err != nil {
				return fmt.Errorf("marshal vless config error: %s", err)
			}
			inbound.Settings = (*json.RawMessage)(&s)
		}
	} else {
		// Set vmess
		inbound.Protocol = "vmess"
		var err error
		s, err := json.Marshal(&coreConf.VMessInboundConfig{})
		if err != nil {
			return fmt.Errorf("marshal vmess settings error: %s", err)
		}
		inbound.Settings = (*json.RawMessage)(&s)
	}
	t := coreConf.TransportProtocol(v.Network)
	inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
	// Set before this return: buildInbound fills it in afterwards, and a
	// reply with no network settings at all left it nil - a nil dereference
	// that took the process down. A PHP panel writes empty settings as [] or
	// null; with none, Xray serves the transport with its defaults.
	settings := panel.NormalizeNetworkSettings(v.NetworkSettings)
	if len(settings) == 0 {
		return nil
	}
	switch v.Network {
	case "tcp":
		err := json.Unmarshal(settings, &inbound.StreamSetting.TCPSettings)
		if err != nil {
			return fmt.Errorf("unmarshal tcp settings error: %s", err)
		}
	case "ws":
		err := json.Unmarshal(settings, &inbound.StreamSetting.WSSettings)
		if err != nil {
			return fmt.Errorf("unmarshal ws settings error: %s", err)
		}
	case "grpc":
		err := json.Unmarshal(settings, &inbound.StreamSetting.GRPCSettings)
		if err != nil {
			return fmt.Errorf("unmarshal grpc settings error: %s", err)
		}
	case "httpupgrade":
		err := json.Unmarshal(settings, &inbound.StreamSetting.HTTPUPGRADESettings)
		if err != nil {
			return fmt.Errorf("unmarshal httpupgrade settings error: %s", err)
		}
	case "splithttp", "xhttp":
		err := json.Unmarshal(settings, &inbound.StreamSetting.SplitHTTPSettings)
		if err != nil {
			return fmt.Errorf("unmarshal xhttp settings error: %s", err)
		}
	// Irboard's VMess form offers KCP, with {"header":{"type":"none"},
	// "seed":""} for settings. With no case here every such node failed with
	// "the network type is not vail".
	case "kcp", "mkcp":
		err := json.Unmarshal(settings, &inbound.StreamSetting.KCPSettings)
		if err != nil {
			return fmt.Errorf("unmarshal kcp settings error: %s", err)
		}
	default:
		return errors.New("the network type is not vail")
	}
	return nil
}

func buildTrojan(config *conf.Options, nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig, decoyAddr string) error {
	inbound.Protocol = "trojan"
	v := nodeInfo.Trojan
	if config.XrayOptions.EnableFallback {
		// Set fallback
		fallbackConfigs, err := buildTrojanFallbacks(config.XrayOptions.FallBackConfigs)
		if err != nil {
			return err
		}
		s, err := json.Marshal(&coreConf.TrojanServerConfig{
			Fallbacks: fallbackConfigs,
		})
		inbound.Settings = (*json.RawMessage)(&s)
		if err != nil {
			return fmt.Errorf("marshal trojan fallback config error: %s", err)
		}
	} else if decoyAddr != "" {
		dest, err := decoyFallbacks(decoyAddr)
		if err != nil {
			return fmt.Errorf("marshal decoy fallback error: %s", err)
		}
		s, err := json.Marshal(&coreConf.TrojanServerConfig{
			Fallbacks: []*coreConf.TrojanInboundFallback{{Dest: dest}},
		})
		if err != nil {
			return fmt.Errorf("marshal trojan decoy config error: %s", err)
		}
		inbound.Settings = (*json.RawMessage)(&s)
	} else {
		s := []byte("{}")
		inbound.Settings = (*json.RawMessage)(&s)
	}
	network := v.Network
	if network == "" {
		network = "tcp"
	}
	t := coreConf.TransportProtocol(network)
	inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
	// A reply without networkSettings is a plain transport, as buildV2ray
	// treats it; unmarshalling nothing failed the whole node. [] and null,
	// as a PHP panel writes empty settings, are none too.
	settings := panel.NormalizeNetworkSettings(v.NetworkSettings)
	if len(settings) == 0 {
		switch network {
		case "tcp", "ws", "grpc":
			return nil
		}
		return errors.New("the network type is not vail")
	}
	switch network {
	case "tcp":
		err := json.Unmarshal(settings, &inbound.StreamSetting.TCPSettings)
		if err != nil {
			return fmt.Errorf("unmarshal tcp settings error: %s", err)
		}
	case "ws":
		err := json.Unmarshal(settings, &inbound.StreamSetting.WSSettings)
		if err != nil {
			return fmt.Errorf("unmarshal ws settings error: %s", err)
		}
	case "grpc":
		err := json.Unmarshal(settings, &inbound.StreamSetting.GRPCSettings)
		if err != nil {
			return fmt.Errorf("unmarshal grpc settings error: %s", err)
		}
	default:
		return errors.New("the network type is not vail")
	}
	return nil
}

func buildShadowsocks(config *conf.Options, nodeInfo *panel.NodeInfo, inbound *coreConf.InboundDetourConfig) error {
	inbound.Protocol = "shadowsocks"
	s := nodeInfo.Shadowsocks
	settings := &coreConf.ShadowsocksServerConfig{
		Cipher: s.Cipher,
	}
	p := make([]byte, 32)
	_, err := rand.Read(p)
	if err != nil {
		return fmt.Errorf("generate random password error: %s", err)
	}
	randomPasswd := hex.EncodeToString(p)
	cipher := s.Cipher
	if s.ServerKey != "" {
		settings.Password = s.ServerKey
		randomPasswd = base64.StdEncoding.EncodeToString([]byte(randomPasswd))
		cipher = ""
	}
	defaultSSuser := &coreConf.ShadowsocksUserConfig{
		Cipher:   cipher,
		Password: randomPasswd,
	}
	settings.Users = append(settings.Users, defaultSSuser)
	settings.NetworkList = &coreConf.NetworkList{"tcp", "udp"}
	// xray v26 removed IVCheck from ShadowsocksServerConfig entirely, so the
	// DisableIVCheck option in conf/xray.go can no longer do anything. It is
	// left declared rather than deleted so an existing config.json carrying it
	// still parses instead of failing to load - but it is now inert, and saying
	// so here is the only way anyone finds that out.
	t := coreConf.TransportProtocol("tcp")
	inbound.StreamSetting = &coreConf.StreamConfig{Network: &t}
	sets, err := json.Marshal(settings)
	inbound.Settings = (*json.RawMessage)(&sets)
	if err != nil {
		return fmt.Errorf("marshal shadowsocks settings error: %s", err)
	}
	return nil
}

func buildVlessFallbacks(fallbackConfigs []conf.FallBackConfigForXray) ([]*coreConf.VLessInboundFallback, error) {
	if fallbackConfigs == nil {
		return nil, fmt.Errorf("you must provide FallBackConfigs")
	}
	vlessFallBacks := make([]*coreConf.VLessInboundFallback, len(fallbackConfigs))
	for i, c := range fallbackConfigs {
		if c.Dest == "" {
			return nil, fmt.Errorf("dest is required for fallback fialed")
		}
		var dest json.RawMessage
		dest, err := json.Marshal(c.Dest)
		if err != nil {
			return nil, fmt.Errorf("marshal dest %s config fialed: %s", dest, err)
		}
		vlessFallBacks[i] = &coreConf.VLessInboundFallback{
			Name: c.SNI,
			Alpn: c.Alpn,
			Path: c.Path,
			Dest: dest,
			Xver: c.ProxyProtocolVer,
		}
	}
	return vlessFallBacks, nil
}

func buildTrojanFallbacks(fallbackConfigs []conf.FallBackConfigForXray) ([]*coreConf.TrojanInboundFallback, error) {
	if fallbackConfigs == nil {
		return nil, fmt.Errorf("you must provide FallBackConfigs")
	}

	trojanFallBacks := make([]*coreConf.TrojanInboundFallback, len(fallbackConfigs))
	for i, c := range fallbackConfigs {

		if c.Dest == "" {
			return nil, fmt.Errorf("dest is required for fallback fialed")
		}

		var dest json.RawMessage
		dest, err := json.Marshal(c.Dest)
		if err != nil {
			return nil, fmt.Errorf("marshal dest %s config fialed: %s", dest, err)
		}
		trojanFallBacks[i] = &coreConf.TrojanInboundFallback{
			Name: c.SNI,
			Alpn: c.Alpn,
			Path: c.Path,
			Dest: dest,
			Xver: c.ProxyProtocolVer,
		}
	}
	return trojanFallBacks, nil
}
