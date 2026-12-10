package xray

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
)

func TestUpdateDNSConfigHandlesInvalidAddressAndBareIPv6WithoutMutation(t *testing.T) {
	dnsPath := filepath.Join(t.TempDir(), "dns.json")
	if err := os.WriteFile(dnsPath, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAY_DNS_PATH", dnsPath)

	// Missing or non-string address must return an error, not panic.
	bad := &panel.NodeInfo{
		RawDNS: panel.RawDNS{
			DNSMap: map[string]map[string]interface{}{
				"bad": {"address": 12345},
			},
		},
	}
	if err := updateDNSConfig(bad); err == nil {
		t.Fatal("expected error for non-string dns address")
	}

	// Bare IPv6 address must succeed and input map must not be mutated.
	orig := map[string]interface{}{"address": "2606:4700:4700::1111"}
	withPort := map[string]interface{}{"address": "1.1.1.1:5353"}
	good := &panel.NodeInfo{
		RawDNS: panel.RawDNS{
			DNSMap: map[string]map[string]interface{}{
				"v6":   orig,
				"port": withPort,
			},
		},
	}
	if err := updateDNSConfig(good); err != nil {
		t.Fatalf("updateDNSConfig failed: %v", err)
	}
	if withPort["address"] != "1.1.1.1:5353" || withPort["port"] != nil {
		t.Fatalf("input DNS map was mutated: %+v", withPort)
	}
	data, err := os.ReadFile(dnsPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("empty dns.json")
	}
}

func TestBuildInboundGuardsNilSubStructs(t *testing.T) {
	opt := &conf.Options{XrayOptions: conf.NewXrayOptions()}
	if _, err := buildInbound(opt, nil, "t"); err == nil {
		t.Fatal("expected error for nil NodeInfo")
	}
	if _, err := buildInbound(opt, &panel.NodeInfo{Type: "vless", Common: &panel.CommonNode{}}, "t"); err == nil {
		t.Fatal("expected error for nil VAllss")
	}
	if _, err := buildInbound(opt, &panel.NodeInfo{Type: "trojan", Security: panel.Reality, Common: &panel.CommonNode{}, Trojan: &panel.TrojanNode{}}, "t"); err == nil {
		t.Fatal("expected error for REALITY without VAllss")
	}
}
