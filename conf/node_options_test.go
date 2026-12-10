package conf

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func parseNode(t *testing.T, raw string) NodeConfig {
	t.Helper()
	var n NodeConfig
	if err := json.Unmarshal([]byte(raw), &n); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return n
}

// 🔴 A nested "SingOptions" block used to be parsed and then thrown away, so the
// values an operator wrote there never took effect and nothing said so. That is
// the shape the setup wizard emits, and the shape most people assume from the
// field name. A day was lost to it: ProxyProtocol was set there by hand, read
// back from the file as `true`, and the node behaved as `false`.
func TestNestedSingOptionsBlockIsHonoured(t *testing.T) {
	n := parseNode(t, `{"Core":"sing","NodeID":46,"NodeType":"anytls",
	                    "SingOptions":{"ProxyProtocol":true,"EnableTFO":true}}`)
	if n.Options.SingOptions == nil {
		t.Fatal("SingOptions is nil")
	}
	if !n.Options.SingOptions.ProxyProtocol {
		t.Error("ProxyProtocol from the nested block was discarded")
	}
	if !n.Options.SingOptions.TCPFastOpen {
		t.Error("EnableTFO from the nested block was discarded")
	}
}

// The top-level shape is what the code has always read; it must keep working,
// since live configs were edited into that shape to work around the bug.
func TestTopLevelSingOptionsStillWork(t *testing.T) {
	n := parseNode(t, `{"Core":"sing","NodeID":46,"NodeType":"anytls","ProxyProtocol":true}`)
	if !n.Options.SingOptions.ProxyProtocol {
		t.Error("top-level ProxyProtocol was lost")
	}
}

// When both are present the nested block is the more specific statement and wins.
func TestNestedWinsOverTopLevel(t *testing.T) {
	n := parseNode(t, `{"Core":"sing","NodeID":46,"ProxyProtocol":true,
	                    "SingOptions":{"ProxyProtocol":false}}`)
	if n.Options.SingOptions.ProxyProtocol {
		t.Error("nested false should override top-level true")
	}
}

// Defaults must survive a config that mentions neither - this is what every
// existing node relies on, and it is why the wizard's inert block was invisible.
func TestDefaultsSurviveWhenNothingIsSpecified(t *testing.T) {
	n := parseNode(t, `{"Core":"sing","NodeID":46,"NodeType":"anytls"}`)
	o := n.Options.SingOptions
	if o == nil {
		t.Fatal("SingOptions is nil")
	}
	if !o.SniffEnabled || !o.SniffOverrideDestination {
		t.Error("sniff defaults lost")
	}
	if !o.ProxyProtocol {
		// This assertion used to read the other way. It was changed on purpose:
		// opt-in cost a relay node weeks of reporting every tunnelled user as
		// 127.0.0.1, silently. See TestProxyProtocolIsOnWhenTheConfigDoesNotMentionIt.
		t.Error("ProxyProtocol must default on")
	}
	if !o.DecoyEnabled() {
		t.Error("the decoy must stay on by default")
	}
}

// A node that never mentions the core options at all, and one whose nested block
// is null, must not crash or wipe the defaults.
func TestMalformedOrAbsentNestedBlockIsIgnored(t *testing.T) {
	for name, raw := range map[string]string{
		"null":   `{"Core":"sing","NodeID":1,"SingOptions":null}`,
		"absent": `{"Core":"sing","NodeID":1}`,
	} {
		n := parseNode(t, raw)
		if n.Options.SingOptions == nil {
			t.Fatalf("%s: SingOptions is nil", name)
		}
		if !n.Options.SingOptions.SniffEnabled {
			t.Errorf("%s: defaults were wiped", name)
		}
	}
}

// The same discard affected xray nodes; both cores now overlay.
func TestNestedXrayOptionsBlockIsHonoured(t *testing.T) {
	n := parseNode(t, `{"Core":"xray","NodeID":9,"XrayOptions":{"EnableProxyProtocol":true}}`)
	if n.Options.XrayOptions == nil {
		t.Fatal("XrayOptions is nil")
	}
	if !n.Options.XrayOptions.EnableProxyProtocol {
		t.Error("EnableProxyProtocol from the nested block was discarded")
	}
}

// The wizard writes CertConfig as a SIBLING of the SingOptions block, not inside
// it - that is why certificates always worked while everything in the block did
// not. Pinned so a future tidy-up does not "helpfully" move it.
func TestCertConfigIsReadFromTheNodeTopLevel(t *testing.T) {
	n := parseNode(t, `{"Core":"sing","NodeID":46,
	                    "CertConfig":{"CertMode":"http","CertDomain":"a.example.com"}}`)
	if n.Options.CertConfig == nil || n.Options.CertConfig.CertDomain != "a.example.com" {
		t.Fatalf("CertConfig not read from the node top level: %+v", n.Options.CertConfig)
	}
}

// The hysteria2 core has no options block of its own, so its DecoySite comes
// from the node's top level, beside Hysteria2ConfigPath. Unset stays unset,
// which means on.
func TestHysteria2DecoySiteIsReadFromTheNodeTopLevel(t *testing.T) {
	n := parseNode(t, `{"Core":"hysteria2","NodeID":46,"DecoySite":false}`)
	if n.Options.DecoySite == nil || *n.Options.DecoySite {
		t.Fatalf("DecoySite false not read for a hysteria2 node: %v", n.Options.DecoySite)
	}
	if n := parseNode(t, `{"Core":"hysteria2","NodeID":46}`); n.Options.DecoySite != nil {
		t.Fatalf("an unmentioned DecoySite was set: %v", *n.Options.DecoySite)
	}
}

// 🔴 On by default. It used to be opt-in, and the cost was a node behind the
// relay reporting every tunnelled user as 127.0.0.1 for weeks - device counting
// dead, online list useless, no output saying so. The install wizard also drops
// the setting whenever it regenerates config.json, so relying on someone to set
// it by hand is not a plan.
func TestProxyProtocolIsOnWhenTheConfigDoesNotMentionIt(t *testing.T) {
	n := parseNode(t, `{"Core":"sing","NodeID":46,"NodeType":"anytls"}`)
	if !n.Options.SingOptions.ProxyProtocol {
		t.Error("a config that says nothing got ProxyProtocol off; the tunnel would report 127.0.0.1")
	}
}

// A default is not a decision taken away from the operator: an explicit false
// must still turn it off, in either place the option can be written.
func TestProxyProtocolCanStillBeTurnedOff(t *testing.T) {
	flat := parseNode(t, `{"Core":"sing","NodeID":46,"ProxyProtocol":false}`)
	if flat.Options.SingOptions.ProxyProtocol {
		t.Error("an explicit top-level false was ignored")
	}
	nested := parseNode(t, `{"Core":"sing","NodeID":46,"SingOptions":{"ProxyProtocol":false}}`)
	if nested.Options.SingOptions.ProxyProtocol {
		t.Error("an explicit false in the nested block was ignored")
	}
}

// A nested block that says nothing about it must not silently reset the default
// - this is the shape every live config on the fleet actually has.
func TestANestedBlockWithoutTheKeyKeepsTheDefault(t *testing.T) {
	n := parseNode(t, `{"Core":"sing","NodeID":47,"NodeType":"anytls",
	                    "SingOptions":{"EnableTFO":false,"EnableSniff":true}}`)
	if !n.Options.SingOptions.ProxyProtocol {
		t.Error("a nested block that never mentions ProxyProtocol switched it off")
	}
}

// {domain} and {email} in the certificate paths are filled in when the config
// is read, so the files the ACME code writes are the ones the existence check,
// the renewal and the cores read.
func TestOptions_CertPathPlaceholders(t *testing.T) {
	var nc NodeConfig
	raw := `{"ApiHost":"x","NodeID":1,"NodeType":"vless","Core":"sing","CertConfig":{"CertMode":"dns",` +
		`"CertDomain":"n1.example.com","Email":"ops@example.com",` +
		`"CertFile":"/etc/V2bX/{domain}.cer","KeyFile":"/etc/V2bX/{domain}-{email}.key"}}`
	if err := json.Unmarshal([]byte(raw), &nc); err != nil {
		t.Fatal(err)
	}
	cc := nc.Options.CertConfig
	if cc.CertFile != "/etc/V2bX/n1.example.com.cer" || cc.KeyFile != "/etc/V2bX/n1.example.com-ops@example.com.key" {
		t.Fatalf("paths = %q, %q", cc.CertFile, cc.KeyFile)
	}
}

// Include can point at a URL. It never worked: every URL went to os.Open.
func TestNodeConfig_IncludeFromURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"ApiHost":"https://panel.example","NodeID":42,"NodeType":"vless",` +
			`"ApiKey":"k", // comments are fine, as in a local include
		}`))
	}))
	defer srv.Close()
	n := parseNode(t, `{"Include":"`+srv.URL+`/node.json"}`)
	if n.ApiConfig.NodeID != 42 || n.ApiConfig.APIHost != "https://panel.example" {
		t.Fatalf("include from URL not applied: %+v", n.ApiConfig)
	}
}

func TestNodeConfig_IncludeURLErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	var n NodeConfig
	if err := json.Unmarshal([]byte(`{"Include":"`+srv.URL+`/missing.json"}`), &n); err == nil {
		t.Fatal("a 404 include must be an error, not an empty node")
	}
}

func TestNodeConfig_IncludeFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.json")
	os.WriteFile(path, []byte(`{"NodeID":7,"NodeType":"trojan"}`), 0o600)
	include, err := json.Marshal(map[string]string{"Include": path})
	if err != nil {
		t.Fatal(err)
	}
	n := parseNode(t, string(include))
	if n.ApiConfig.NodeID != 7 {
		t.Fatalf("include from file not applied: %+v", n.ApiConfig)
	}
}

func TestCoreConfig_NormalizesMixedCaseType(t *testing.T) {
	cases := []struct {
		raw      string
		wantType string
		check    func(*testing.T, *CoreConfig)
	}{
		{`{"Type":" Sing "}`, "sing", func(t *testing.T, c *CoreConfig) {
			if c.SingConfig == nil {
				t.Fatal("SingConfig not initialized")
			}
		}},
		{`{"Type":"Xray"}`, "xray", func(t *testing.T, c *CoreConfig) {
			if c.XrayConfig == nil {
				t.Fatal("XrayConfig not initialized")
			}
		}},
		{`{"Type":"Hysteria2"}`, "hysteria2", func(t *testing.T, c *CoreConfig) {
			if c.Hysteria2Config == nil {
				t.Fatal("Hysteria2Config not initialized")
			}
		}},
		{`{"Type":"Mihomo"}`, "mihomo", func(t *testing.T, c *CoreConfig) {
			if c.MihomoConfig == nil {
				t.Fatal("MihomoConfig not initialized")
			}
		}},
		{`{"Type":"Mdns"}`, "mdns", func(*testing.T, *CoreConfig) {}},
		{`{"Type":"TrustTunnel"}`, "trusttunnel", func(*testing.T, *CoreConfig) {}},
	}
	for _, tc := range cases {
		t.Run(tc.wantType, func(t *testing.T) {
			var cc CoreConfig
			if err := json.Unmarshal([]byte(tc.raw), &cc); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.raw, err)
			}
			if cc.Type != tc.wantType {
				t.Fatalf("Type = %q, want %q", cc.Type, tc.wantType)
			}
			tc.check(t, &cc)
		})
	}
}

func TestOptions_CoreNormalizationAndPresetPreservation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		raw      string
		wantCore string
	}{
		{"mixed sing", `{"Core":" Sing ","NodeID":1,"EnableTFO":true}`, "sing"},
		{"mixed trusttunnel", `{"Core":"TrustTunnel","NodeID":1}`, "trusttunnel"},
		{"mixed mdns", `{"Core":" Mdns ","NodeID":1}`, "mdns"},
		{"unknown cleared", `{"Core":"unknown","NodeID":1}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := parseNode(t, tc.raw)
			if n.Options.Core != tc.wantCore {
				t.Fatalf("Core = %q, want %q", n.Options.Core, tc.wantCore)
			}
			if tc.wantCore == "sing" && (n.Options.SingOptions == nil || !n.Options.SingOptions.TCPFastOpen) {
				t.Fatalf("SingOptions not populated: %+v", n.Options.SingOptions)
			}
		})
	}

	for _, raw := range []string{
		`{"EnableTFO":true}`,
		`{"Core":"","EnableTFO":true}`,
		`{"Core":"unknown","EnableTFO":true}`,
	} {
		o := Options{Core: " Sing "}
		if err := json.Unmarshal([]byte(raw), &o); err != nil {
			t.Fatalf("unmarshal %s: %v", raw, err)
		}
		if o.Core != "sing" {
			t.Fatalf("raw=%s: preset Core lost, got %q", raw, o.Core)
		}
		if o.SingOptions == nil || !o.SingOptions.TCPFastOpen {
			t.Fatalf("raw=%s: SingOptions not populated from preset core", raw)
		}
	}
}

func TestNodeConfig_IncludeRejectsOversizedRemoteResponse(t *testing.T) {
	if maxIncludeBytes != 16<<20 {
		t.Fatalf("default maxIncludeBytes = %d, want 16 MiB", maxIncludeBytes)
	}
	oldLimit := maxIncludeBytes
	maxIncludeBytes = 256
	t.Cleanup(func() { maxIncludeBytes = oldLimit })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oversized" {
			// Exceed the cap with comments so comment trimming alone cannot hide it.
			padding := make([]byte, 300)
			for i := range padding {
				padding[i] = 'a'
			}
			_, _ = w.Write([]byte("// "))
			_, _ = w.Write(padding)
			_, _ = w.Write([]byte("\n{\"NodeID\":1}"))
			return
		}
		_, _ = w.Write([]byte(`{"NodeID":9,"NodeType":"vless"}`))
	}))
	defer srv.Close()

	var oversized NodeConfig
	if err := json.Unmarshal([]byte(`{"Include":"`+srv.URL+`/oversized"}`), &oversized); err == nil {
		t.Fatal("oversized remote include must return an error")
	}

	okNode := parseNode(t, `{"Include":"`+srv.URL+`/ok"}`)
	if okNode.ApiConfig.NodeID != 9 {
		t.Fatalf("valid remote include NodeID = %d, want 9", okNode.ApiConfig.NodeID)
	}
}

func TestNodeConfig_IncludeResetsOuterNestedBlocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "flat.json")
	if err := os.WriteFile(path, []byte(`{"ApiHost":"https://included.test","NodeID":77,"NodeType":"trojan","ListenIP":"127.0.0.1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	outer, err := json.Marshal(map[string]any{
		"Include":   path,
		"ApiConfig": map[string]any{"ApiHost": "https://stale.test", "NodeID": 999, "NodeType": "vless"},
		"Options":   map[string]any{"ListenIP": "10.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	n := parseNode(t, string(outer))
	if n.ApiConfig.NodeID != 77 || n.ApiConfig.APIHost != "https://included.test" || n.Options.ListenIP != "127.0.0.1" {
		t.Fatalf("stale outer ApiConfig/Options shadowed included flat keys: api=%+v opt=%+v", n.ApiConfig, n.Options)
	}
}
