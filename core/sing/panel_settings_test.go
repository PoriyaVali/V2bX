package sing

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/sirupsen/logrus/hooks/test"
)

// Nodes whose transport settings a PHP panel emptied, decoded by the panel
// client as V2bX does and started on this core. An emptied Host header came
// as "headers":[], which sing-box's WebSocket settings refused, and the node
// never came up.
func TestSingStartsNodesWithSettingsAsPHPPanelsSendThem(t *testing.T) {
	for _, tc := range []struct{ nodeType, network, settings string }{
		{"vmess", "ws", `{"path":"/ws","headers":[]}`},
		{"vless", "ws", `{"path":"/ws?ed=2048","headers":[]}`},
		{"vless", "httpupgrade", `{"path":"/up","host":"","headers":[]}`},
		{"vmess", "tcp", `{"header":{"type":"none","request":[],"response":[]}}`},
		{"vmess", "grpc", `[]`},
		{"trojan", "ws", `{"path":"/t","headers":[]}`},
	} {
		t.Run(tc.nodeType+"/"+tc.network, func(t *testing.T) {
			port := freeTCPPort(t)
			body := fmt.Sprintf(`{"server_port":%d,"network":%q,"networkSettings":%s,"tls":0,"server_name":"t.example","base_config":{"push_interval":60,"pull_interval":60}}`,
				port, tc.network, tc.settings)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			t.Cleanup(srv.Close)
			client, err := panel.New(&conf.ApiConfig{APIHost: srv.URL, NodeID: 1, Key: "k", NodeType: tc.nodeType, Timeout: 5})
			if err != nil {
				t.Fatal(err)
			}
			info, err := client.GetNodeInfo()
			if err != nil {
				t.Fatal(err)
			}
			if tc.nodeType == "trojan" {
				// Trojan is TLS on this core; the certificate is not what is tested.
				info.Security = panel.None
			}
			b, _ := startSing(t)
			opts := &conf.Options{ListenIP: "127.0.0.1", SingOptions: conf.NewSingOptions()}
			opts.SingOptions.DecoySite = new(false)
			if err := b.AddNode("php-"+tc.nodeType+"-"+tc.network, info, opts); err != nil {
				t.Fatalf("the node did not start: %v", err)
			}
		})
	}
}

// A node can start on this core and still turn its subscribers away, because
// their clients were told of something only Xray has. The log says so.
func TestSingSaysWhenTheSubscribersClientsCannotGetIn(t *testing.T) {
	vless := func(network, settings, encryption string) *panel.NodeInfo {
		return &panel.NodeInfo{Type: "vless", VAllss: &panel.VAllssNode{Network: network, NetworkSettings: []byte(settings), Encryption: encryption}}
	}
	trojan := func(network string) *panel.NodeInfo {
		return &panel.NodeInfo{Type: "trojan", Trojan: &panel.TrojanNode{Network: network}}
	}
	for _, tc := range []struct {
		name string
		info *panel.NodeInfo
		want string
	}{
		{"VLESS encryption", vless("tcp", "", "mlkem768x25519plus"), "VLESS encryption"},
		{"the HTTP header", vless("tcp", `{"header":{"type":"http"}}`, ""), "HTTP header"},
		{"the HTTP header, no network named", vless("", `{"header":{"type":"http"}}`, ""), "HTTP header"},
		{"plain VLESS", vless("tcp", `{"header":{"type":"none"}}`, ""), ""},
		{"WebSocket", vless("ws", `{"path":"/"}`, ""), ""},
		{"Trojan over what it has not", trojan("httpupgrade"), "served as plain TCP"},
		{"Trojan", trojan("tcp"), ""},
		{"Trojan, no network named", trojan(""), ""},
		{"another type", &panel.NodeInfo{Type: "anytls", AnyTls: &panel.AnyTlsNode{}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook := test.NewGlobal()
			defer hook.Reset()
			warnClientsUnserved("t", tc.info)
			entries := hook.AllEntries()
			if tc.want == "" {
				if len(entries) != 0 {
					t.Fatalf("warned: %s", entries[0].Message)
				}
				return
			}
			if len(entries) != 1 || !strings.Contains(entries[0].Message, tc.want) {
				t.Fatalf("warned %d times, want once about %q", len(entries), tc.want)
			}
		})
	}
}
