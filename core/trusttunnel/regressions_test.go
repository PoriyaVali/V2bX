package trusttunnel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	vCore "github.com/PoriyaVali/V2bX/core"
)

func TestDelUsersRetainsDepartedTrafficUntilReset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]usage{
			"u-removed": {Uplink: 1200, Downlink: 3400},
		})
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	tt := &TrustTunnel{
		nodes: map[string]*node{
			"tt1": {
				tag:         "tt1",
				dir:         t.TempDir(),
				metricsPort: port,
				users:       map[string]string{"u-removed": "u-removed"},
			},
		},
		usersMap: map[string]map[string]int{
			"tt1": {"u-removed": 42},
		},
		departed: make(map[string]map[string]int),
	}

	if err := tt.DelUsers([]panel.UserInfo{{Id: 42, Uuid: "u-removed"}}, "tt1", nil); err != nil {
		t.Fatal(err)
	}

	// Non-reset peek must still resolve departed UID without dropping it.
	peek, err := tt.GetUserTrafficSlice("tt1", false)
	if err != nil || len(peek) != 1 || peek[0].UID != 42 || peek[0].Upload != 1200 || peek[0].Download != 3400 {
		t.Fatalf("peek got %+v, err=%v", peek, err)
	}

	// Reset drain must return the final traffic and clear departed.
	drained, err := tt.GetUserTrafficSlice("tt1", true)
	if err != nil || len(drained) != 1 || drained[0].UID != 42 {
		t.Fatalf("drain got %+v, err=%v", drained, err)
	}
	if len(tt.departed["tt1"]) != 0 {
		t.Fatalf("departed not cleared after reset: %+v", tt.departed["tt1"])
	}
}

func TestEnableMetricsDoesNotClobberLaterSectionOrDuplicateHeader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vpn.toml")
	input := strings.Join([]string{
		"listen_address = \"0.0.0.0:443\"",
		"",
		"# [metrics]",
		"# address = \"127.0.0.1:1987\"",
		"# request_timeout_secs = 3",
		"",
		"[other]",
		"# address = \"10.0.0.1:9999\"",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := enableMetrics(path, 23456); err != nil {
		t.Fatal(err)
	}
	gotBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(gotBytes)
	if !strings.Contains(got, "address = \"127.0.0.1:23456\"") {
		t.Fatalf("metrics address not updated:\n%s", got)
	}
	if !strings.Contains(got, "# address = \"10.0.0.1:9999\"") {
		t.Fatalf("later section's commented address was clobbered:\n%s", got)
	}
	// Running enableMetrics again on an already-uncommented [metrics] must not duplicate [metrics].
	if err := enableMetrics(path, 34567); err != nil {
		t.Fatal(err)
	}
	got2Bytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got2 := string(got2Bytes)
	if strings.Count(got2, "[metrics]") != 1 || !strings.Contains(got2, "address = \"127.0.0.1:34567\"") {
		t.Fatalf("unexpected second enableMetrics output:\n%s", got2)
	}
}

func TestTrustTunnelAddNodeRejectsDuplicateTag(t *testing.T) {
	tt := &TrustTunnel{
		nodes: map[string]*node{"dup": {}},
	}
	err := tt.AddNode("dup", &panel.NodeInfo{TrustTunnel: &panel.TrustTunnelNode{}}, nil)
	if err == nil {
		t.Fatal("expected error for duplicate trusttunnel tag")
	}
	var _ vCore.Core = tt
}
