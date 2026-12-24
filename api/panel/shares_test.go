package panel

import "testing"

func TestNodesWhoseConnectionsAreShared(t *testing.T) {
	v := func(network string) *NodeInfo { return &NodeInfo{Type: "vless", VAllss: &VAllssNode{Network: network}} }
	for name, n := range map[string]*NodeInfo{
		"vless over gRPC": v("grpc"), "vless over XHTTP": v("xhttp"), "vless over XHTTP's old name": v("splithttp"),
		"trojan over gRPC": {Type: "trojan", Trojan: &TrojanNode{Network: "grpc"}},
		"trusttunnel":      {Type: "trusttunnel"}, "mieru": {Type: "mieru"}, "sudoku": {Type: "sudoku"},
	} {
		if !n.SharesConnections() {
			t.Error(name, "is not taken for shared")
		}
	}
	for name, n := range map[string]*NodeInfo{
		"vless over TCP": v("tcp"), "vless over WebSocket": v("ws"), "vless over HTTPUpgrade": v("httpupgrade"),
		"trojan": {Type: "trojan", Trojan: &TrojanNode{}}, "anytls": {Type: "anytls"}, "shadowsocks": {Type: "shadowsocks"},
	} {
		if n.SharesConnections() {
			t.Error(name, "is taken for shared")
		}
	}
}
