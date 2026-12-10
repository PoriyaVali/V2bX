package mihomo

import (
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
)

func TestBuildServerHonorsCertModeNoneAndRejectsUnknownMode(t *testing.T) {
	n := &node{
		tag: "mihomo-tls-none",
		info: &panel.NodeInfo{
			Type:     "http",
			Security: panel.Tls,
			Common:   &panel.CommonNode{ServerPort: 18080},
		},
		options: &conf.Options{
			ListenIP:   "127.0.0.1",
			CertConfig: &conf.CertConfig{CertMode: "none"},
		},
	}
	s, err := n.buildServer(nil)
	if err != nil {
		t.Fatalf("CertMode none should succeed without cert files, got: %v", err)
	}
	if s.sockets.certPath != "" || s.sockets.keyPath != "" {
		t.Fatalf("expected empty cert/key for CertMode none, got %q / %q", s.sockets.certPath, s.sockets.keyPath)
	}

	n.options.CertConfig = &conf.CertConfig{CertMode: "bogus"}
	if _, err := n.buildServer(nil); err == nil {
		t.Fatal("expected error for unsupported CertMode")
	}
}
