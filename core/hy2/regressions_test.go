package hy2

import (
	"net"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
	"github.com/PoriyaVali/V2bX/limiter"
)

func TestHy2AuthenticateEnforcesDeviceLimitPerClient(t *testing.T) {
	limiter.Init()
	const tag = "hy2-auth-device-limit"
	users := []panel.UserInfo{{Id: 1, Uuid: "u1", DeviceLimit: 1}}
	l := limiter.AddLimiter(tag, &conf.LimitConfig{}, users, map[int]int{})
	defer limiter.DeleteLimiterIf(tag, l)

	auth := &V2bX{
		tag:      tag,
		usersMap: map[string]int{"u1": 1},
	}

	ok1, id1 := auth.Authenticate(&net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 10001}, "u1", 0)
	if !ok1 || id1 != "u1" {
		t.Fatalf("first device rejected: ok=%v id=%q", ok1, id1)
	}
	// Second device from a different IP must be rejected at Authenticate directly.
	ok2, _ := auth.Authenticate(&net.UDPAddr{IP: net.ParseIP("203.0.113.2"), Port: 10002}, "u1", 0)
	if ok2 {
		t.Fatal("second device bypassed DeviceLimit=1 at Authenticate")
	}
	// Original device must still be admitted cleanly.
	ok1Again, _ := auth.Authenticate(&net.UDPAddr{IP: net.ParseIP("203.0.113.1"), Port: 10003}, "u1", 0)
	if !ok1Again {
		t.Fatal("first device was wrongly rejected after second device attempt")
	}
}

func TestHy2NewNilConfigReturnsError(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("expected error for nil CoreConfig")
	}
	if _, err := New(&conf.CoreConfig{Type: "hysteria2"}); err == nil {
		t.Fatal("expected error for nil Hysteria2Config")
	}
}

func TestGeoLoaderShouldDownloadHandlesNonENOENT(t *testing.T) {
	g := &GeoLoader{}
	// Invalid path with NUL byte triggers EINVAL (not ENOENT) and must not panic.
	if !g.shouldDownload("bad\x00path") {
		t.Fatal("expected true on stat error")
	}
}
