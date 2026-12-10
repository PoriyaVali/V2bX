package conf

import (
	"net/netip"
	"testing"
)

func TestShieldAllowPrefixesUnmaps4In6(t *testing.T) {
	s := ShieldConfig{AllowList: []string{
		"::ffff:192.0.2.5/120",
		"::ffff:203.0.113.7",
		"198.51.100.9/24",
		"2001:db8::1/64",
	}}
	got, err := s.AllowPrefixes()
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("203.0.113.7/32"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("2001:db8::/64"),
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%d: got %v, want %v", i, got[i], want[i])
		}
	}
}

func TestShieldOpenPortRanges(t *testing.T) {
	s := ShieldConfig{OpenPorts: []string{"8080", " 9000/TCP ", "5000-5100/udp", ""}}
	got, err := s.OpenPortRanges()
	if err != nil {
		t.Fatal(err)
	}
	want := []PortRange{{8080, 8080, true, true}, {9000, 9000, true, false}, {5000, 5100, false, true}}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%d: %v, want %v", i, got[i], want[i])
		}
	}
	for _, bad := range []string{"0", "70000", "90-80", "80/sctp", "http"} {
		if _, err := (ShieldConfig{OpenPorts: []string{bad}}).OpenPortRanges(); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestShieldValidate(t *testing.T) {
	for _, ok := range []ShieldConfig{{}, {Firewall: "auto"}, {Firewall: "ON"}, {Firewall: "off"}, {AllowList: []string{"203.0.113.0/24", "2001:db8::1"}}} {
		if err := ok.Validate(); err != nil {
			t.Fatalf("%+v: %v", ok, err)
		}
	}
	for _, bad := range []ShieldConfig{{Firewall: "strict"}, {AllowList: []string{"example.com"}}, {BanMinutes: 600, MaxBanHours: 1}, {NewConnPerSecond: -1}} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
	if !(ShieldConfig{}).Enabled() || !(ShieldConfig{}).HardeningEnabled() || (ShieldConfig{}).FirewallMode() != "auto" {
		t.Fatal("defaults")
	}
}
