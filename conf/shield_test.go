package conf

import "testing"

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
