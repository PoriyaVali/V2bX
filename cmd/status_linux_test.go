//go:build linux

package cmd

import "testing"

func TestParseMainPID(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"MainPID=4242\n", "4242"},
		{"  MainPID=999  ", "999"},
		{"MainPID=0\n", ""},
		{"MainPID=\n", ""},
		{"MainPID=12 nope\n", ""},
		{"4242\n", "4242"},
		{"0", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := parseMainPID(tc.in); got != tc.want {
			t.Errorf("parseMainPID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
