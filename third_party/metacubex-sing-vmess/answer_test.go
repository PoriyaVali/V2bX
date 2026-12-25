package vmess

import (
	"testing"

	M "github.com/metacubex/sing/common/metadata"
)

func TestAnswersOfOneDestination(t *testing.T) {
	address, name := M.ParseSocksaddr("192.0.2.1:53"), M.ParseSocksaddr("a.test:53")
	for _, test := range []struct {
		destination, source M.Socksaddr
		answer              bool
	}{
		{address, address, true},
		{address, M.ParseSocksaddr("[::ffff:192.0.2.1]:53"), true},
		{address, M.ParseSocksaddr("192.0.2.1:54"), false},
		{address, M.ParseSocksaddr("192.0.2.2:53"), false},
		{address, name, false},
		{name, name, true},
		{name, address, false},
		{M.Socksaddr{Fqdn: "sp.packet-addr.v2fly.arpa", Port: 443}, M.Socksaddr{}, true},
	} {
		if isAnswer(test.destination, test.source) != test.answer {
			t.Errorf("from %s to the client of %s: %v", test.source, test.destination, !test.answer)
		}
	}
}
