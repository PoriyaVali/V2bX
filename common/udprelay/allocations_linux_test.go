//go:build !race

package udprelay

import (
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

// Not under the race detector, where a sync.Pool forgets some of what it gets.
func TestSocketsAllocateNothingPerCall(t *testing.T) {
	from, to := listen(t, "udp4", "127.0.0.1:0"), listen(t, "udp4", "127.0.0.1:0")
	sender, receiver, target := open(t, from), open(t, to), addressOf(to, "127.0.0.1")
	datagrams, addresses := [][]byte{}, []M.Socksaddr{}
	for i := 0; i < 20; i++ {
		datagrams, addresses = append(datagrams, datagram(i, 1250)), append(addresses, target)
	}
	per := testing.AllocsPerRun(500, func() {
		if _, err := sender.SendDatagrams(datagrams, addresses); err != nil {
			t.Fatal(err)
		}
		for got := 0; got < len(datagrams); {
			d, _, err := receiver.ReadDatagrams()
			if err != nil {
				t.Fatal(err)
			}
			got += len(d)
		}
	})
	if per > 1 {
		t.Error(per, "allocations")
	}
}
