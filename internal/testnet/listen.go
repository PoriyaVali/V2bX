package testnet

import (
	"net"
	"testing"
)

// ListenLoopbackDNS reserves a common port for TCP and UDP DNS fixtures.
// An ephemeral port picked for one transport may already be in use on the other.
func ListenLoopbackDNS(t testing.TB) (net.Listener, net.PacketConn) {
	t.Helper()
	var bindErr error
	for range 10 {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		packetConn, err := net.ListenPacket("udp4", listener.Addr().String())
		if err == nil {
			t.Cleanup(func() {
				_ = packetConn.Close()
				_ = listener.Close()
			})
			return listener, packetConn
		}
		_ = listener.Close()
		bindErr = err
	}
	t.Fatalf("bind loopback DNS on both TCP and UDP: %v", bindErr)
	return nil, nil
}
