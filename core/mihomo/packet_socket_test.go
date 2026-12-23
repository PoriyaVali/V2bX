package mihomo

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/metacubex/quic-go"
)

// The QUIC library sends and receives in batches, and enlarges the socket's
// buffers, only when it finds these methods.
var _ quic.OOBCapablePacketConn = (*trackedPacket)(nil)

func TestPacketSocketsAreTheNodesToClose(t *testing.T) {
	sockets := newSocketFactory()
	first, err := sockets.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	second, err := sockets.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil || len(sockets.items) != 1 {
		t.Fatalf("closing a socket returned %v and left %d of 2 with the node", err, len(sockets.items))
	}
	sockets.Close()
	if _, _, err := second.ReadFrom(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a socket outlived its node: %v", err)
	}
	if _, err := sockets.ListenPacket(context.Background(), "udp", "127.0.0.1:0"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("a closed node opened a socket: %v", err)
	}
}
