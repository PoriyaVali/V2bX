package uot

import (
	"bytes"
	"net"
	"testing"

	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
)

type bufferConn struct {
	net.Conn
	bytes.Buffer
}

func (c *bufferConn) Read(p []byte) (int, error)  { return c.Buffer.Read(p) }
func (c *bufferConn) Write(p []byte) (int, error) { return c.Buffer.Write(p) }

// A connection to one destination has no room for whom a packet is from, so it
// carries those of that destination only. Any other says whom, and carries all.
func TestConnectionToOneDestination(t *testing.T) {
	address, name := M.ParseSocksaddr("192.0.2.1:53"), M.ParseSocksaddr("a.test:53")
	for _, test := range []struct {
		request         Request
		peer, stranger  M.Socksaddr
		strangers, room int
	}{
		{Request{IsConnect: true, Destination: address}, M.ParseSocksaddr("[::ffff:192.0.2.1]:53"), M.ParseSocksaddr("192.0.2.2:53"), 0, 2},
		{Request{IsConnect: true, Destination: name}, name, address, 0, 2},
		{Request{Destination: address}, address, M.ParseSocksaddr("192.0.2.2:53"), 1, 2 + 1 + 4 + 2},
	} {
		stream := &bufferConn{}
		conn := NewConn(stream, test.request)
		for from, count := range map[M.Socksaddr]int{test.peer: 1, test.stranger: test.strangers} {
			stream.Reset()
			if _, err := conn.WriteTo([]byte("hello"), from); err != nil {
				t.Fatal(err)
			}
			if err := conn.WritePacket(buf.As([]byte("hello")), from); err != nil {
				t.Fatal(err)
			}
			if stream.Len() != 2*count*(test.room+5) {
				t.Fatalf("a connection for %+v wrote %q for two packets from %s", test.request, stream.Bytes(), from)
			}
		}
	}
}
