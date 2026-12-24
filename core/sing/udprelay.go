package sing

import (
	"net"
	"time"

	"github.com/PoriyaVali/V2bX/common/udprelay"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/uot"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing-box/transport/trojan"
	N "github.com/sagernet/sing/common/network"
)

// How the protocols that have a stream for each UDP session put datagrams into
// it: Trojan, and those that carry UDP over TCP (AnyTLS among them).
var (
	trojanFraming  = &udprelay.Framing{IPv4: 1, IPv6: 4, Name: 3, End: "\r\n"}
	udpOverTCP     = &udprelay.Framing{IPv4: 0, IPv6: 1, Name: 2}
	framingOfAConn = func(conn any) (net.Conn, *udprelay.Framing) {
		switch conn := conn.(type) {
		case *trojan.PacketConn:
			return conn.Conn, trojanFraming
		case *uot.Conn:
			if conn.Request.IsConnect {
				return conn.Conn.Conn, &udprelay.Framing{Peer: conn.Request.Destination}
			}
			return conn.Conn.Conn, udpOverTCP
		}
		return nil, nil
	}
)

// UDP goes through package udprelay, several datagrams at a time.
func init() {
	udprelay.Framings = append(udprelay.Framings, framingOfAConn)
	route.RelayPackets = func(client N.PacketConn, socket *net.UDPConn, nat *route.PacketNAT, timeout time.Duration) (upload, download func() error) {
		relay := udprelay.New(client, socket, (*udprelay.NAT)(nat), timeout)
		return relay.Upload, relay.Download
	}
	listener.NewDatagramSocket = func(conn *net.UDPConn) listener.DatagramSocket {
		if socket := udprelay.NewSharedSocket(conn); socket != nil {
			return socket
		}
		return nil
	}
}
