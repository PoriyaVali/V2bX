package udprelay

import (
	"net"

	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

// Sender is a UDP socket's side of a relay for what goes out. A datagram that
// cannot go to its address is no reason to give up those to others, so it says
// which one it was.
type Sender interface {
	SendDatagrams(datagrams [][]byte, addresses []M.Socksaddr) (sent int, err error)
}

// ReadSender is a UDP socket that gives and takes several datagrams at once.
type ReadSender interface {
	Reader
	Sender
}

// Open is NewSocket, or what takes one datagram at a time where there is none.
func Open(conn *net.UDPConn) ReadSender {
	if s := NewSocket(conn); s != nil {
		return s
	}
	return &plainSocket{Reader: NewReader(bufio.NewPacketConn(conn)), conn: conn}
}

// plainSocket takes and gives one datagram at a time.
type plainSocket struct {
	Reader
	conn *net.UDPConn
}

func (s *plainSocket) SendDatagrams(datagrams [][]byte, addresses []M.Socksaddr) (sent int, err error) {
	for sent < len(datagrams) {
		if _, err = s.conn.WriteToUDPAddrPort(datagrams[sent], addresses[sent].AddrPort()); err != nil {
			break
		}
		sent++
	}
	return sent, err
}
