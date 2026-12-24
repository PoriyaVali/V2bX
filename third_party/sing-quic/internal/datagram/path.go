package datagram

import (
	"errors"
	"math"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	// anyPath is a message every QUIC connection has room for.
	anyPath = 1200 - 3
	// packetOverhead is what a QUIC packet has besides the message: its type,
	// connection ID, number and tag, and the type and length of the frame.
	packetOverhead = 1 + 20 + 4 + 16 + 1 + 2
	mostPieces     = 255
)

// Path is a QUIC connection the datagrams of UDP sessions go through.
type Path struct {
	conn interface {
		SendDatagram(message []byte) error
		RemoteAddr() net.Addr
		SetCongestionControl(cc congestion.CongestionControl)
	}
	peer   netip.Addr
	packet atomic.Int32 // bytes a packet can have here
	most   atomic.Int32 // bytes a message can have for the other side
}

func NewPath(conn *quic.Conn) *Path {
	p := &Path{conn: conn, peer: M.AddrFromNet(conn.RemoteAddr()).Unmap()}
	p.packet.Store(int32(conn.Config().InitialPacketSize))
	p.most.Store(math.MaxInt32)
	return p
}

// SetCongestionControl has the connection use cc, which quic-go tells when it
// has found out that the path takes larger packets. SendDatagram does not know
// the size to that byte: a message a little shorter than a packet it takes, and
// throws away.
func (p *Path) SetCongestionControl(cc congestion.CongestionControl) {
	if ex, ok := cc.(congestion.CongestionControlEx); ok {
		cc = &sizedEx{ex, p}
	} else {
		cc = &sized{cc, p}
	}
	p.conn.SetCongestionControl(cc)
}

type sized struct {
	congestion.CongestionControl
	path *Path
}

func (s *sized) SetMaxDatagramSize(size congestion.ByteCount) {
	s.path.packet.Store(int32(size))
	s.CongestionControl.SetMaxDatagramSize(size)
}

type sizedEx struct {
	congestion.CongestionControlEx
	path *Path
}

func (s *sizedEx) SetMaxDatagramSize(size congestion.ByteCount) {
	s.path.packet.Store(int32(size))
	s.CongestionControlEx.SetMaxDatagramSize(size)
}

// Send sends a datagram in one message if there is room for it in the packets
// of the connection, else in pieces. header appends what a message has before
// its piece of this length.
func (p *Path) Send(datagram []byte, header func(message []byte, total, piece uint8, length int) []byte) error {
	memory := buf.Get(2048)
	defer buf.Put(memory)
	message := header(memory[:0], 1, 0, len(datagram))
	for {
		room := p.room(len(message) + len(datagram))
		var err error
		if len(message)+len(datagram) <= room {
			err = p.conn.SendDatagram(append(message, datagram...))
		} else {
			err = p.sendPieces(datagram, room-len(message), memory, header)
		}
		var refused *quic.DatagramTooLargeError
		if !errors.As(err, &refused) || int(refused.MaxDatagramPayloadSize) >= room {
			return err
		}
		p.most.Store(int32(refused.MaxDatagramPayloadSize))
	}
}

func (p *Path) sendPieces(datagram []byte, length int, memory []byte, header func([]byte, uint8, uint8, int) []byte) error {
	if length <= 0 || len(datagram) > length*mostPieces {
		return errors.New("no room for the datagram in the packets of the connection")
	}
	total := (len(datagram) + length - 1) / length
	for piece := 0; piece < total; piece++ {
		data := datagram[piece*length : min(len(datagram), (piece+1)*length)]
		message := header(memory[:0], uint8(total), uint8(piece), len(data))
		if err := p.conn.SendDatagram(append(message, data...)); err != nil {
			return err
		}
	}
	return nil
}

// room is how long a message can be, now that there is one of this length.
func (p *Path) room(wanted int) int {
	room := anyPath
	// The size of the packets stays what it was when the client moves to
	// another network, which may take less.
	if wanted > anyPath && M.AddrFromNet(p.conn.RemoteAddr()).Unmap() == p.peer {
		room = max(room, int(p.packet.Load())-packetOverhead)
	}
	return min(room, int(p.most.Load()))
}
