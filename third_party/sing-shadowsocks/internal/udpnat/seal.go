package udpnat

import (
	"sync"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// DatagramWriter takes several datagrams at once, and keeps nothing of them.
type DatagramWriter interface {
	WriteDatagrams(datagrams [][]byte, addresses []M.Socksaddr) error
}

// Sealer encrypts the datagrams of a session for its client.
type Sealer interface {
	// Layout returns how much is to go in front of a datagram of length bytes
	// from source, the part of it that is padding, and how much behind it.
	Layout(length int, source M.Socksaddr) (header, padding, trailer int)
	// Seal encrypts packet, which has a datagram and room for all that.
	Seal(packet []byte, header, padding int, source M.Socksaddr) error
}

// room is for datagrams that have been sealed until they leave.
type room struct {
	data      [64 << 10]byte
	used      int
	datagrams [][]byte
	addresses []M.Socksaddr
}

var rooms = sync.Pool{New: func() any { return new(room) }}

func (r *room) sendTo(writer DatagramWriter) error {
	err := writer.WriteDatagrams(r.datagrams, r.addresses)
	r.datagrams, r.addresses, r.used = r.datagrams[:0], r.addresses[:0], 0
	return err
}

// WriteSealed seals datagrams and sends them to client, with one call for as
// many as go into 64 KB if writer is a DatagramWriter.
func WriteSealed(sealer Sealer, writer N.PacketWriter, client M.Socksaddr, datagrams [][]byte, sources []M.Socksaddr) error {
	several, _ := writer.(DatagramWriter)
	if several == nil {
		for i, datagram := range datagrams {
			header, padding, trailer := sealer.Layout(len(datagram), sources[i])
			packet := buf.NewSize(header + len(datagram) + trailer)
			copy(packet.Extend(packet.FreeLen())[header:], datagram)
			err := sealer.Seal(packet.Bytes(), header, padding, sources[i])
			if err != nil {
				packet.Release()
				return err
			}
			if err = writer.WritePacket(packet, client); err != nil {
				return err
			}
		}
		return nil
	}
	r := rooms.Get().(*room)
	defer rooms.Put(r)
	r.datagrams, r.addresses, r.used = r.datagrams[:0], r.addresses[:0], 0
	for i, datagram := range datagrams {
		header, padding, trailer := sealer.Layout(len(datagram), sources[i])
		size := header + len(datagram) + trailer
		if size > len(r.data) {
			// UDP has no datagrams of this size.
			continue
		}
		if r.used+size > len(r.data) {
			if err := r.sendTo(several); err != nil {
				return err
			}
		}
		packet := r.data[r.used : r.used+size : r.used+size]
		copy(packet[header:], datagram)
		if err := sealer.Seal(packet, header, padding, sources[i]); err != nil {
			return err
		}
		r.datagrams, r.addresses, r.used = append(r.datagrams, packet), append(r.addresses, client), r.used+size
	}
	if len(r.datagrams) == 0 {
		return nil
	}
	return r.sendTo(several)
}
