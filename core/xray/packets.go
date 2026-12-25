package xray

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/PoriyaVali/V2bX/common/udprelay"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet/udp"
)

func init() {
	freedom.OpenPackets = openPackets
	udp.NewDatagramSocket = func(conn *net.UDPConn) udp.DatagramSocket {
		if socket := udprelay.NewSharedSocket(conn); socket != nil {
			return socket
		}
		return nil
	}
}

// packets carries the datagrams of a UDP session that leaves the node, as many
// at a time as there are, and looks up the names they go to.
//
// Xray's own way is one by one, with a system call and several wakeups for
// each. It holds up the session, and all it waits to send, for every name it
// looks up; a datagram that cannot leave, such as the first one to IPv6 on a
// node without it, ends the session; and only the first name that a client
// uses is what it gets its answers from.
type packets struct {
	*freedom.PacketSession
	socket udprelay.ReadSender
	target M.Socksaddr
	names  udprelay.Names[M.Socksaddr]
	named  atomic.Bool // the client uses names

	// Of whoever writes.
	datagrams [][]byte
	addresses []M.Socksaddr
	to        verdict

	// Of whoever reads.
	from   verdict
	source M.Socksaddr
	origin xnet.Address // what source is to Xray
}

// verdict is the final rules' on the last address, which is the next one's as
// well most of the time.
type verdict struct {
	address M.Socksaddr
	blocked bool
}

func openPackets(session *freedom.PacketSession) freedom.PacketLink {
	p := &packets{PacketSession: session, socket: udprelay.Open(session.Conn), target: socksaddr(session.Target)}
	p.names.Look, p.names.Send = p.look, func(datagram []byte, to M.Socksaddr) {
		p.send([][]byte{datagram}, []M.Socksaddr{to})
	}
	return p
}

func (p *packets) Close() error {
	p.names.Close()
	return nil
}

func (p *packets) blocked(last *verdict, address M.Socksaddr) bool {
	if last.address != address {
		*last = verdict{address, p.Blocked(destination(address))}
	}
	return last.blocked
}

// look finds where a name leads. If one of its addresses is blocked, it leads
// nowhere, as the name of a connection.
func (p *packets) look(ctx context.Context, name M.Socksaddr) (way M.Socksaddr, addresses []netip.Addr, err error) {
	ips, err := p.Lookup(ctx, name.Fqdn)
	if err != nil {
		return way, nil, err
	}
	local, _ := p.Conn.LocalAddr().(*net.UDPAddr)
	for _, ip := range ips {
		to := M.SocksaddrFrom(M.AddrFromIP(ip), name.Port).Unwrap()
		if p.Blocked(destination(to)) {
			return way, nil, nil
		}
		if len(addresses) == 0 && reaches(local, to.Addr) {
			way, addresses = to, []netip.Addr{to.Addr}
		}
	}
	return way, addresses, nil
}

// reaches is whether datagrams from a socket's own address can go to another:
// one that is bound to an address reaches only those of its family.
func reaches(local *net.UDPAddr, address netip.Addr) bool {
	if local == nil {
		return true
	}
	own := local.AddrPort().Addr().Unmap()
	return own == netip.IPv6Unspecified() || own.Is4() == address.Is4()
}

func (p *packets) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	datagrams, addresses := p.datagrams[:0], p.addresses[:0]
	for _, b := range mb {
		called := p.target
		if b.UDP != nil {
			called = socksaddr(*b.UDP)
		}
		address := called
		if called.IsDomain() {
			p.named.Store(true)
			var known bool
			if address, known = p.names.Way(called, b.Bytes()); !known {
				continue
			}
		} else if p.blocked(&p.to, address) {
			continue
		} else if p.named.Load() {
			p.names.Call(address, called)
		}
		datagrams, addresses = append(datagrams, b.Bytes()), append(addresses, address)
	}
	err := p.send(datagrams, addresses)
	clear(datagrams)
	p.datagrams, p.addresses = datagrams[:0], addresses[:0]
	return err
}

// send sends what can leave. A router drops what cannot, and the session goes
// on; Xray would end it.
func (p *packets) send(datagrams [][]byte, addresses []M.Socksaddr) error {
	for len(datagrams) > 0 {
		sent, err := p.socket.SendDatagrams(datagrams, addresses)
		if p.Uplink != nil {
			p.Uplink.Add(udprelay.Size(datagrams[:sent]))
		}
		if err == nil {
			break
		}
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		datagrams, addresses = datagrams[sent+1:], addresses[sent+1:]
	}
	return nil
}

func (p *packets) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for {
		datagrams, sources, err := p.socket.ReadDatagrams()
		if err != nil {
			return nil, err
		}
		kept := 0
		for i, datagram := range datagrams {
			// Xray's buffers hold no more. It cut off what was longer, and
			// gave the client the rest.
			if len(datagram) > 0 && len(datagram) <= buf.Size && !p.blocked(&p.from, sources[i]) {
				datagrams[kept], sources[kept] = datagram, sources[i]
				kept++
			}
		}
		if datagrams, sources = datagrams[:kept], sources[:kept]; kept == 0 {
			continue
		}
		if p.Downlink != nil {
			p.Downlink.Add(udprelay.Size(datagrams))
		}
		if p.named.Load() {
			p.names.Called(sources)
		}
		mb, origins := make(buf.MultiBuffer, kept), make([]xnet.Destination, kept)
		for i, datagram := range datagrams {
			if p.origin == nil || p.source != sources[i] {
				p.source, p.origin = sources[i], destination(sources[i]).Address
			}
			origins[i] = xnet.UDPDestination(p.origin, xnet.Port(p.source.Port))
			mb[i] = buf.NewWithSize(int32(len(datagram)))
			_, _ = mb[i].Write(datagram)
			mb[i].UDP = &origins[i]
		}
		return mb, nil
	}
}

func socksaddr(d xnet.Destination) M.Socksaddr {
	if d.Address.Family().IsDomain() {
		return M.Socksaddr{Fqdn: d.Address.Domain(), Port: d.Port.Value()}
	}
	return M.Socksaddr{Addr: M.AddrFromIP(d.Address.IP()), Port: d.Port.Value()}
}

func destination(address M.Socksaddr) xnet.Destination {
	if address.IsDomain() {
		return xnet.UDPDestination(xnet.DomainAddress(address.Fqdn), xnet.Port(address.Port))
	}
	return xnet.UDPDestination(xnet.IPAddress(address.Addr.AsSlice()), xnet.Port(address.Port))
}
