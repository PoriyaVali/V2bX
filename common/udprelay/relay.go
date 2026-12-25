package udprelay

import (
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/canceler"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// NAT is how the addresses of a session differ between its two sides: what
// the socket knows as Origin is Destination to the client, which may have
// asked for a name.
type NAT struct {
	Origin, Destination M.Socksaddr
	Port                bool // only with this port; otherwise the address with any
	OneWay              bool // the client is told Origin all the same
}

func (n *NAT) outward(address M.Socksaddr) M.Socksaddr {
	return n.translate(address, &n.Destination, &n.Origin)
}

func (n *NAT) inward(address M.Socksaddr) M.Socksaddr {
	if n.OneWay {
		return address
	}
	return n.translate(address, &n.Origin, &n.Destination)
}

func (n *NAT) translate(address M.Socksaddr, from, to *M.Socksaddr) M.Socksaddr {
	if address.Addr != from.Addr || address.Fqdn != from.Fqdn || n.Port && address.Port != from.Port {
		return address
	}
	if !n.Port {
		return M.Socksaddr{Addr: to.Addr, Fqdn: to.Fqdn, Port: address.Port}
	}
	return *to
}

// Relay carries the datagrams of one UDP session.
type Relay struct {
	client  N.PacketConn
	conn    *net.UDPConn
	reader  Reader
	writer  Writer
	socket  ReadSender
	nat     *NAT
	names   atomic.Pointer[Names[M.Socksaddr]] // once the client has named what NAT does not know
	timeout time.Duration
	started time.Time
	active  atomic.Int64 // how long after started the last datagram went
	idle    *time.Timer
}

// New is a relay between client and the socket conn that ends when nothing
// has come from the client or gone to it for timeout, or for the shorter one
// that client has. Its caller runs Upload and Download at the same time, and
// closes client and conn as soon as one of the two returns.
func New(client N.PacketConn, conn *net.UDPConn, nat *NAT, timeout time.Duration) *Relay {
	if timed, ok := common.Cast[canceler.PacketConn](client); ok && timed.Timeout() > 0 {
		timeout = min(timeout, timed.Timeout())
	}
	r := &Relay{client: client, conn: conn, reader: NewReader(client), writer: NewWriter(client),
		socket: Open(conn), nat: nat, timeout: timeout, started: time.Now()}
	r.idle = time.AfterFunc(timeout, r.checkIdle)
	return r
}

func (r *Relay) touch() { r.active.Store(int64(time.Since(r.started))) }

// checkIdle ends a session without traffic. One timer looks after it, however
// many datagrams go through, and no read has to be given up for that: a client
// that takes nothing more would block the download, and not see its deadline.
func (r *Relay) checkIdle() {
	if quiet := time.Since(r.started) - time.Duration(r.active.Load()); quiet < r.timeout {
		r.idle.Reset(r.timeout - quiet)
		return
	}
	common.Close(r.conn, r.client)
}

// Upload carries what the client sends, until it can no longer.
func (r *Relay) Upload() error {
	defer r.idle.Stop()
	defer func() {
		if names := r.names.Load(); names != nil {
			names.Close()
		}
	}()
	delivered := false
	for {
		datagrams, addresses, err := r.reader.ReadDatagrams()
		if err != nil {
			return err
		}
		r.touch()
		datagrams, addresses = r.outward(datagrams, addresses)
		for len(datagrams) > 0 {
			sent, err := r.socket.SendDatagrams(datagrams, addresses)
			delivered = delivered || sent > 0
			if err == nil {
				break
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			if !delivered {
				if report := N.ReportHandshakeFailure(r.client, err); report != nil {
					err = report
				}
				return err
			}
			// There is no way to this address, or the datagram is refused
			// by the node's firewall or too large. A router drops it. The
			// session has others to talk to: it used to end here.
			datagrams, addresses = datagrams[sent+1:], addresses[sent+1:]
		}
	}
}

// Download carries what comes for the client, until it can no longer.
func (r *Relay) Download() error {
	defer r.idle.Stop()
	for {
		datagrams, addresses, err := r.socket.ReadDatagrams()
		if err != nil {
			return err
		}
		r.inward(addresses)
		if err = r.writer.WriteDatagrams(datagrams, addresses); err != nil {
			return err
		}
		r.touch()
	}
}
