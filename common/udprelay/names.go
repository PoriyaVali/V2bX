package udprelay

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	// maxNames is how many names a session remembers; past it, the record
	// starts over.
	maxNames = 256
	// maxLookups is how many of them are looked up at a time, and maxWaiting
	// how many of the session's datagrams wait for that. The rest is dropped.
	maxLookups = 32
	maxWaiting = 64
	// maxWaitingBytes is what those of all sessions may take up.
	maxWaitingBytes = 16 << 20

	lookupTimeout = 10 * time.Second
	// A name that leads nowhere is not looked up again for this long.
	lookupPause = 2 * time.Second
)

var waitingBytes atomic.Int64

// Names are what the client of a session calls the others: it sends to names,
// and knows whoever answers by the same name. An app that got a made-up address
// for a name (FakeIP), or whose client replaced an address by the name in the
// first datagram, is reached by nothing else.
//
// A name is looked up once, while the session goes on. What goes there waits.
type Names[Route any] struct {
	// Look finds the way to a name, and the addresses that answers come from.
	// It may take its time, until ctx ends.
	Look func(ctx context.Context, name M.Socksaddr) (Route, []netip.Addr, error)
	// Send sends what has waited for Look.
	Send func(datagram []byte, way Route)
	// Usual is what an address is called that the client has not named, if that
	// is not the address itself.
	Usual func(address M.Socksaddr) M.Socksaddr

	mu      sync.Mutex
	known   map[M.Socksaddr]*name[Route]
	called  map[netip.AddrPort]M.Socksaddr // only what is not usual
	ctx     context.Context                // of lookups
	cancel  context.CancelFunc
	lookups int
	waiting int
	over    bool
}

type name[Route any] struct {
	way       Route
	addresses []netip.Addr // none while the way is not known
	looking   bool
	waiting   []*buf.Buffer
	again     time.Time // not looked up before
}

// Way returns the way to a name. While that is not known, the datagram waits
// for it, if there is room, and is not the caller's to send.
func (n *Names[Route]) Way(called M.Socksaddr, datagram []byte) (way Route, known bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	k := n.known[called]
	if k == nil {
		k = &name[Route]{}
		n.remember(called, k)
	}
	if k.addresses != nil {
		n.callAll(k, called)
		return k.way, true
	}
	if !k.looking {
		if n.over || n.lookups == maxLookups || time.Now().Before(k.again) {
			return way, false
		}
		if n.cancel == nil {
			n.ctx, n.cancel = context.WithCancel(context.Background())
		}
		k.looking = true
		n.lookups++
		go n.look(called, k)
	}
	if n.waiting < maxWaiting {
		if size := int64(len(datagram)); waitingBytes.Add(size) > maxWaitingBytes {
			waitingBytes.Add(-size)
		} else {
			b := buf.NewSize(len(datagram))
			_, _ = b.Write(datagram)
			k.waiting = append(k.waiting, b)
			n.waiting++
		}
	}
	return way, false
}

func (n *Names[Route]) remember(called M.Socksaddr, k *name[Route]) {
	if n.known == nil {
		n.known = map[M.Socksaddr]*name[Route]{}
	}
	if len(n.known) >= maxNames {
		clear(n.called)
		for called, k := range n.known {
			if !k.looking {
				delete(n.known, called)
			}
		}
	}
	n.known[called] = k
}

func (n *Names[Route]) look(called M.Socksaddr, k *name[Route]) {
	ctx, cancel := context.WithTimeout(n.ctx, lookupTimeout)
	way, addresses, err := n.Look(ctx, called)
	cancel()
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lookups--
	k.looking = false
	if err != nil || len(addresses) == 0 {
		k.again = time.Now().Add(lookupPause)
	} else {
		k.way, k.addresses = way, addresses
		n.callAll(k, called)
		for _, b := range k.waiting {
			n.Send(b.Bytes(), way)
		}
	}
	n.release(k)
}

func (n *Names[Route]) release(k *name[Route]) {
	for _, b := range k.waiting {
		n.waiting--
		waitingBytes.Add(-int64(b.Len()))
		b.Release()
	}
	k.waiting = nil
}

// Call notes that the client calls an address so. It may use several names for
// one, or that itself. The last one counts.
func (n *Names[Route]) Call(address, called M.Socksaddr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.call(address, called)
}

func (n *Names[Route]) callAll(k *name[Route], called M.Socksaddr) {
	for _, address := range k.addresses {
		n.call(M.Socksaddr{Addr: address, Port: called.Port}, called)
	}
}

func (n *Names[Route]) call(address, called M.Socksaddr) {
	key := address.AddrPort()
	if called == n.usual(address) {
		delete(n.called, key)
	} else if n.called[key] != called {
		if n.called == nil {
			n.called = map[netip.AddrPort]M.Socksaddr{}
		}
		n.called[key] = called
	}
}

func (n *Names[Route]) usual(address M.Socksaddr) M.Socksaddr {
	if n.Usual != nil {
		return n.Usual(address)
	}
	return address
}

// Called replaces addresses that answers are from by what the client calls them.
func (n *Names[Route]) Called(sources []M.Socksaddr) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i, source := range sources {
		if called, ok := n.called[source.AddrPort()]; ok {
			sources[i] = called
		} else {
			sources[i] = n.usual(source)
		}
	}
}

// Close gives up the lookups that go on, and what waits for them.
func (n *Names[Route]) Close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.over = true
	if n.cancel != nil {
		n.cancel()
	}
	for _, k := range n.known {
		n.release(k)
	}
}

// Resolver is a client that knows where names lead.
//
// The router has looked up the name that a session began with, and NAT has it.
// A client that names more over the same session needs this: what goes to them
// is dropped otherwise.
type Resolver interface {
	// ResolveDestination returns the addresses that datagrams to a name may go
	// to, best first.
	ResolveDestination(ctx context.Context, name M.Socksaddr) ([]netip.Addr, error)
}

func (r *Relay) newNames() *Names[M.Socksaddr] {
	resolver, _ := common.Cast[Resolver](r.client)
	var ipv4 bool // the socket reaches nothing else
	if own, ok := r.conn.LocalAddr().(*net.UDPAddr); ok {
		ipv4 = own.AddrPort().Addr().Is4()
	}
	names := &Names[M.Socksaddr]{
		Look: func(ctx context.Context, name M.Socksaddr) (M.Socksaddr, []netip.Addr, error) {
			if resolver == nil {
				return name, nil, nil
			}
			addresses, err := resolver.ResolveDestination(ctx, name)
			for _, address := range addresses {
				if address = address.Unmap(); !ipv4 || address.Is4() {
					return M.Socksaddr{Addr: address, Port: name.Port}, []netip.Addr{address}, err
				}
			}
			return name, nil, err
		},
		Send: func(datagram []byte, to M.Socksaddr) {
			// As any other, one that cannot leave is lost.
			_, _ = r.socket.SendDatagrams([][]byte{datagram}, []M.Socksaddr{to})
		},
	}
	if r.nat != nil {
		names.Usual = r.nat.inward
	}
	return names
}

// outward has datagrams go to the addresses behind what the client calls their
// destinations, and returns those that can leave. What goes to a name that is
// being looked up waits for that.
func (r *Relay) outward(datagrams [][]byte, destinations []M.Socksaddr) ([][]byte, []M.Socksaddr) {
	names, ready := r.names.Load(), 0
	for i, destination := range destinations {
		address := destination
		if r.nat != nil {
			address = r.nat.outward(destination)
		}
		if names == nil && (address.IsDomain() || r.nat != nil && r.nat.inward(address) != destination && !r.nat.OneWay) {
			names = r.newNames()
			r.names.Store(names)
		}
		if address.IsDomain() {
			var known bool
			if address, known = names.Way(address, datagrams[i]); !known {
				continue
			}
		} else if names != nil {
			names.Call(address, destination)
		}
		datagrams[ready], destinations[ready] = datagrams[i], address
		ready++
	}
	return datagrams[:ready], destinations[:ready]
}

// inward has answers bear what the client calls whom they are from.
func (r *Relay) inward(sources []M.Socksaddr) {
	if r.nat != nil && r.nat.OneWay {
		return
	}
	if names := r.names.Load(); names != nil {
		names.Called(sources)
	} else if r.nat != nil {
		for i, source := range sources {
			sources[i] = r.nat.inward(source)
		}
	}
}
