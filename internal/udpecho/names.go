package udpecho

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
)

// NameServer answers with 127.0.0.1 for every name, but
//
//   - for one that begins with "silent", with nothing at all;
//   - for one that begins with "no", that there is none;
//   - for one that begins with "mixed", with 10.0.0.1 as well.
type NameServer struct {
	conn  net.PacketConn
	mu    sync.Mutex
	asked map[string]int
}

var nameServer atomic.Pointer[NameServer]

// AskNameServer has net.DefaultResolver, and whoever holds it, ask the
// NameServer that listens, or the system's if none does. A test calls it before
// anything runs, in init, and leaves it at that: a lookup may outlast a test.
func AskNameServer() {
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if s := nameServer.Load(); s != nil {
			network, address = "udp", s.conn.LocalAddr().String()
		}
		return new(net.Dialer).DialContext(ctx, network, address)
	}
}

// ListenNames starts a NameServer, which is asked until it is closed.
func ListenNames() (*NameServer, error) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &NameServer{conn: conn, asked: map[string]int{}}
	go func() { _ = (&dns.Server{PacketConn: conn, Handler: s}).ActivateAndServe() }()
	nameServer.Store(s)
	return s, nil
}

func (s *NameServer) Close() error {
	nameServer.CompareAndSwap(s, nil)
	return s.conn.Close()
}

// Asked returns how often somebody asked for the IPv4 addresses of a name.
func (s *NameServer) Asked(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked[name]
}

func (s *NameServer) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	name := q.Question[0].Name
	reply := new(dns.Msg).SetReply(q)
	if q.Question[0].Qtype == dns.TypeA {
		s.mu.Lock()
		s.asked[strings.TrimSuffix(name, ".")]++
		s.mu.Unlock()
		addresses := []net.IP{net.IPv4(127, 0, 0, 1)}
		if strings.HasPrefix(name, "mixed") {
			addresses = append(addresses, net.IPv4(10, 0, 0, 1))
		}
		for _, address := range addresses {
			reply.Answer = append(reply.Answer, &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: address})
		}
	}
	switch {
	case strings.HasPrefix(name, "silent"):
		return
	case strings.HasPrefix(name, "no"):
		reply.Answer, reply.Rcode = nil, dns.RcodeNameError
	}
	_ = w.WriteMsg(reply)
}
