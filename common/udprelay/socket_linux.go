package udprelay

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/unix"
)

const (
	// A read of a socket whose datagrams the kernel joins (UDP_GRO) takes up
	// to this much, and loses what there is no room for.
	largestRead = 64 << 10
	// A batch is read until it has this much, or this many datagrams.
	enoughData      = 32 << 10
	enoughDatagrams = 256

	// What the kernel cuts into datagrams (UDP_SEGMENT) in one call.
	mostSegments = 64
	largestWrite = 65000
)

// kernelBatches is whether the kernel can take and give several datagrams as
// one. Linux learned the first in 4.18 and the second in 5.0, and ignores
// what it does not know: the datagrams would leave as a single large one.
var kernelBatches = sync.OnceValue(func() bool { return kernelMajor() >= 5 })

func kernelMajor() int {
	var name unix.Utsname
	if err := unix.Uname(&name); err != nil {
		return 0
	}
	major, _, _ := strings.Cut(unix.ByteSliceToString(name.Release[:]), ".")
	number, _ := strconv.Atoi(major)
	return number
}

// Socket reads and writes the datagrams of a UDP socket, all there are at
// once. One goroutine may read it, while any number write.
type Socket struct {
	conn     *net.UDPConn
	raw      syscall.RawConn
	ipv4     bool         // the socket's addresses are those of IPv4
	tooLarge atomic.Int32 // datagrams of this size do not leave several at a time

	// Reading.
	in      message
	receive func(fd uintptr) bool // of raw's call, made once
	batch   *batch                // nil while there is nothing: an idle socket holds none
	waited  bool                  // for what is about to be read
	more    bool                  // came with the last batch after its first read
	joining bool                  // UDP_GRO is on, or was refused
	readErr error
}

// message is what goes to the kernel with a system call, kept for the next.
type message struct {
	header  unix.Msghdr
	name    unix.RawSockaddrInet6 // or RawSockaddrInet4, which is shorter
	control [32]byte
	iovec   unix.Iovec
}

type batch struct {
	data      [enoughData + largestRead]byte
	used      int
	datagrams [][]byte
	addresses []M.Socksaddr
}

var batches = sync.Pool{New: func() any { return new(batch) }}

func (b *batch) release() {
	b.used = 0
	clear(b.datagrams)
	b.datagrams, b.addresses = b.datagrams[:0], b.addresses[:0]
	batches.Put(b)
}

// NewSocket returns nil if the system calls are not to be had: those of 386
// and s390x went through another one before Linux 4.3.
func NewSocket(conn *net.UDPConn) *Socket {
	if (runtime.GOARCH == "386" || runtime.GOARCH == "s390x") && !kernelBatches() {
		return nil
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil
	}
	s := &Socket{conn: conn, raw: raw, joining: !kernelBatches()}
	s.receive = s.receiveBatch
	var domain int
	if controlErr := raw.Control(func(fd uintptr) {
		domain, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
	}); controlErr != nil || err != nil {
		return nil
	}
	s.ipv4 = domain == unix.AF_INET
	return s
}

// sharedBuffer is what may wait in a socket that all users of a node share. The
// system's default is good for a hundred datagrams, or one millisecond at
// 1 Gbit/s: less than a goroutine waits for its turn on a busy node.
const sharedBuffer = 4 << 20

// NewSharedSocket is NewSocket for the socket of a node, which gets room for
// what comes from all its users at the same time.
func NewSharedSocket(conn *net.UDPConn) *Socket {
	s := NewSocket(conn)
	if s == nil {
		return nil
	}
	_ = s.raw.Control(func(fd uintptr) {
		// The first needs CAP_NET_ADMIN, the second stays below rmem_max.
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, sharedBuffer) != nil {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, sharedBuffer)
		}
	})
	return s
}

// ReadDatagrams returns the datagrams that have come, in the order they came,
// or waits for one.
func (s *Socket) ReadDatagrams() ([][]byte, []M.Socksaddr, error) {
	s.waited = false
	if err := s.readErr; err != nil {
		s.readErr = nil
		return nil, nil, err
	}
	err := s.raw.Read(s.receive)
	if err == nil && len(s.batch.datagrams) == 0 {
		err, s.readErr = s.readErr, nil
	}
	if err != nil {
		if s.batch != nil {
			s.batch.release()
			s.batch = nil
		}
		return nil, nil, err
	}
	return s.batch.datagrams, s.batch.addresses, nil
}

// receiveBatch returns false to wait for the socket to be readable.
func (s *Socket) receiveBatch(fd uintptr) bool {
	b, more := s.batch, false
	if b == nil {
		b = batches.Get().(*batch)
		s.batch = b
	} else {
		b.used, b.datagrams, b.addresses = 0, b.datagrams[:0], b.addresses[:0]
	}
	for reads := 0; b.used < enoughData && len(b.datagrams) < enoughDatagrams; {
		n, err := s.recvmsg(fd, b.data[b.used:])
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN {
			if len(b.datagrams) > 0 {
				break
			}
			b.release()
			s.batch, s.waited = nil, true
			return false
		}
		if err != nil {
			s.readErr = os.NewSyscallError("recvmsg", err)
			break
		}
		address, size := s.in.source(), s.in.segmentSize()
		data := b.data[b.used : b.used+n : b.used+n]
		b.used += n
		if size <= 0 || size > n {
			size = n
		}
		for {
			b.datagrams, b.addresses = append(b.datagrams, data[:size:size]), append(b.addresses, address)
			if data = data[size:]; len(data) == 0 {
				break
			}
			size = min(size, len(data))
		}
		if reads++; reads > 1 {
			more = true
		} else if s.waited && !s.more {
			// Whoever had to wait has usually got all there is. If not, the
			// next batch begins without a wait, and finds out.
			break
		}
	}
	s.more = more
	if !s.joining && len(b.datagrams) > 1 {
		// The socket gets several at a time: have the kernel hand them over
		// joined. If it does not, they go on coming one by one.
		s.joining = true
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1)
	}
	return true
}

func (s *Socket) recvmsg(fd uintptr, room []byte) (int, error) {
	m := &s.in
	m.iovec.Base = &room[0]
	m.iovec.SetLen(len(room))
	m.header = unix.Msghdr{Name: (*byte)(unsafe.Pointer(&m.name)), Namelen: unix.SizeofSockaddrInet6,
		Iov: &m.iovec, Control: &m.control[0]}
	m.header.SetIovlen(1)
	m.header.SetControllen(len(m.control))
	n, _, errno := unix.Syscall(unix.SYS_RECVMSG, fd, uintptr(unsafe.Pointer(&m.header)), 0)
	m.header.Iov, m.iovec.Base = nil, nil
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

func (m *message) source() M.Socksaddr {
	if m.name.Family == unix.AF_INET {
		name := (*unix.RawSockaddrInet4)(unsafe.Pointer(&m.name))
		return M.Socksaddr{Addr: netip.AddrFrom4(name.Addr), Port: fromNetwork(name.Port)}
	}
	return M.Socksaddr{Addr: netip.AddrFrom16(m.name.Addr).Unmap(), Port: fromNetwork(m.name.Port)}
}

// segmentSize is the size of the datagrams the kernel joined, or 0.
func (m *message) segmentSize() int {
	control := m.control[:m.header.Controllen]
	for len(control) >= unix.SizeofCmsghdr {
		header, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return 0
		}
		if header.Level == unix.IPPROTO_UDP && header.Type == unix.UDP_GRO && len(data) >= 4 {
			return int(binary.NativeEndian.Uint32(data))
		}
		control = rest
	}
	return 0
}

// sender is what goes to the kernel for a run of datagrams, kept for the next:
// of whatever socket, since those at rest need none.
type sender struct {
	message
	run      [][]byte
	segments int // of the run, 0: one datagram
	iovecs   []unix.Iovec
	sent     bool
	err      error
	try      func(fd uintptr) // of a socket's calls, made once
	wait     func(fd uintptr) bool
}

var senders = sync.Pool{New: func() any {
	s := new(sender)
	s.try, s.wait = func(fd uintptr) { s.sent = s.sendRun(fd) }, s.sendRun
	return s
}}

// SendDatagrams sends datagrams, runs of one size to one address with one call
// each. It ends at the first that cannot be sent, and says how many went before
// it.
func (s *Socket) SendDatagrams(datagrams [][]byte, addresses []M.Socksaddr) (sent int, err error) {
	out := senders.Get().(*sender)
	defer senders.Put(out)
	for sent < len(datagrams) {
		run := s.runLength(datagrams[sent:], addresses[sent:])
		if err = out.setDestination(addresses[sent], s.ipv4); err != nil {
			return sent, err
		}
		if err = out.send(s.raw, datagrams[sent:sent+run], run > 1); err != nil && run > 1 {
			if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.EIO) && !errors.Is(err, unix.EMSGSIZE) {
				return sent, err
			}
			// The network card cannot do its part of it (EIO), or the
			// datagrams are too large to leave in one piece (EINVAL). What
			// was not to be sent as one is sent one by one.
			tooLarge := len(datagrams[sent])
			if errors.Is(err, unix.EIO) {
				tooLarge = 1
			}
			s.tooLarge.Store(int32(tooLarge))
			run, err = 1, out.send(s.raw, datagrams[sent:sent+1], false)
		}
		if err != nil {
			return sent, err
		}
		sent += run
	}
	return sent, nil
}

// runLength is how many of datagrams can leave with one call: those of one
// size to one address, of which the last may be shorter.
func (s *Socket) runLength(datagrams [][]byte, addresses []M.Socksaddr) int {
	size := len(datagrams[0])
	if size == 0 || len(datagrams) == 1 || !kernelBatches() {
		return 1
	}
	if tooLarge := int(s.tooLarge.Load()); tooLarge > 0 && size >= tooLarge {
		return 1
	}
	run, total := 1, size
	for run < len(datagrams) && run < mostSegments {
		next := len(datagrams[run])
		if next == 0 || next > size || total+next > largestWrite || addresses[run] != addresses[0] {
			break
		}
		run, total = run+1, total+next
		if next < size {
			break
		}
	}
	return run
}

func (s *sender) send(raw syscall.RawConn, run [][]byte, several bool) error {
	s.run, s.segments = run, 0
	if several {
		s.segments = len(run[0])
	}
	// The kernel takes datagrams from several goroutines at the same time. Go
	// lets one at a time write, which is needed only to wait for room.
	err := raw.Control(s.try)
	if err == nil && !s.sent {
		err = raw.Write(s.wait)
	}
	if err == nil {
		err = s.err
	}
	s.run, s.err = nil, nil
	return err
}

// sendRun returns false if the socket does not take more for now.
func (s *sender) sendRun(fd uintptr) bool {
	m := &s.message
	m.header.Name = (*byte)(unsafe.Pointer(&m.name))
	m.header.Control = nil
	m.header.SetControllen(0)
	iovecs := s.iovecs[:0]
	if s.segments > 0 {
		header := (*unix.Cmsghdr)(unsafe.Pointer(&m.control[0]))
		header.Level, header.Type = unix.IPPROTO_UDP, unix.UDP_SEGMENT
		header.SetLen(unix.CmsgLen(2))
		binary.NativeEndian.PutUint16(m.control[unix.CmsgLen(0):], uint16(s.segments))
		m.header.Control = &m.control[0]
		m.header.SetControllen(unix.CmsgSpace(2))
	}
	for _, datagram := range s.run {
		var iovec unix.Iovec
		if len(datagram) > 0 {
			iovec.Base = &datagram[0]
			iovec.SetLen(len(datagram))
		}
		iovecs = append(iovecs, iovec)
	}
	s.iovecs = iovecs
	m.header.Iov = &iovecs[0]
	m.header.SetIovlen(len(iovecs))
	for {
		_, _, errno := unix.Syscall(unix.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&m.header)), 0)
		if errno == unix.EINTR {
			continue
		}
		clear(iovecs)
		if errno == unix.EAGAIN {
			return false
		}
		if errno != 0 {
			s.err = os.NewSyscallError("sendmsg", errno)
		}
		return true
	}
}

func (m *message) setDestination(address M.Socksaddr, ipv4 bool) error {
	addr := address.Addr
	if !addr.IsValid() {
		return &net.AddrError{Err: "no address", Addr: address.String()}
	}
	if ipv4 {
		if addr = addr.Unmap(); !addr.Is4() {
			return &net.AddrError{Err: "non-IPv4 address", Addr: address.String()}
		}
		name := (*unix.RawSockaddrInet4)(unsafe.Pointer(&m.name))
		*name = unix.RawSockaddrInet4{Family: unix.AF_INET, Port: toNetwork(address.Port), Addr: addr.As4()}
		m.header.Namelen = unix.SizeofSockaddrInet4
		return nil
	}
	m.name = unix.RawSockaddrInet6{Family: unix.AF_INET6, Port: toNetwork(address.Port), Addr: addr.As16()}
	if zone := addr.Zone(); zone != "" {
		if link, err := net.InterfaceByName(zone); err == nil {
			m.name.Scope_id = uint32(link.Index)
		}
	}
	m.header.Namelen = unix.SizeofSockaddrInet6
	return nil
}

func toNetwork(port uint16) (n uint16) {
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&n))[:], port)
	return n
}

func fromNetwork(n uint16) uint16 {
	return binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&n))[:])
}
