//go:build linux

package shield

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"time"
)

// The kernel's sock_diag interface (linux/inet_diag.h). Asked for listening
// sockets only, it walks the listening table and never the established one:
// /proc/net/tcp lists every connection, megabytes on a busy node, read and
// parsed every scan.
const (
	diagReqLen = 16 + 56 // nlmsghdr + inet_diag_req_v2
	diagMsgLen = 72      // inet_diag_msg
	tcpListen  = 10
	udpUnbound = 7 // TCP_CLOSE: how an unconnected UDP socket reads
)

// diagSockets lists the listening TCP and the unconnected UDP sockets on an
// address the internet can reach, like parseProcNet.
func diagSockets() (tcp, udp []procSocket, err error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.NETLINK_INET_DIAG)
	if err != nil {
		return nil, nil, err
	}
	defer syscall.Close(fd)
	tv := syscall.NsecToTimeval(int64(2 * time.Second))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return nil, nil, err
	}
	buf := make([]byte, 64<<10)
	seq := uint32(0)
	for _, q := range []struct {
		family, proto uint8
		state         int
	}{
		{syscall.AF_INET, syscall.IPPROTO_TCP, tcpListen}, {syscall.AF_INET6, syscall.IPPROTO_TCP, tcpListen},
		{syscall.AF_INET, syscall.IPPROTO_UDP, udpUnbound}, {syscall.AF_INET6, syscall.IPPROTO_UDP, udpUnbound},
	} {
		seq++
		req := make([]byte, diagReqLen)
		binary.NativeEndian.PutUint32(req[0:], diagReqLen)
		binary.NativeEndian.PutUint16(req[4:], 20) // SOCK_DIAG_BY_FAMILY
		binary.NativeEndian.PutUint16(req[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_DUMP)
		binary.NativeEndian.PutUint32(req[8:], seq)
		req[16], req[17] = q.family, q.proto
		binary.NativeEndian.PutUint32(req[20:], 1<<q.state)
		if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
			return nil, nil, err
		}
		for done := false; !done; {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				return nil, nil, err
			}
			socks, last, err := parseDiag(buf[:n], seq, q.proto == syscall.IPPROTO_UDP)
			if err == errDiagRefused && q.family == syscall.AF_INET6 {
				break // a kernel without IPv6 has no IPv6 sockets
			}
			if err != nil {
				return nil, nil, err
			}
			if q.proto == syscall.IPPROTO_UDP {
				udp = append(udp, socks...)
			} else {
				tcp = append(tcp, socks...)
			}
			done = last
		}
	}
	return tcp, udp, nil
}

var errDiagRefused = errors.New("sock_diag refused the request")

// parseDiag reads one datagram of a sock_diag dump; last is true once the
// dump is over.
func parseDiag(data []byte, seq uint32, udp bool) (out []procSocket, last bool, err error) {
	msgs, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil, false, err
	}
	for _, m := range msgs {
		if m.Header.Seq != seq {
			continue
		}
		switch m.Header.Type {
		case syscall.NLMSG_DONE:
			return out, true, nil
		case syscall.NLMSG_ERROR:
			return nil, false, errDiagRefused
		}
		d := m.Data
		if len(d) < diagMsgLen {
			continue
		}
		port := binary.BigEndian.Uint16(d[4:])
		if port == 0 || udp && binary.BigEndian.Uint16(d[6:]) != 0 {
			continue // a connected UDP socket is a client
		}
		var addr netip.Addr
		if d[0] == syscall.AF_INET {
			addr = netip.AddrFrom4([4]byte(d[8:12]))
		} else {
			addr = netip.AddrFrom16([16]byte(d[8:24])).Unmap()
		}
		if !addr.IsUnspecified() && !public(addr) {
			continue // loopback or a private network: never closed anyway
		}
		out = append(out, procSocket{inode: uint64(binary.NativeEndian.Uint32(d[68:])), port: port})
	}
	return out, false, nil
}
