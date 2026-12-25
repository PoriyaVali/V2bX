package xray

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-shadowsocks/shadowaead"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/mux"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
)

// The parts of a mux.cool frame, by Xray's names.
const (
	muxNew, muxKeep, muxEnd = 1, 2, 3
	muxTCP, muxUDP          = 1, 2
)

// muxFrame is a frame with data. One that opens a stream has a network and the
// target; UDP with a global ID is what Xray calls XUDP.
func muxFrame(id uint16, status, network byte, target netip.AddrPort, globalID, data string) []byte {
	meta := binary.BigEndian.AppendUint16(nil, id)
	meta = append(meta, status, 1)
	if network != 0 {
		meta = append(meta, network)
		meta = binary.BigEndian.AppendUint16(meta, target.Port())
		address := target.Addr().As4()
		meta = append(append(meta, 1), address[:]...)
		meta = append(meta, globalID...)
	}
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(meta)))
	frame = append(frame, meta...)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(data)))
	return append(frame, data...)
}

// readMuxFrame reads the next frame of the node.
func readMuxFrame(r io.Reader) (id uint16, status byte, data string, err error) {
	var length [2]byte
	if _, err = io.ReadFull(r, length[:]); err != nil {
		return
	}
	meta := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err = io.ReadFull(r, meta); err != nil {
		return
	}
	id, status = binary.BigEndian.Uint16(meta), meta[2]
	if meta[3]&1 != 0 {
		if _, err = io.ReadFull(r, length[:]); err != nil {
			return
		}
		b := make([]byte, binary.BigEndian.Uint16(length[:]))
		_, err = io.ReadFull(r, b)
		data = string(b)
	}
	return
}

// TestARefusedStreamLeavesTheOthersOfItsConnection opens more streams in one
// mux.cool connection than the user may have connections. That ended the whole
// connection, with every stream the user was entitled to.
func TestARefusedStreamLeavesTheOthersOfItsConnection(t *testing.T) {
	_, _, port := xrayNode(t, 1)
	target := netip.MustParseAddrPort(echoServer(t))
	m, err := shadowaead.New("aes-128-gcm", nil, e2eUUID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn := m.DialEarlyConn(raw, M.ParseSocksaddrHostPort("v1.mux.cool", 9527))
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	replies := bufio.NewReader(conn)
	send := func(frame []byte) {
		t.Helper()
		if _, err := conn.Write(frame); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(id uint16, status byte, data string) {
		t.Helper()
		var got bytes.Buffer
		for {
			gotID, gotStatus, part, err := readMuxFrame(replies)
			if err != nil {
				t.Fatalf("stream %d: the connection ended: %v", id, err)
			}
			got.WriteString(part)
			if gotID == id && gotStatus == status && got.String() == data {
				return
			}
			if gotID != id || gotStatus != status || got.Len() >= len(data) {
				t.Fatalf("got frame %d of stream %d with %q, want %d of stream %d with %q", gotStatus, gotID, part, status, id, data)
			}
		}
	}

	send(muxFrame(1, muxNew, muxTCP, target, "", "one"))
	expect(1, muxKeep, "one")
	send(muxFrame(2, muxNew, muxTCP, target, "", "two"))
	expect(2, muxEnd, "")
	send(muxFrame(3, muxNew, muxUDP, target, "", "three"))
	expect(3, muxEnd, "")
	send(muxFrame(4, muxNew, muxUDP, target, "\x01\x02\x03\x04\x05\x06\x07\x08", "four"))
	expect(4, muxEnd, "")
	send(muxFrame(1, muxKeep, 0, target, "", "still one"))
	expect(1, muxKeep, "still one")
}

// eachWrite keeps the bytes of each write.
type eachWrite []string

func (w *eachWrite) WriteMultiBuffer(mb buf.MultiBuffer) error {
	*w = append(*w, mb.String())
	buf.ReleaseMulti(mb)
	return nil
}

// QUIC sends its packets in bursts. Over mux.cool, as over XUDP, each took a
// TLS record and a system call.
func TestPacketsOfAMuxAreWrittenTogether(t *testing.T) {
	addresses := []xnet.Address{xnet.LocalHostIP, xnet.DomainAddress(strings.Repeat("a", 251) + ".com"), xnet.ParseAddress("2001:db8::1")}
	for _, first := range []bool{true, false} { // the side that opens the stream, and the other
		var packets buf.MultiBuffer
		var want []string
		for i, size := range []int{1200, 1200, 0, 1, 7700, 8192, 1200, 8190, 20000, 1200, 1200} {
			b := buf.NewWithSize(int32(max(size, 1)))
			b.Write(bytes.Repeat([]byte{byte(i)}, size))
			from := xnet.UDPDestination(addresses[i%len(addresses)], xnet.Port(1000+i))
			b.UDP = &from
			packets = append(packets, b)
			if size > 0 {
				want = append(want, from.NetAddr()+" "+b.String())
			}
		}
		var written eachWrite
		writer := mux.NewResponseWriter(7, &written, protocol.TransferTypePacket)
		target := xnet.UDPDestination(xnet.DomainAddress("target.test"), 9)
		if first {
			writer = mux.NewWriter(7, target, &written, protocol.TransferTypePacket, [8]byte{1}, nil)
		}
		if err := writer.WriteMultiBuffer(packets); err != nil {
			t.Fatal(err)
		}
		if len(written) != 1 {
			t.Error(len(written), "writes")
		}
		stream := strings.NewReader(strings.Join(written, ""))
		for i, want := range want {
			var meta mux.FrameMetadata
			if err := meta.Unmarshal(stream, false); err != nil || meta.SessionID != 7 || !meta.Option.Has(mux.OptionData) {
				t.Fatal("packet", i, meta, err)
			}
			from := meta.Target
			if opens := first && i == 0; opens != (meta.SessionStatus == mux.SessionStatusNew) || opens && from != target {
				t.Fatal("packet", i, meta)
			} else if opens {
				from = xnet.UDPDestination(addresses[0], 1000) // which is not said again
			}
			var length [2]byte
			io.ReadFull(stream, length[:])
			content := make([]byte, binary.BigEndian.Uint16(length[:]))
			if _, err := io.ReadFull(stream, content); err != nil {
				t.Fatal(err)
			}
			if got := from.NetAddr() + " " + string(content); got != want {
				t.Fatalf("packet %d: %.300q, not %.300q", i, got, want)
			}
		}
		if stream.Len() > 0 {
			t.Error(stream.Len(), "bytes too many")
		}
	}
}
