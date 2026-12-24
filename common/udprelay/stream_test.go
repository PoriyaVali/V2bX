package udprelay

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

var (
	withAddresses = &Framing{IPv4: 1, IPv6: 4, Name: 3, End: "\r\n"}
	onePeer       = &Framing{Peer: M.Socksaddr{Addr: netip.MustParseAddr("192.0.2.1"), Port: 443}}
)

// pipe is a stream that gives its data in pieces and records what is written.
type pipe struct {
	net.Conn
	pieces  [][]byte
	end     error
	reads   int
	written [][]byte
	front   int
	t       testing.TB
}

func (p *pipe) Read(b []byte) (int, error) {
	p.reads++
	if len(b) == 0 {
		p.t.Error("a read without room")
	}
	for len(p.pieces) > 0 && len(p.pieces[0]) == 0 {
		p.pieces = p.pieces[1:]
	}
	if len(p.pieces) == 0 {
		return 0, p.end
	}
	n := copy(b, p.pieces[0])
	p.pieces[0] = p.pieces[0][n:]
	return n, nil
}

func (p *pipe) Write(b []byte) (int, error) {
	p.written = append(p.written, bytes.Clone(b))
	return len(b), nil
}

func (p *pipe) FrontHeadroom() int { return p.front }

type item struct {
	data    []byte
	address M.Socksaddr
}

func someDatagrams(r *rand.Rand, framing *Framing, count, most int) (items []item) {
	for range count {
		data := make([]byte, r.IntN(most))
		for i := range data {
			data[i] = byte(r.Uint32())
		}
		address := framing.Peer
		if !address.IsValid() {
			switch r.IntN(3) {
			case 0:
				address.Addr = netip.AddrFrom4([4]byte{byte(r.Uint32()), 2, 3, 4})
			case 1:
				address.Addr = netip.AddrFrom16([16]byte{0x20, 1, byte(r.Uint32()), 15: 1})
			default:
				address.Fqdn = strings.Repeat("a", 1+r.IntN(200)) + ".example"
			}
			address.Port = uint16(r.Uint32())
		}
		items = append(items, item{data, address})
	}
	return
}

func readAll(t *testing.T, reader Reader) (items []item, reads int, err error) {
	for {
		datagrams, addresses, err := reader.ReadDatagrams()
		if err != nil {
			return items, reads, err
		}
		if len(datagrams) == 0 || len(datagrams) != len(addresses) {
			t.Fatal(len(datagrams), "datagrams,", len(addresses), "addresses")
		}
		reads++
		for i := range datagrams {
			items = append(items, item{bytes.Clone(datagrams[i]), addresses[i]})
		}
	}
}

func sameItems(t *testing.T, got, want []item) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d datagrams, not %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].data, want[i].data) || got[i].address != want[i].address {
			t.Fatalf("datagram %d: %d bytes of %v, not %d of %v", i, len(got[i].data), got[i].address, len(want[i].data), want[i].address)
		}
	}
}

// What one end writes the other reads, however the stream is cut.
func TestDatagramsInAStream(t *testing.T) {
	for name, framing := range map[string]*Framing{"addresses": withAddresses, "one peer": onePeer} {
		t.Run(name, func(t *testing.T) {
			r := rand.New(rand.NewPCG(1, 2))
			for _, most := range []int{2, 60, 1400, 20000, 65536} {
				want := someDatagrams(r, framing, 60, most)
				want = append(want, item{[]byte{}, want[0].address}, item{make([]byte, 65535), want[1].address})
				out := &pipe{t: t}
				writer := newStreamWriter(out, framing)
				for from := 0; from < len(want); {
					until := min(len(want), from+1+r.IntN(20))
					var data [][]byte
					var addresses []M.Socksaddr
					for _, w := range want[from:until] {
						data, addresses = append(data, w.data), append(addresses, w.address)
					}
					if err := writer.WriteDatagrams(data, addresses); err != nil {
						t.Fatal(err)
					}
					from = until
				}
				stream := bytes.Join(out.written, nil)
				for _, piece := range []int{1, 7, 129, 1500, 16384, len(stream)} {
					if piece == 1 && len(stream) > 100000 {
						continue
					}
					in := &pipe{t: t, end: io.EOF}
					for rest := stream; len(rest) > 0; {
						n := min(piece, len(rest))
						in.pieces, rest = append(in.pieces, rest[:n]), rest[n:]
					}
					got, _, err := readAll(t, &streamReader{conn: in, framing: framing})
					if err != io.EOF {
						t.Fatal(err)
					}
					sameItems(t, got, want)
				}
			}
		})
	}
}

// The bytes are the protocol's.
func TestStreamHeaders(t *testing.T) {
	v4 := M.Socksaddr{Addr: netip.MustParseAddr("192.0.2.1"), Port: 8080}
	v6 := M.Socksaddr{Addr: netip.MustParseAddr("2001:db8::1"), Port: 53}
	mapped := M.Socksaddr{Addr: netip.MustParseAddr("::ffff:192.0.2.1"), Port: 8080}
	name := M.Socksaddr{Fqdn: "a.example", Port: 443}
	out := &pipe{t: t}
	if err := newStreamWriter(out, withAddresses).WriteDatagrams([][]byte{[]byte("one"), []byte("two"), nil, []byte("four")},
		[]M.Socksaddr{v4, v6, name, mapped}); err != nil {
		t.Fatal(err)
	}
	want := "\x01\xc0\x00\x02\x01\x1f\x90\x00\x03\r\none" +
		"\x04\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x35\x00\x03\r\ntwo" +
		"\x03\x09a.example\x01\xbb\x00\x00\r\n" +
		"\x01\xc0\x00\x02\x01\x1f\x90\x00\x04\r\nfour"
	if len(out.written) != 1 || string(out.written[0]) != want {
		t.Errorf("%q, not %q", out.written, want)
	}
	out = &pipe{t: t}
	if err := newStreamWriter(out, onePeer).WriteDatagrams([][]byte{[]byte("one"), {}}, []M.Socksaddr{v4, v6}); err != nil {
		t.Fatal(err)
	}
	if want := "\x00\x03one\x00\x00"; len(out.written) != 1 || string(out.written[0]) != want {
		t.Errorf("%q, not %q", out.written, want)
	}
}

func TestStreamsThatEndOrLie(t *testing.T) {
	whole := "\x01\xc0\x00\x02\x01\x1f\x90\x00\x03\r\none"
	for stream, want := range map[string]error{
		"":                 io.EOF,
		whole:              io.EOF,
		whole + "\x01":     io.ErrUnexpectedEOF,
		whole[:5]:          io.ErrUnexpectedEOF,
		whole[:12]:         io.ErrUnexpectedEOF,
		"\x03":             io.ErrUnexpectedEOF,
		"\x09" + whole[1:]: nil,
	} {
		in := &pipe{t: t, pieces: [][]byte{[]byte(stream)}, end: io.EOF}
		got, _, err := readAll(t, &streamReader{conn: in, framing: withAddresses})
		if want != nil && err != want || want == nil && !strings.Contains(err.Error(), "unknown kind of address: 9") {
			t.Errorf("%q: %v", stream, err)
		}
		if whole := strings.HasPrefix(stream, whole); whole != (len(got) == 1) {
			t.Errorf("%q: %d datagrams", stream, len(got))
		}
	}
}

// A session that carries little waits without a buffer of its own, one that is
// busy reads its datagram in one piece, and gives the buffer back.
func TestAQuietStreamHoldsNoBuffer(t *testing.T) {
	address := M.Socksaddr{Addr: netip.MustParseAddr("192.0.2.1"), Port: 443}
	frame := func(size int) []byte {
		return append(withAddresses.appendHeader(nil, address, size), make([]byte, size)...)
	}
	in := &pipe{t: t, end: errors.New("nothing")}
	r := &streamReader{conn: in, framing: withAddresses}
	for i, step := range []struct {
		size, reads, held int
	}{
		{40, 1, 0}, {110, 1, 0}, {1252, 2, 2 << 10}, {1252, 1, 2 << 10}, {1252, 1, 2 << 10}, {40, 1, 2 << 10}, {40, 1, 0},
		{9000, 2, 16 << 10}, {9000, 1, 16 << 10}, {40, 1, 16 << 10}, {40, 1, 0},
	} {
		in.pieces, in.reads = [][]byte{frame(step.size)}, 0
		datagrams, _, err := r.ReadDatagrams()
		if err != nil || len(datagrams) != 1 || len(datagrams[0]) != step.size {
			t.Fatal(i, datagrams, err)
		}
		if in.reads != step.reads || cap(r.buffer) != step.held {
			t.Errorf("step %d, %d bytes: %d reads, holds %d", i, step.size, in.reads, cap(r.buffer))
		}
	}
	if _, _, err := r.ReadDatagrams(); err != in.end || r.buffer != nil {
		t.Error(err, cap(r.buffer))
	}
}

// Several datagrams leave with one write, up to two TLS records of them, and
// with the room the stream wants in front.
func TestStreamWritesAreFull(t *testing.T) {
	address := M.Socksaddr{Addr: netip.MustParseAddr("192.0.2.1"), Port: 443}
	var datagrams [][]byte
	var addresses []M.Socksaddr
	for i := range 60 {
		datagrams, addresses = append(datagrams, datagram2(i, 1252)), append(addresses, address)
	}
	datagrams, addresses = append(datagrams, make([]byte, 60000)), append(addresses, address)
	out := &headroomPipe{pipe: pipe{t: t, front: 77}}
	if err := newStreamWriter(out, withAddresses).WriteDatagrams(datagrams, addresses); err != nil {
		t.Fatal(err)
	}
	if len(out.written) != 4 {
		t.Error(len(out.written), "writes")
	}
	for i, write := range out.written[:len(out.written)-1] {
		if len(write) > streamWrite {
			t.Errorf("write %d has %d bytes", i, len(write))
		}
	}
	in := &pipe{t: t, pieces: out.written, end: io.EOF}
	got, _, _ := readAll(t, &streamReader{conn: in, framing: withAddresses})
	var want []item
	for i := range datagrams {
		want = append(want, item{datagrams[i], addresses[i]})
	}
	sameItems(t, got, want)
}

func datagram2(i, size int) []byte { return bytes.Repeat([]byte{byte(i)}, size) }

type headroomPipe struct{ pipe }

func (p *headroomPipe) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	if buffer.Start() < p.front {
		p.t.Error("no room in front:", buffer.Start())
	}
	_, err := p.Write(buffer.Bytes())
	return err
}

func FuzzStreamReader(f *testing.F) {
	f.Add([]byte("\x01\xc0\x00\x02\x01\x1f\x90\x00\x03\r\none\x03\x01a\x01\xbb\x00\x00\r\n"), uint8(3))
	f.Add([]byte("\x04\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x35\x00\x03\r\ntwo"), uint8(200))
	f.Fuzz(func(t *testing.T, stream []byte, piece uint8) {
		for _, framing := range []*Framing{withAddresses, onePeer} {
			in := &pipe{t: t, end: io.EOF}
			for rest := stream; len(rest) > 0; {
				n := min(int(piece)+1, len(rest))
				in.pieces, rest = append(in.pieces, rest[:n]), rest[n:]
			}
			got, _, err := readAll(t, &streamReader{conn: in, framing: framing})
			if err == nil {
				t.Fatal("no end")
			}
			// Put together again they are the stream, but for what is behind
			// the lengths and what is written in another way than it was read.
			var size int
			for _, i := range got {
				header, address, length, err := framing.parse(stream[size:])
				if err != nil || address != i.address || !bytes.Equal(stream[size+header:size+header+length], i.data) {
					t.Fatalf("%v of %d bytes, not %v of %d, %v", i.address, len(i.data), address, length, err)
				}
				size += header + length
			}
		}
	})
}
