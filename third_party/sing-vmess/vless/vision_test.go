package vless

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
)

var visionUser = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

// 🔴 Regression: a Vision connection survives Go's pointer checks, on by
// default under the race detector. The TLS connection's address was carried
// as a uintptr and turned back into pointers to its input buffers, which the
// checks refuse with a fatal error.
func TestVisionPassesPointerChecks(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	server := tls.Server(a, &tls.Config{})
	vision, err := NewVisionConn(server, server, [16]byte{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if vision.netConn != a || vision.input == nil || vision.rawInput == nil {
		t.Fatalf("Vision did not find the connection under TLS and its buffers: %+v", vision)
	}
}

// records is what a TLS connection is to the one who reads it: a Read brings
// bytes of one record, never of two.
type records struct {
	net.Conn
	left [][]byte
}

func (r *records) Read(p []byte) (int, error) {
	if len(r.left) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.left[0])
	if r.left[0] = r.left[0][n:]; len(r.left[0]) == 0 {
		r.left = r.left[1:]
	}
	return n, nil
}

func (r *records) Write(p []byte) (int, error) { return len(p), nil }

// block is content inside one block of Vision's padding.
func block(command byte, content []byte, padding int) []byte {
	out := binary.BigEndian.AppendUint16([]byte{command}, uint16(len(content)))
	out = binary.BigEndian.AppendUint16(out, uint16(padding))
	out = append(out, content...)
	return append(out, make([]byte, padding)...)
}

// readVision reads everything a client sent in these records, size bytes at a
// time.
func readVision(t *testing.T, size int, sent [][]byte) (got []byte, err error) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	vision, err := NewVisionConn(&records{Conn: a, left: sent}, tls.Server(a, &tls.Config{}), visionUser, logger.NOP())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	p := make([]byte, size)
	for {
		n, err := vision.Read(p)
		got = append(got, p[:n]...)
		if errors.Is(err, io.EOF) {
			return got, nil
		} else if err != nil {
			return got, err
		}
	}
}

// 🔴 Regression: the header of a padded block may be cut in two by the end of a
// read. It was taken as five bytes from wherever it started: of a cut one the
// missing bytes were read from behind the data, so what followed was cut at
// the wrong places, and behind a buffer read full there are none, which ended
// the process and every user's connection with it. Any user could send that.
func TestVisionReadsHeadersCutInTwo(t *testing.T) {
	first, second := make([]byte, 700), make([]byte, 900)
	mrand.New(mrand.NewSource(1)).Read(first)
	mrand.New(mrand.NewSource(2)).Read(second)
	stream := append(append(visionUser[:len(visionUser):len(visionUser)], block(commandPaddingContinue, first, 300)...), block(commandPaddingEnd, second, 120)...)
	want := append(first[:len(first):len(first)], second...)
	header := len(visionUser) + paddingHeaderLen + 700 + 300
	for _, size := range []int{2, 700, 4096, 16 << 10, 32 << 10} {
		for cut := range paddingHeaderLen + 1 {
			got, err := readVision(t, size, [][]byte{stream[:header+cut], stream[header+cut:]})
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%d bytes of the header, reads of %d: got %d bytes that are not the %d sent, %v", cut, size, len(got), len(want), err)
			}
		}
	}
	for _, size := range []int{4096, 8192, 16 << 10, 32 << 10} {
		full := max(8192, min(size, 16<<10)) // what one read takes
		content := make([]byte, full-len(visionUser)-paddingHeaderLen-3)
		stream := append(append(visionUser[:len(visionUser):len(visionUser)], block(commandPaddingContinue, content, 0)...), block(commandPaddingEnd, []byte("the rest"), 10)...)
		got, err := readVision(t, size, [][]byte{stream[:full], stream[full:]})
		if err != nil || !bytes.Equal(got, append(content, "the rest"...)) {
			t.Errorf("header at the end of a read of %d: got %d bytes that are not the %d sent, %v", size, len(got), len(content)+8, err)
		}
	}
}

// A stream comes out of its padding the same however the blocks fall into
// records and however much a reader takes at once.
func TestVisionUnpadsAnyRecords(t *testing.T) {
	for seed := range int64(300) {
		random := mrand.New(mrand.NewSource(seed))
		stream, want := visionUser[:len(visionUser):len(visionUser)], []byte(nil)
		add := func(command byte) {
			content := make([]byte, random.Intn([]int{1, 40, 2000, 30000}[random.Intn(4)]))
			random.Read(content)
			stream = append(stream, block(command, content, random.Intn(1400))...)
			want = append(want, content...)
		}
		for range random.Intn(12) {
			add(commandPaddingContinue)
		}
		if random.Intn(2) == 0 {
			add(commandPaddingContinue)
		} else {
			add(commandPaddingEnd)
			// Whatever follows is sent as it is.
			plain := make([]byte, random.Intn(5000))
			random.Read(plain)
			stream, want = append(stream, plain...), append(want, plain...)
		}
		var sent [][]byte
		for left := stream; len(left) > 0; {
			n := min(len(left), 21+random.Intn([]int{3, 300, 16<<10 - 21}[random.Intn(3)]))
			sent, left = append(sent, left[:n:n]), left[n:]
		}
		size := []int{1, 3, 500, 2047, 2048, 4096, 8192, 16 << 10, 32 << 10}[random.Intn(9)]
		got, err := readVision(t, size, sent)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("seed %d, %d records, reads of %d: got %d bytes that are not the %d sent, %v", seed, len(sent), size, len(got), len(want), err)
		}
	}
}

// held keeps what is written to it until it is let go, so that it arrives in
// one piece.
type held struct {
	net.Conn
	bytes.Buffer
	holding bool
}

func (h *held) Read(p []byte) (int, error) { return h.Conn.Read(p) }

func (h *held) Write(p []byte) (int, error) {
	if h.holding {
		return h.Buffer.Write(p)
	}
	return h.Conn.Write(p)
}

// After the block that announces it, a client's bytes come without TLS. What
// TLS had taken from the socket by then comes first, and the memory it took it
// into is given back.
func TestVisionReadsOnBelowTLS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, size := range []int{100, 4096, 32 << 10} {
		raw, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		accepted, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		server := tls.Server(accepted, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}}})
		wire := &held{Conn: raw}
		client := tls.Client(wire, &tls.Config{InsecureSkipVerify: true})
		vision, err := NewVisionConn(server, server, visionUser, logger.NOP())
		if err != nil {
			t.Fatal(err)
		}
		content, below := make([]byte, 6000), make([]byte, 9000)
		rand.Read(content)
		rand.Read(below)
		sent := make(chan error, 1)
		go func() {
			if err := client.Handshake(); err != nil {
				sent <- err
				return
			}
			wire.holding = true
			client.Write(append(append(visionUser[:len(visionUser):len(visionUser)], block(commandPaddingContinue, content[:5000], 700)...), block(commandPaddingDirect, content[5000:], 900)...))
			wire.Buffer.Write(below[:4000])
			if _, err := raw.Write(wire.Buffer.Bytes()); err != nil {
				sent <- err
				return
			}
			time.Sleep(20 * time.Millisecond)
			_, err := raw.Write(below[4000:])
			raw.Close()
			sent <- err
		}()
		var got []byte
		p := make([]byte, size)
		for {
			n, err := vision.Read(p)
			got = append(got, p[:n]...)
			if err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(err)
			}
		}
		if err := <-sent; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, append(content, below...)) {
			t.Errorf("reads of %d: got %d bytes that are not the %d sent", size, len(got), len(content)+len(below))
		}
		if vision.input != nil || vision.rawInput != nil {
			t.Errorf("reads of %d: TLS keeps its buffers on a connection it no longer reads", size)
		}
		accepted.Close()
	}
}

// Both directions look for the handshake at once and share what they find.
func TestVisionFiltersBothDirectionsAtOnce(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	hello := append([]byte{0x16, 3, 3, 2, 0, 2}, make([]byte, 600)...)
	stream := visionUser[:len(visionUser):len(visionUser)]
	for range 20 {
		stream = append(stream, block(commandPaddingContinue, hello, 100)...)
	}
	var sent [][]byte
	for left := stream; len(left) > 0; left = left[min(700, len(left)):] {
		sent = append(sent, left[:min(700, len(left))])
	}
	vision, err := NewVisionConn(&records{Conn: a, left: sent}, tls.Server(a, &tls.Config{}), visionUser, logger.NOP())
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		var err error
		for range 20 {
			_, writeErr := vision.Write(hello)
			err = errors.Join(err, writeErr)
		}
		written <- err
	}()
	if _, err := io.Copy(io.Discard, struct{ io.Reader }{vision}); err != nil {
		t.Error(err)
	}
	if err := <-written; err != nil {
		t.Error(err)
	}
}

// The memory for a block was somebody's before. What they left in it went to the
// other side as padding.
func TestPaddingIsNotWhatWasInMemory(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	vision, err := NewVisionConn(&records{Conn: a}, tls.Server(a, &tls.Config{}), visionUser, logger.NOP())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		var used []*buf.Buffer
		for size := 64; size <= 2048; size *= 2 {
			for j := 0; j < 4; j++ {
				buffer := buf.NewSize(size)
				buffer.Write(bytes.Repeat([]byte("secret, "), size/8))
				used = append(used, buffer)
			}
		}
		buf.ReleaseMulti(used)
		vision.writeUUID = i%2 == 0
		header := 5
		if vision.writeUUID {
			header += 16
		}
		sent := vision.padding(buf.As([]byte("content")), commandPaddingContinue, i%4 < 2)
		if got := sent.From(header)[:7]; string(got) != "content" {
			t.Fatalf("the block has %q", got)
		}
		if padding := sent.From(header + 7); len(bytes.Trim(padding, "\x00")) != 0 {
			t.Fatalf("the padding is %q", padding)
		}
		sent.Release()
	}
}
