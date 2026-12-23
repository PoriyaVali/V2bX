package shadowaead

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"runtime"
	"sync"
	"testing"

	"github.com/sagernet/sing/common/buf"
)

// writes keeps what was written, and in how many pieces.
type writes struct {
	bytes.Buffer
	count int
}

func (w *writes) Write(p []byte) (int, error) {
	w.count++
	return w.Buffer.Write(p)
}

func testPair(t testing.TB, maxPacketSize int) (*Reader, *Writer, *writes) {
	t.Helper()
	m := testMethod(t, "aes-128-gcm", "password")
	seal, err := m.aead(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	open, _ := m.aead(make([]byte, 16))
	wire := new(writes)
	return NewReader(wire, open, maxPacketSize), NewWriter(wire, seal, maxPacketSize), wire
}

func testContent(n int) []byte {
	content := make([]byte, n)
	for i := range content {
		content[i] = byte(i * i >> 7)
	}
	return content
}

func TestWritesArriveWhole(t *testing.T) {
	readers := map[string]func(r *Reader, n int) ([]byte, error){
		"Read": func(r *Reader, n int) ([]byte, error) {
			content := make([]byte, n)
			_, err := io.ReadFull(r, content)
			return content, err
		},
		"Read with room for a chunk": func(r *Reader, n int) (content []byte, err error) {
			room := make([]byte, 65535+Overhead)
			for len(content) < n {
				n, err := r.Read(room)
				if err != nil {
					return nil, err
				}
				content = append(content, room[:n]...)
			}
			return
		},
		"Read a little": func(r *Reader, n int) (content []byte, err error) {
			for room := make([]byte, 7); len(content) < n; {
				n, err := r.Read(room)
				if err != nil {
					return nil, err
				}
				content = append(content, room[:n]...)
			}
			return
		},
		"ReadByte": func(r *Reader, n int) (content []byte, err error) {
			for len(content) < n {
				b, err := r.ReadByte()
				if err != nil {
					return nil, err
				}
				content = append(content, b)
			}
			return
		},
		"WriteTo": func(r *Reader, n int) ([]byte, error) {
			var content bytes.Buffer
			written, err := r.WriteTo(&content)
			if int(written) != content.Len() {
				return nil, fmt.Errorf("%d bytes were said to be %d", content.Len(), written)
			}
			return content.Bytes(), err
		},
	}
	for _, maxPacketSize := range []int{MaxPacketSize, 65535} {
		for name, read := range readers {
			reader, writer, wire := testPair(t, maxPacketSize)
			var content []byte
			write := func(n int) {
				piece := testContent(n)
				content = append(content, piece...)
				if written, err := writer.Write(piece); written != n || err != nil {
					t.Fatalf("wrote %d of %d, %v", written, n, err)
				}
			}
			for _, n := range []int{1, 0, 2, 100, MaxPacketSize - 1, MaxPacketSize, MaxPacketSize + 1, 32768, 65535} {
				wire.count = 0
				write(n)
				if n > 0 && wire.count != 1 {
					t.Errorf("%d bytes left in %d writes", n, wire.count)
				}
			}
			write(200000)
			var buffers []*buf.Buffer
			for _, n := range []int{10, 0, 20000, 1, 65535, 65535, 3, 70000} {
				piece := testContent(n)
				content = append(content, piece...)
				buffers = append(buffers, buf.As(piece))
			}
			if err := writer.WriteVectorised(buffers); err != nil {
				t.Fatal(err)
			}
			got, err := read(reader, len(content))
			if err != nil || !bytes.Equal(got, content) {
				t.Errorf("%s, chunks of %d: %d of %d bytes, %v", name, maxPacketSize, len(got), len(content), err)
			}
			if reader.buffer != nil || reader.Cached() != 0 {
				t.Errorf("%s keeps a buffer with nothing in it", name)
			}
			if _, err := reader.Read(make([]byte, 1)); err != io.EOF {
				t.Errorf("%s: %v at the end", name, err)
			}
		}
	}
}

func TestDiscard(t *testing.T) {
	reader, writer, _ := testPair(t, MaxPacketSize)
	content := testContent(50000)
	writer.Write(content)
	for at := 0; at < len(content); {
		b, err := reader.ReadByte()
		if err != nil || b != content[at] {
			t.Fatal(at, b, err)
		}
		at++
		n := at * 3
		if at+n > len(content) {
			n = len(content) - at
		}
		if err = reader.Discard(n); err != nil {
			t.Fatal(err)
		}
		at += n
	}
	if reader.buffer != nil {
		t.Error("a buffer is left")
	}
	if err := reader.Discard(1); err == nil {
		t.Error("discarded more than there was")
	}
}

// A client says how long a chunk is, and has two bytes to say it with. What is
// allowed is less, and so was the room for it: one chunk too long ended the
// process for everybody.
func TestChunkOverTheLimitEndsTheConnection(t *testing.T) {
	reads := map[string]func(r *Reader) error{
		"Read":                       func(r *Reader) error { _, err := r.Read(make([]byte, 10)); return err },
		"Read with room for a chunk": func(r *Reader) error { _, err := r.Read(make([]byte, 1<<17)); return err },
		"ReadByte":                   func(r *Reader) error { _, err := r.ReadByte(); return err },
		"Discard":                    func(r *Reader) error { return r.Discard(1) },
		"WriteTo":                    func(r *Reader) error { _, err := r.WriteTo(io.Discard); return err },
		"ReadWithLengthChunk": func(r *Reader) error {
			chunk := make([]byte, PacketLengthBufferSize+Overhead)
			io.ReadFull(r.upstream, chunk)
			return r.ReadWithLengthChunk(chunk)
		},
	}
	for _, length := range []int{MaxPacketSize, MaxPacketSize + 1, 40000, 65535} {
		for name, read := range reads {
			reader, writer, wire := testPair(t, MaxPacketSize)
			var sealed [PacketLengthBufferSize]byte
			binary.BigEndian.PutUint16(sealed[:], uint16(length))
			wire.Write(writer.seal(nil, sealed[:]))
			wire.Write(writer.seal(nil, make([]byte, length)))
			err := read(reader)
			if length > MaxPacketSize && err != ErrBadLength {
				t.Errorf("%s: %v for a chunk of %d", name, err, length)
			} else if length == MaxPacketSize && err != nil {
				t.Errorf("%s: %v for a chunk of %d", name, err, length)
			}
		}
	}
}

func TestWritersDoNotMixTheirChunks(t *testing.T) {
	reader, writer, _ := testPair(t, MaxPacketSize)
	var wg sync.WaitGroup
	for i := byte(0); i < 8; i++ {
		wg.Add(1)
		go func(i byte) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				if j%2 == 0 {
					writer.Write(bytes.Repeat([]byte{i}, 40000))
				} else {
					writer.WriteVectorised([]*buf.Buffer{buf.As(bytes.Repeat([]byte{i}, 39999)), buf.As([]byte{i})})
				}
			}
		}(i)
	}
	wg.Wait()
	piece := make([]byte, 40000)
	for i := 0; i < 80; i++ {
		if _, err := io.ReadFull(reader, piece); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(piece, bytes.Repeat(piece[:1], len(piece))) {
			t.Fatal("two writes got mixed up")
		}
	}
}

func TestTransfersAllocateNothing(t *testing.T) {
	for _, maxPacketSize := range []int{MaxPacketSize, 65535} {
		for _, size := range []int{1400, 16384, 32768, 65535} {
			reader, writer, wire := testPair(t, maxPacketSize)
			wire.Grow(1 << 18)
			content, room := testContent(size), make([]byte, 20000)
			transfer := func() {
				if _, err := writer.Write(content); err != nil {
					t.Fatal(err)
				}
				for wire.Len() > 0 || reader.Cached() > 0 {
					if _, err := reader.Read(room); err != nil {
						t.Fatal(err)
					}
				}
			}
			transfer()
			const count = 200
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for i := 0; i < count; i++ {
				transfer()
			}
			runtime.ReadMemStats(&after)
			// The race detector has the pools lose some of what they are given.
			if each := (after.TotalAlloc - before.TotalAlloc) / count; each > uint64(size)*3/2+100 {
				t.Errorf("chunks of %d: %d bytes allocated for every %d", maxPacketSize, each, size)
			}
		}
	}
}

func BenchmarkTransfer(b *testing.B) {
	for _, size := range []int{1400, 32768, 65535} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			reader, writer, wire := testPair(b, MaxPacketSize)
			wire.Grow(1 << 18)
			content, room := testContent(size), make([]byte, 65535)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				writer.Write(content)
				for wire.Len() > 0 || reader.Cached() > 0 {
					reader.Read(room)
				}
			}
		})
	}
}
