package vmess

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"testing"
	"time"

	"github.com/metacubex/sing/common/buf"
	"github.com/metacubex/sing/common/bufio"
)

// wire is a connection that wants room around what it is given.
type wire struct {
	bytes.Buffer
	t           *testing.T
	front, rear int
	writes      int
	err         error
}

func (w *wire) FrontHeadroom() int { return w.front }
func (w *wire) RearHeadroom() int  { return w.rear }
func (w *wire) WriteBuffer(b *buf.Buffer) error {
	defer b.Release()
	if b.Start() < w.front || b.FreeLen() < w.rear {
		w.t.Errorf("%d bytes free in front and %d behind, want %d and %d", b.Start(), b.FreeLen(), w.front, w.rear)
	}
	_, err := w.Write(b.Bytes())
	return err
}

func (w *wire) Write(p []byte) (int, error) {
	w.writes++
	if w.err != nil {
		return 0, w.err
	}
	return w.Buffer.Write(p)
}

func bodyOptions(t *testing.T, test func(t *testing.T, security, option byte)) {
	for security, name := range map[byte]string{SecurityTypeAes128Gcm: "AES", SecurityTypeChacha20Poly1305: "ChaCha20", SecurityTypeNone: "none", SecurityTypeLegacy: "legacy"} {
		for option := byte(RequestOptionChunkStream); option < 32; option += 2 {
			if option&RequestOptionConnectionReuse != 0 {
				continue
			}
			t.Run(fmt.Sprintf("%s, options %#x", name, option), func(t *testing.T) { test(t, security, option) })
		}
	}
}

// What is written in pieces of any size is what the other side reads.
func TestChunksOfAnySize(t *testing.T) {
	key, nonce := make([]byte, 16), make([]byte, 16)
	bodyOptions(t, func(t *testing.T, security, option byte) {
		w := &wire{t: t, front: 14, rear: 21}
		writer := bufio.NewExtendedWriter(CreateWriter(w, nil, key, nonce, key, nonce, security, option))
		reader := bufio.NewChunkReader(CreateReader(&w.Buffer, nil, key, nonce, key, nonce, security, option), ReadChunkSize)
		random := rand.New(rand.NewSource(1))
		sizes := []int{1, WriteChunkSize - 1, WriteChunkSize, WriteChunkSize + 1, 2 * WriteChunkSize, 32768, 65535 - MaxFrontHeadroom - streamRearHeadroom, 65535, 65536, 200000}
		for range 12 {
			sizes = append(sizes, 1+random.Intn(70000))
		}
		for i, size := range sizes {
			if security == SecurityTypeNone && size > ReadChunkSize-MaxPaddingSize {
				continue // has no chunks of its own
			}
			data := make([]byte, size)
			random.Read(data)
			sent := bytes.Clone(data)
			if i%2 == 0 {
				if n, err := writer.Write(sent); err != nil || n != size {
					t.Fatalf("wrote %d of %d bytes: %v", n, size, err)
				}
			} else {
				b := buf.NewSize(MaxFrontHeadroom + w.front + size + streamRearHeadroom + w.rear)
				b.Resize(MaxFrontHeadroom+w.front, 0)
				_, _ = b.Write(sent)
				if err := writer.WriteBuffer(b); err != nil {
					t.Fatal(err)
				}
			}
			got := make([]byte, size)
			if _, err := io.ReadFull(reader, got); err != nil {
				t.Fatalf("%d bytes: %v", size, err)
			}
			if !bytes.Equal(got, data) {
				t.Fatalf("%d bytes arrived changed", size)
			}
			if w.Len() != 0 {
				t.Fatalf("%d bytes left over after %d", w.Len(), size)
			}
		}
	})
}

// A buffer of a download leaves in one write, whatever goes around its chunks.
func TestADownloadIsNotWrittenChunkByChunk(t *testing.T) {
	key, nonce := make([]byte, 16), make([]byte, 16)
	for _, security := range []byte{SecurityTypeAes128Gcm, SecurityTypeChacha20Poly1305} {
		for _, option := range []byte{RequestOptionChunkStream, RequestOptionChunkStream | RequestOptionChunkMasking | RequestOptionGlobalPadding,
			RequestOptionChunkStream | RequestOptionGlobalPadding | RequestOptionAuthenticatedLength} {
			w := &wire{t: t, front: 14, rear: 21}
			writer := CreateWriter(w, nil, key, nonce, key, nonce, security, option)
			size := 65535 - w.front - w.rear - MaxFrontHeadroom - new(serverConn).RearHeadroom()
			if size < 64000 {
				t.Errorf("only %d bytes of a download are read at a time", size)
			}
			const times = 50 // the padding is random
			for range times {
				if n, err := writer.Write(make([]byte, size)); n != size || err != nil {
					t.Fatal(n, err)
				}
			}
			if w.writes != times {
				t.Errorf("security %d, options %#x: %d writes for %d buffers", security, option, w.writes, times)
			}
			w.writes = 0
			if n, err := writer.Write(make([]byte, 100000)); n != 100000 || err != nil || w.writes != 2 {
				t.Errorf("security %d, options %#x: wrote %d of 100000 bytes in %d writes: %v", security, option, n, w.writes, err)
			}
		}
	}
}

// A connection that broke says so to everybody who writes to it: whoever came
// second waited for a lock that the first had kept.
func TestABrokenConnectionIsBrokenForAll(t *testing.T) {
	key, nonce := make([]byte, 16), make([]byte, 16)
	broken := errors.New("broken")
	bodyOptions(t, func(t *testing.T, security, option byte) {
		writer := CreateWriter(&wire{t: t, err: broken}, nil, key, nonce, key, nonce, security, option)
		done := make(chan error)
		go func() {
			for _, size := range []int{100, 100, 40000, 40000} {
				_, err := writer.Write(make([]byte, size))
				done <- err
			}
		}()
		for range 4 {
			select {
			case err := <-done:
				if !errors.Is(err, broken) {
					t.Fatal("wrote to a broken connection:", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("a write hangs")
			}
		}
	})
}
