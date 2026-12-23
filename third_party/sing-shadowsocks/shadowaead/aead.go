package shadowaead

import (
	"crypto/cipher"
	"encoding/binary"
	"io"
	"sync"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

// https://shadowsocks.org/en/wiki/AEAD-Ciphers.html
const (
	MaxPacketSize          = 16*1024 - 1
	PacketLengthBufferSize = 2
)

const (
	// Overhead
	// crypto/cipher.gcmTagSize
	// golang.org/x/crypto/chacha20poly1305.Overhead
	Overhead = 16

	// chunkOverhead is what sending a chunk adds to it: its length, and a tag
	// for each of the two.
	chunkOverhead = PacketLengthBufferSize + 2*Overhead
)

var ErrBadLength = E.New("chunk is longer than allowed")

// writeAtOnce is how much is sealed and sent in one piece: as much as sing
// copies at a time, which is one chunk of Shadowsocks 2022, or five.
const writeAtOnce = 65535

// largeBuffers are for a full piece, which is over the size sing has pools for.
var largeBuffers = sync.Pool{New: func() any { return new([largeBuffer]byte) }}

const largeBuffer = writeAtOnce + (writeAtOnce/MaxPacketSize+1)*chunkOverhead

func getBuffer(size int) []byte {
	if size <= 1<<16 {
		return buf.Get(size)
	} else if size <= largeBuffer {
		return largeBuffers.Get().(*[largeBuffer]byte)[:size]
	}
	return make([]byte, size)
}

func putBuffer(buffer []byte) {
	if cap(buffer) == largeBuffer {
		largeBuffers.Put((*[largeBuffer]byte)(buffer[:largeBuffer]))
	} else if cap(buffer) <= 1<<16 {
		_ = buf.Put(buffer)
	}
}

// Reader reads the chunks of a connection. It has a buffer only while it is
// left with something that was not read yet: at any moment, most connections
// of a server are waiting for their client.
type Reader struct {
	upstream      io.Reader
	cipher        cipher.AEAD
	maxPacketSize int
	nonce         []byte
	length        [PacketLengthBufferSize + Overhead]byte
	buffer        []byte
	index         int
	cached        int
}

func NewReader(upstream io.Reader, cipher cipher.AEAD, maxPacketSize int) *Reader {
	return &Reader{
		upstream:      upstream,
		cipher:        cipher,
		maxPacketSize: maxPacketSize,
		nonce:         make([]byte, cipher.NonceSize()),
	}
}

func (r *Reader) Upstream() any {
	return r.upstream
}

// open opens what was sealed in one piece, to plain, which may be the same.
func (r *Reader) open(plain, sealed []byte) ([]byte, error) {
	plain, err := r.cipher.Open(plain[:0], r.nonce, sealed, nil)
	if err != nil {
		return nil, err
	}
	increaseNonce(r.nonce)
	return plain, nil
}

func (r *Reader) openLength(sealed []byte) (int, error) {
	plain, err := r.open(r.length[:], sealed)
	if err != nil {
		return 0, err
	}
	length := int(binary.BigEndian.Uint16(plain))
	if length > r.maxPacketSize {
		return 0, ErrBadLength
	}
	return length, nil
}

func (r *Reader) readLength() (int, error) {
	_, err := io.ReadFull(r.upstream, r.length[:])
	if err != nil {
		return 0, err
	}
	return r.openLength(r.length[:])
}

func (r *Reader) readPayload(length int) error {
	buffer := getBuffer(length + Overhead)
	_, err := io.ReadFull(r.upstream, buffer)
	if err == nil {
		_, err = r.open(buffer, buffer)
	}
	if err != nil {
		putBuffer(buffer)
		return err
	}
	r.keep(buffer, length)
	return nil
}

// keep takes over a buffer that begins with something to read.
func (r *Reader) keep(buffer []byte, length int) {
	r.drop(r.cached)
	r.buffer, r.index, r.cached = buffer, 0, length
	r.drop(0)
}

// drop passes over n of the bytes that are left.
func (r *Reader) drop(n int) {
	r.index += n
	r.cached -= n
	if r.cached == 0 && r.buffer != nil {
		putBuffer(r.buffer)
		r.buffer = nil
	}
}

func (r *Reader) readChunk() error {
	length, err := r.readLength()
	if err != nil {
		return err
	}
	return r.readPayload(length)
}

func (r *Reader) WriteTo(writer io.Writer) (n int64, err error) {
	for {
		for r.cached == 0 {
			err = r.readChunk()
			if err == io.EOF {
				return n, nil
			} else if err != nil {
				return n, err
			}
		}
		written, err := writer.Write(r.buffer[r.index : r.index+r.cached])
		n += int64(written)
		if err != nil {
			return n, err
		}
		r.drop(r.cached)
	}
}

func (r *Reader) ReadByte() (byte, error) {
	for r.cached == 0 {
		err := r.readChunk()
		if err != nil {
			return 0, err
		}
	}
	b := r.buffer[r.index]
	r.drop(1)
	return b, nil
}

func (r *Reader) Read(b []byte) (n int, err error) {
	if r.cached == 0 {
		length, err := r.readLength()
		if err != nil {
			return 0, err
		}
		if end := length + Overhead; len(b) >= end {
			_, err = io.ReadFull(r.upstream, b[:end])
			if err != nil {
				return 0, err
			}
			_, err = r.open(b, b[:end])
			if err != nil {
				return 0, err
			}
			return length, nil
		}
		err = r.readPayload(length)
		if err != nil {
			return 0, err
		}
	}
	n = copy(b, r.buffer[r.index:r.index+r.cached])
	r.drop(n)
	return
}

func (r *Reader) Discard(n int) error {
	for r.cached < n {
		n -= r.cached
		r.drop(r.cached)
		err := r.readChunk()
		if err != nil {
			return err
		}
	}
	r.drop(n)
	return nil
}

func (r *Reader) Cached() int {
	return r.cached
}

func (r *Reader) ReadWithLengthChunk(lengthChunk []byte) error {
	length, err := r.openLength(lengthChunk)
	if err != nil {
		return err
	}
	return r.readPayload(length)
}

func (r *Reader) ReadWithLength(length uint16) error {
	return r.readPayload(int(length))
}

func (r *Reader) ReadExternalChunk(chunk []byte) error {
	buffer := getBuffer(len(chunk))
	plain, err := r.open(buffer, chunk)
	if err != nil {
		putBuffer(buffer)
		return err
	}
	r.keep(buffer, len(plain))
	return nil
}

type Writer struct {
	upstream      io.Writer
	cipher        cipher.AEAD
	maxPacketSize int
	access        sync.Mutex // writes leave whole, in the order of their nonces
	nonce         []byte
}

func NewWriter(upstream io.Writer, cipher cipher.AEAD, maxPacketSize int) *Writer {
	return &Writer{
		upstream:      upstream,
		cipher:        cipher,
		nonce:         make([]byte, cipher.NonceSize()),
		maxPacketSize: maxPacketSize,
	}
}

func (w *Writer) Upstream() any {
	return w.upstream
}

// seal appends one sealed piece to out, which has room for it.
func (w *Writer) seal(out, plain []byte) []byte {
	out = w.cipher.Seal(out, w.nonce, plain, nil)
	increaseNonce(w.nonce)
	return out
}

// sealedLen is how long n bytes are in chunks of up to maxPacketSize.
func sealedLen(n int, maxPacketSize int) int {
	return n + (n+maxPacketSize-1)/maxPacketSize*chunkOverhead
}

// sealChunks appends p to out as chunks. There is room for them.
func (w *Writer) sealChunks(out, p []byte) []byte {
	for len(p) > 0 {
		chunk := p
		if len(chunk) > w.maxPacketSize {
			chunk = chunk[:w.maxPacketSize]
		}
		p = p[len(chunk):]
		length := out[len(out) : len(out)+PacketLengthBufferSize]
		binary.BigEndian.PutUint16(length, uint16(len(chunk)))
		out = w.seal(w.seal(out, length), chunk)
	}
	return out
}

func (w *Writer) Write(p []byte) (n int, err error) {
	w.access.Lock()
	defer w.access.Unlock()
	for len(p) > 0 {
		piece := p
		if len(piece) > writeAtOnce {
			piece = piece[:writeAtOnce]
		}
		p = p[len(piece):]
		buffer := getBuffer(sealedLen(len(piece), w.maxPacketSize))
		_, err = w.upstream.Write(w.sealChunks(buffer[:0], piece))
		putBuffer(buffer)
		if err != nil {
			return
		}
		n += len(piece)
	}
	return
}

func (w *Writer) WriteVectorised(buffers []*buf.Buffer) error {
	defer buf.ReleaseMulti(buffers)
	w.access.Lock()
	defer w.access.Unlock()
	buffer := getBuffer(largeBuffer)
	defer putBuffer(buffer)
	out := buffer[:0]
	for _, next := range buffers {
		for p := next.Bytes(); len(p) > 0; {
			piece := p
			if len(piece) > writeAtOnce {
				piece = piece[:writeAtOnce]
			}
			p = p[len(piece):]
			if len(out)+sealedLen(len(piece), w.maxPacketSize) > len(buffer) {
				_, err := w.upstream.Write(out)
				if err != nil {
					return err
				}
				out = buffer[:0]
			}
			out = w.sealChunks(out, piece)
		}
	}
	if len(out) == 0 {
		return nil
	}
	_, err := w.upstream.Write(out)
	return err
}

// WriteChunk puts a chunk that needs no length into buffer, for the ones at
// the start of Shadowsocks 2022.
func (w *Writer) WriteChunk(buffer *buf.Buffer, chunk []byte) {
	buffer.Extend(len(w.seal(buffer.Index(buffer.Len()), chunk)))
}

func increaseNonce(nonce []byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}
