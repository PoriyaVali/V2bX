package vmess

import (
	"crypto/rand"
	"encoding/binary"

	"github.com/metacubex/sing/common"
	"github.com/metacubex/sing/common/buf"
	N "github.com/metacubex/sing/common/network"

	"golang.org/x/crypto/sha3"
)

const (
	// The most that stands around one chunk: its length, sealed, and behind the
	// data the cipher's tag and the padding.
	maxChunkOverhead = 2 + CipherOverhead + CipherOverhead + MaxPaddingSize
	// What a buffer of the pool holds.
	maxBatchSize = 65535
	// What a stream reserves behind its data: with it, all chunks of a buffer of
	// maxBatchSize fit into another.
	streamRearHeadroom = (maxBatchSize/WriteChunkSize + 1) * maxChunkOverhead
)

// chunkHeader is what puts a chunk's length in front of it.
type chunkHeader interface {
	N.ExtendedWriter
	// appendHeader appends the header of a chunk of dataLen bytes to b and tells
	// how many bytes of padding belong behind the chunk.
	appendHeader(b []byte, dataLen int) ([]byte, int)
}

// batchWriter seals what it is given in chunks of up to WriteChunkSize, and
// writes the chunks of a larger piece together. A download is copied in pieces
// of 64 KB: chunk by chunk, each was five writes to the connection below, and
// so five system calls, WebSocket frames or gRPC messages.
type batchWriter struct {
	*AEADWriter
	header   chunkHeader
	upstream N.ExtendedWriter
}

func newBatchWriter(header chunkHeader, upstream N.ExtendedWriter, seal *AEADWriter) *batchWriter {
	return &batchWriter{AEADWriter: seal, header: header, upstream: upstream}
}

func (w *batchWriter) WriteBuffer(buffer *buf.Buffer) error {
	if buffer.Len() <= WriteChunkSize {
		return w.AEADWriter.WriteBuffer(buffer)
	}
	defer buffer.Release()
	return common.Error(w.Write(buffer.Bytes()))
}

func (w *batchWriter) Write(p []byte) (n int, err error) {
	if len(p) <= WriteChunkSize {
		return w.AEADWriter.Write(p)
	}
	front, rear := N.CalculateFrontHeadroom(w.upstream), N.CalculateRearHeadroom(w.upstream)
	for len(p) > 0 {
		// In equal parts, if it takes more than one.
		parts := (sealedSize(len(p)) + maxBatchSize - front - rear - 1) / (maxBatchSize - front - rear)
		part := p[:(len(p)+parts-1)/parts]
		batch := buf.NewSize(min(front+sealedSize(len(part))+rear, maxBatchSize))
		batch.Resize(front, 0)
		batch.Extend(len(w.appendChunks(batch.FreeBytes()[:0], part)))
		if err = w.upstream.WriteBuffer(batch); err != nil {
			return n, err
		}
		n += len(part)
		p = p[len(part):]
	}
	return n, nil
}

// sealedSize is the most that n bytes can take in chunks.
func sealedSize(n int) int {
	return n + (n+WriteChunkSize-1)/WriteChunkSize*maxChunkOverhead
}

func (w *batchWriter) appendChunks(b, p []byte) []byte {
	for len(p) > 0 {
		chunk := p[:min(len(p), WriteChunkSize)]
		p = p[len(chunk):]
		var padding int
		b, padding = w.header.appendHeader(b, len(chunk)+CipherOverhead)
		binary.BigEndian.PutUint16(w.nonce, w.nonceCount)
		w.nonceCount++
		b = w.cipher.Seal(b, w.nonce, chunk, nil)
		if padding > 0 {
			b = b[:len(b)+padding]
			common.Must1(rand.Read(b[len(b)-padding:]))
		}
	}
	return b
}

func (w *StreamChunkWriter) appendHeader(b []byte, dataLen int) ([]byte, int) {
	length, padding := uint16(dataLen), 0
	if w.globalPadding != nil {
		padding = int(nextHash(w.globalPadding, b) % MaxPaddingSize)
		length += uint16(padding)
	}
	if w.chunkMasking != nil {
		length ^= nextHash(w.chunkMasking, b)
	}
	return binary.BigEndian.AppendUint16(b, length), padding
}

func (w *AEADChunkWriter) appendHeader(b []byte, dataLen int) ([]byte, int) {
	length, padding := uint16(dataLen-CipherOverhead), 0
	if w.globalPadding != nil {
		padding = int(nextHash(w.globalPadding, b) % MaxPaddingSize)
		length += uint16(padding)
	}
	at := len(b)
	b = binary.BigEndian.AppendUint16(b, length)
	binary.BigEndian.PutUint16(w.nonce, w.nonceCount)
	w.nonceCount++
	return w.cipher.Seal(b[:at], w.nonce, b[at:], nil), padding
}

// nextHash reads the next number into the space behind b.
func nextHash(hash sha3.ShakeHash, b []byte) uint16 {
	b = b[len(b) : len(b)+2]
	common.Must1(hash.Read(b))
	return binary.BigEndian.Uint16(b)
}
