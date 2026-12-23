package vless

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"math/big"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// tlsRegistry finds the TLS connection Vision reads under. The pointer is
// carried as a pointer: as a uintptr it was turned back into the addresses of
// the connection's input buffers, which Go's pointer checks refuse, so any
// Vision connection under the race detector ended the process.
var tlsRegistry []func(conn net.Conn) (loaded bool, netConn net.Conn, reflectType reflect.Type, reflectPointer unsafe.Pointer)

func init() {
	tlsRegistry = append(tlsRegistry, func(conn net.Conn) (loaded bool, netConn net.Conn, reflectType reflect.Type, reflectPointer unsafe.Pointer) {
		tlsConn, loaded := common.Cast[*tls.Conn](conn)
		if !loaded {
			return
		}
		return true, tlsConn.NetConn(), reflect.TypeOf(tlsConn).Elem(), unsafe.Pointer(tlsConn)
	})
}

const (
	xrayChunkSize = 8192
	// Reads with less room than this go through a chunk of their own while
	// there is padding to take out: a protocol read field by field would
	// otherwise show filterTLS pieces too small to recognise anything in.
	minInPlaceRead = 2048
	// command, content length, padding length
	paddingHeaderLen = 5
)

type VisionConn struct {
	net.Conn
	chunk       *buf.Buffer // content read ahead for a reader with little room
	writer      N.VectorisedWriter
	writeAccess sync.Mutex
	input       *bytes.Reader
	rawInput    *bytes.Buffer
	netConn     net.Conn
	logger      logger.Logger

	userUUID [16]byte

	// What filterTLS has learned from both directions, which run at the same
	// time.
	filterAccess           sync.Mutex
	numberOfPacketToFilter atomic.Int32
	isTLS                  bool
	isTLS12orAbove         bool
	remainingServerHello   int32
	cipher                 uint16
	enableXTLS             bool

	isPadding   bool
	directWrite bool
	writeUUID   bool

	// Where unPadding is in the padded blocks. The header is kept as far as it
	// has arrived: reads end where they like, in the middle of one too.
	firstRead        bool
	inBlocks         bool
	header           [paddingHeaderLen]byte
	headerLen        int
	remainingContent int
	remainingPadding int
	directRead       bool
}

func NewVisionConn(conn net.Conn, tlsConn net.Conn, userUUID [16]byte, logger logger.Logger) (*VisionConn, error) {
	var (
		loaded         bool
		reflectType    reflect.Type
		reflectPointer unsafe.Pointer
		netConn        net.Conn
	)
	for _, tlsCreator := range tlsRegistry {
		loaded, netConn, reflectType, reflectPointer = tlsCreator(tlsConn)
		if loaded {
			break
		}
	}
	if !loaded {
		return nil, E.New("vision: not a valid supported TLS connection: ", reflect.TypeOf(tlsConn))
	}
	input, hasInput := reflectType.FieldByName("input")
	rawInput, hasRawInput := reflectType.FieldByName("rawInput")
	if !hasInput || !hasRawInput {
		// Without them the offsets are 0 and Vision would read the start of
		// the connection's struct as its buffers.
		return nil, E.New("vision: TLS connection ", reflectType, " has no input buffers")
	}
	c := &VisionConn{
		Conn:     conn,
		writer:   bufio.NewVectorisedWriter(conn),
		input:    (*bytes.Reader)(unsafe.Add(reflectPointer, input.Offset)),
		rawInput: (*bytes.Buffer)(unsafe.Add(reflectPointer, rawInput.Offset)),
		netConn:  netConn,
		logger:   logger,

		userUUID:             userUUID,
		remainingServerHello: -1,
		isPadding:            true,
		writeUUID:            true,
		firstRead:            true,
	}
	c.numberOfPacketToFilter.Store(8)
	return c, nil
}

func (c *VisionConn) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if c.chunk != nil {
			if !c.chunk.IsEmpty() {
				return c.chunk.Read(p)
			}
			c.chunk.Release()
			c.chunk = nil
		}
		if c.directRead {
			return c.readDirect(p)
		}
		if !c.firstRead && !c.inBlocks && c.numberOfPacketToFilter.Load() <= 0 {
			return c.Conn.Read(p)
		}
		into := p
		if len(p) < minInPlaceRead {
			c.chunk = buf.NewSize(xrayChunkSize)
			into = c.chunk.FreeBytes()
		}
		n, err = c.Conn.Read(into)
		if n > 0 {
			var unpadErr error
			if n, unpadErr = c.unPadding(into[:n]); unpadErr != nil {
				return 0, unpadErr
			}
			c.filterTLS(into[:n])
		}
		if c.chunk != nil && n > 0 {
			// An error that came with these bytes is there for the next read
			// as well.
			c.chunk.Truncate(n)
			continue
		}
		if n > 0 || err != nil {
			return n, err
		}
	}
}

// readDirect reads the connection under TLS, after what TLS had already taken
// from it: the bytes it has opened, then those it has not looked at.
func (c *VisionConn) readDirect(p []byte) (n int, err error) {
	if c.input != nil {
		if c.input.Len() > 0 {
			return c.input.Read(p)
		}
		*c.input = bytes.Reader{}
		c.input = nil
	}
	if c.rawInput != nil {
		if c.rawInput.Len() > 0 {
			return c.rawInput.Read(p)
		}
		// TLS reads nothing more on this connection. The buffer it keeps for
		// its largest record would stay for as long as the connection does.
		*c.rawInput = bytes.Buffer{}
		c.rawInput = nil
	}
	return c.netConn.Read(p)
}

func (c *VisionConn) Write(p []byte) (n int, err error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	c.filterTLS(p)
	if c.isPadding {
		isTLS, isTLS12orAbove, enableXTLS := c.filtered()
		inputLen := len(p)
		buffers := reshapeBuffer(p)
		var specIndex int
		for i, buffer := range buffers {
			if isTLS && buffer.Len() > 6 && bytes.Equal(tlsApplicationDataStart, buffer.To(3)) {
				var command byte = commandPaddingEnd
				if enableXTLS {
					c.directWrite = true
					specIndex = i
					command = commandPaddingDirect
				}
				c.isPadding = false
				buffers[i] = c.padding(buffer, command, isTLS)
				break
			} else if !isTLS12orAbove && c.numberOfPacketToFilter.Load() <= 1 {
				c.isPadding = false
				buffers[i] = c.padding(buffer, commandPaddingEnd, isTLS)
				break
			}
			buffers[i] = c.padding(buffer, commandPaddingContinue, isTLS)
		}
		if c.directWrite {
			encryptedBuffer := buffers[:specIndex+1]
			err = c.writer.WriteVectorised(encryptedBuffer)
			if err != nil {
				return
			}
			buffers = buffers[specIndex+1:]
			c.writer = bufio.NewVectorisedWriter(c.netConn)
			if len(buffers) > 0 {
				c.logger.Trace("XtlsWrite writeV ", specIndex, " ", buf.LenMulti(encryptedBuffer), " ", len(buffers))
				time.Sleep(5 * time.Millisecond) // wtf
			}
		}
		if len(buffers) > 0 {
			err = c.writer.WriteVectorised(buffers)
		}
		if err == nil {
			n = inputLen
		}
		return
	}
	if c.directWrite {
		return c.netConn.Write(p)
	} else {
		return c.Conn.Write(p)
	}
}

// filterTLS looks for a TLS handshake in the first packets of either direction.
func (c *VisionConn) filterTLS(buffer []byte) {
	if len(buffer) == 0 || c.numberOfPacketToFilter.Load() <= 0 {
		return
	}
	c.filterAccess.Lock()
	defer c.filterAccess.Unlock()
	if c.numberOfPacketToFilter.Load() <= 0 {
		return
	}
	c.numberOfPacketToFilter.Add(-1)
	if len(buffer) > 6 {
		if buffer[0] == 22 && buffer[1] == 3 && buffer[2] == 3 {
			c.isTLS = true
			if buffer[5] == 2 {
				c.isTLS12orAbove = true
				c.remainingServerHello = (int32(buffer[3])<<8 | int32(buffer[4])) + 5
				if len(buffer) >= 79 && c.remainingServerHello >= 79 {
					// The length of the session ID is whatever the site says.
					if suite := 44 + int(buffer[43]); suite+2 <= len(buffer) {
						c.cipher = binary.BigEndian.Uint16(buffer[suite:])
					}
				} else {
					c.logger.Trace("XtlsFilterTls short server hello, tls 1.2 or older? ", len(buffer), " ", c.remainingServerHello)
				}
			}
		} else if bytes.Equal(tlsClientHandShakeStart, buffer[:2]) && buffer[5] == 1 {
			c.isTLS = true
			c.logger.Trace("XtlsFilterTls found tls client hello! ", len(buffer))
		}
	}
	if c.remainingServerHello > 0 {
		end := int(c.remainingServerHello)
		if end > len(buffer) {
			end = len(buffer)
		}
		c.remainingServerHello -= int32(end)
		if bytes.Contains(buffer[:end], tls13SupportedVersions) {
			cipher, ok := tls13CipherSuiteDic[c.cipher]
			if ok && cipher != "TLS_AES_128_CCM_8_SHA256" {
				c.enableXTLS = true
			}
			c.logger.Trace("XtlsFilterTls found tls 1.3! ", len(buffer), " ", c.cipher, " ", c.enableXTLS)
			c.numberOfPacketToFilter.Store(0)
			return
		} else if c.remainingServerHello == 0 {
			c.logger.Trace("XtlsFilterTls found tls 1.2! ", len(buffer))
			c.numberOfPacketToFilter.Store(0)
			return
		}
	}
	if c.numberOfPacketToFilter.Load() == 0 {
		c.logger.Trace("XtlsFilterTls stop filtering ", len(buffer))
	}
}

// filtered is what filterTLS has found so far.
func (c *VisionConn) filtered() (isTLS, isTLS12orAbove, enableXTLS bool) {
	c.filterAccess.Lock()
	defer c.filterAccess.Unlock()
	return c.isTLS, c.isTLS12orAbove, c.enableXTLS
}

func (c *VisionConn) padding(buffer *buf.Buffer, command byte, isTLS bool) *buf.Buffer {
	contentLen := 0
	paddingLen := 0
	if buffer != nil {
		contentLen = buffer.Len()
	}
	if contentLen < 900 && isTLS {
		l, _ := rand.Int(rand.Reader, big.NewInt(500))
		paddingLen = int(l.Int64()) + 900 - contentLen
	} else {
		l, _ := rand.Int(rand.Reader, big.NewInt(256))
		paddingLen = int(l.Int64())
	}
	var bufferLen int
	if c.writeUUID {
		bufferLen += 16
	}
	bufferLen += 5
	if buffer != nil {
		bufferLen += buffer.Len()
	}
	bufferLen += paddingLen
	newBuffer := buf.NewSize(bufferLen)
	if c.writeUUID {
		common.Must1(newBuffer.Write(c.userUUID[:]))
		c.writeUUID = false
	}
	common.Must1(newBuffer.Write([]byte{command, byte(contentLen >> 8), byte(contentLen), byte(paddingLen >> 8), byte(paddingLen)}))
	if buffer != nil {
		common.Must1(newBuffer.Write(buffer.Bytes()))
		buffer.Release()
	}
	// What was in this memory before is not for the other side.
	common.Must(newBuffer.WriteZeroN(paddingLen))
	c.logger.Trace("XtlsPadding ", contentLen, " ", paddingLen, " ", command)
	return newBuffer
}

// unPadding takes the padding out of data, in place, and returns how much
// content is left at its front.
func (c *VisionConn) unPadding(data []byte) (n int, err error) {
	c.firstRead = false
	rest := data
	if !c.inBlocks {
		if len(data) < len(c.userUUID)+paddingHeaderLen || !bytes.Equal(c.userUUID[:], data[:len(c.userUUID)]) {
			return len(data), nil
		}
		c.inBlocks = true
		c.headerLen = 0
		rest = data[len(c.userUUID):]
	}
	content := data[:0]
	for len(rest) > 0 {
		if c.headerLen < paddingHeaderLen {
			taken := copy(c.header[c.headerLen:], rest)
			c.headerLen += taken
			rest = rest[taken:]
			if c.headerLen < paddingHeaderLen {
				break
			}
			if c.header[0] > commandPaddingDirect {
				return 0, E.New("unknown command ", c.header[0])
			}
			c.remainingContent = int(binary.BigEndian.Uint16(c.header[1:]))
			c.remainingPadding = int(binary.BigEndian.Uint16(c.header[3:]))
			c.logger.Trace("Xtls Unpadding new block ", c.remainingContent, " padding ", c.remainingPadding, " ", c.header[0])
		} else if c.remainingContent > 0 {
			taken := min(c.remainingContent, len(rest))
			content = append(content, rest[:taken]...)
			c.remainingContent -= taken
			rest = rest[taken:]
		} else {
			taken := min(c.remainingPadding, len(rest))
			c.remainingPadding -= taken
			rest = rest[taken:]
		}
		if c.remainingContent > 0 || c.remainingPadding > 0 {
			continue
		}
		if c.header[0] == commandPaddingContinue {
			c.headerLen = 0
			continue
		}
		c.inBlocks = false
		c.directRead = c.header[0] == commandPaddingDirect
		if c.directRead {
			c.logger.Trace("XtlsRead readV")
		}
		content = append(content, rest...)
		break
	}
	return len(content), nil
}

func (c *VisionConn) NeedAdditionalReadDeadline() bool {
	return true
}

func (c *VisionConn) Upstream() any {
	return c.Conn
}
