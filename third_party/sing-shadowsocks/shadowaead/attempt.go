package shadowaead

import (
	"crypto/aes"
	"crypto/sha1"
	"encoding/binary"

	"github.com/sagernet/sing/common"

	"golang.org/x/crypto/chacha20"
)

// attempt tries keys on what a client sent: a salt, and something sealed with
// the subkey that comes of the user's key and this salt.
type attempt struct {
	sealed []byte
	packet bool   // sealed is a packet, not the start of a connection
	plain  []byte // room for what is in the packet, and that once a key fits

	subkey [32]byte // here, and not where it is used, for that costs an allocation
}

// key is whether a key fits.
func (a *attempt) key(m *Method) bool {
	if len(a.sealed) < m.keySaltLength+PacketLengthBufferSize+Overhead {
		return false
	}
	salt, sealed := a.sealed[:m.keySaltLength], a.sealed[m.keySaltLength:]
	subkey := a.subkey[:m.keySaltLength]
	deriveKey(subkey, m.key, salt)

	// Most wrong keys show in the first bytes already. Those are a small part
	// of the work, the rest is to authenticate them.
	first := m.firstBytes(subkey, sealed)
	if a.packet {
		// The type of an address. Some clients set flags in its upper half.
		if family := first[0] & 0x0F; family != 1 && family != 3 && family != 4 {
			return false
		}
	} else if binary.BigEndian.Uint16(first[:]) > MaxPacketSize {
		return false
	}
	opener, err := m.constructor(subkey)
	if err != nil {
		return false
	}
	nonce := zeroNonce[:opener.NonceSize()]
	if !a.packet {
		_, err = opener.Open(first[:0], nonce, sealed[:PacketLengthBufferSize+Overhead], nil)
		return err == nil
	}
	plain, err := opener.Open(a.plain[:0], nonce, sealed, nil)
	if err != nil {
		return false
	}
	a.plain = plain
	return true
}

var zeroNonce [chacha20.NonceSizeX]byte

// firstBytesGCM decrypts the first two bytes sealed with a nonce of zeros.
func firstBytesGCM(subkey, sealed []byte) (first [PacketLengthBufferSize]byte) {
	block, err := aes.NewCipher(subkey)
	common.Must(err)
	var stream [aes.BlockSize]byte
	stream[aes.BlockSize-1] = 2 // the first block of the key stream is for the tag
	block.Encrypt(stream[:], stream[:])
	for i := range first {
		first[i] = sealed[i] ^ stream[i]
	}
	return
}

func firstBytesChaCha20(nonceSize int) func(subkey, sealed []byte) [PacketLengthBufferSize]byte {
	return func(subkey, sealed []byte) (first [PacketLengthBufferSize]byte) {
		stream, err := chacha20.NewUnauthenticatedCipher(subkey, zeroNonce[:nonceSize])
		common.Must(err)
		stream.SetCounter(1)
		stream.XORKeyStream(first[:], sealed[:len(first)])
		return
	}
}

// deriveKey is HKDF-SHA1 as Shadowsocks has it. It is most of the work of
// trying a key, and golang.org/x/crypto/hkdf makes it several times as much.
func deriveKey(subkey, key, salt []byte) {
	const info = "ss-subkey"
	pseudorandom := hmacSHA1(salt, key)
	var message [sha1.Size + len(info) + 1]byte
	copy(message[sha1.Size:], info)
	from := sha1.Size // the first round has nothing from the one before it
	for round := byte(1); len(subkey) > 0; round++ {
		message[len(message)-1] = round
		output := hmacSHA1(pseudorandom[:], message[from:])
		subkey = subkey[copy(subkey, output[:]):]
		copy(message[:], output[:])
		from = 0
	}
}

var innerPad, outerPad = pad(0x36), pad(0x5c)

func pad(value byte) (block [sha1.BlockSize]byte) {
	for i := range block {
		block[i] = value
	}
	return
}

// hmacSHA1 is for keys and messages of up to 32 bytes.
func hmacSHA1(key, message []byte) [sha1.Size]byte {
	var inner [sha1.BlockSize + 32]byte
	copy(inner[:], innerPad[:])
	var outer [sha1.BlockSize + sha1.Size]byte
	copy(outer[:], outerPad[:])
	for i, b := range key {
		inner[i] ^= b
		outer[i] ^= b
	}
	sum := sha1.Sum(inner[:sha1.BlockSize+copy(inner[sha1.BlockSize:], message)])
	copy(outer[sha1.BlockSize:], sum[:])
	return sha1.Sum(outer[:])
}
