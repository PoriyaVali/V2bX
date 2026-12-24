package grpctunnel

import (
	"encoding/binary"
	"errors"

	"github.com/sagernet/sing/common/buf"
)

const dataTag = 1<<3 | 2 // field 1, whose value has a length

// appendMessage appends what comes before size bytes of data in a message.
func appendMessage(b []byte, size int) []byte {
	b = append(b, 0, 0, 0, 0, 0, dataTag)
	b = binary.AppendUvarint(b, uint64(size))
	binary.BigEndian.PutUint32(b[1:], uint32(len(b)-5+size))
	return b
}

// messageReader finds the data in messages, wherever they were cut.
type messageReader struct {
	at    place
	left  uint64 // of the message, after what is counted by field
	field uint64 // of the value that is being read
	data  bool   // which is data

	value uint64 // of a number that is being read
	count uint   // of its bytes, or of its bits
}

type place int

const (
	atMessage place = iota // whether it is compressed
	atLength               // of the message
	atTag
	atNumber // a value of no interest
	atSize   // of the value
	atValue
)

var (
	errCompressed = errors.New("gRPC tunnel: compressed message")
	errMalformed  = errors.New("gRPC tunnel: malformed message")
)

// inside tells whether a message has begun and is not complete.
func (r *messageReader) inside() bool { return r.at != atMessage }

// strip leaves only data in b.
func (r *messageReader) strip(b *buf.Buffer) error {
	p := b.Bytes()
	begin, end := 0, 0 // of the data so far
	for i := 0; i < len(p); {
		if r.at == atValue {
			n := int(min(r.field, uint64(len(p)-i)))
			if r.data {
				if begin == end {
					begin, end = i, i+n
				} else {
					end += copy(p[end:], p[i:i+n])
				}
			}
			i += n
			if r.field -= uint64(n); r.field == 0 {
				r.next()
			}
			continue
		}
		if err := r.header(p[i]); err != nil {
			return err
		}
		i++
	}
	b.Advance(begin)
	b.Truncate(end - begin)
	return nil
}

// header takes a byte that is not of a value.
func (r *messageReader) header(c byte) error {
	switch r.at {
	case atMessage:
		if c != 0 {
			return errCompressed
		}
		r.at, r.value, r.count = atLength, 0, 0
		return nil
	case atLength:
		r.value = r.value<<8 | uint64(c)
		if r.count++; r.count == 4 {
			r.left = r.value
			r.next()
		}
		return nil
	}
	// A varint, 7 bits at a time.
	if r.left == 0 || r.count > 63 {
		return errMalformed
	}
	r.left--
	r.value |= uint64(c&0x7f) << r.count
	if r.count += 7; c&0x80 != 0 {
		return nil
	}
	value := r.value
	switch r.at {
	case atTag:
		r.data = value == dataTag
		r.value, r.count = 0, 0
		switch value & 7 {
		case 0:
			r.at = atNumber
		case 1:
			return r.begin(8)
		case 2:
			r.at = atSize
		case 5:
			return r.begin(4)
		default:
			return errMalformed
		}
	case atNumber:
		r.next()
	case atSize:
		return r.begin(value)
	}
	return nil
}

// begin starts a value of size bytes.
func (r *messageReader) begin(size uint64) error {
	if size > r.left {
		return errMalformed
	}
	r.left -= size
	r.at, r.field = atValue, size
	if size == 0 {
		r.next()
	}
	return nil
}

// next goes on after a value, or after the length of a message.
func (r *messageReader) next() {
	r.at, r.value, r.count = atTag, 0, 0
	if r.left == 0 {
		r.at = atMessage
	}
}
