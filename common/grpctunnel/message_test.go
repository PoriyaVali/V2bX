package grpctunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/sagernet/sing/common/buf"
	"google.golang.org/protobuf/encoding/protowire"
)

// message is a message with the given fields in it.
func message(fields ...[]byte) []byte {
	body := bytes.Join(fields, nil)
	return append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(body))), body...)
}

func data(p string) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), []byte(p))
}

// others are fields that no client sends today.
var others = slices.Concat(
	protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1<<63),
	protowire.AppendVarint(protowire.AppendTag(nil, 2, protowire.VarintType), 0),
	protowire.AppendFixed64(protowire.AppendTag(nil, 1, protowire.Fixed64Type), 7),
	protowire.AppendFixed32(protowire.AppendTag(nil, 1000, protowire.Fixed32Type), 7),
	protowire.AppendString(protowire.AppendTag(nil, protowire.MaxValidNumber, protowire.BytesType), "not data"),
	protowire.AppendString(protowire.AppendTag(nil, 3, protowire.BytesType), ""),
)

// strip reads what was received in pieces of the given sizes, over and over.
func strip(received []byte, sizes ...int) (data []byte, inside bool, err error) {
	var r messageReader
	for i := 0; len(received) > 0; i++ {
		size := min(sizes[i%len(sizes)], len(received))
		b := buf.NewSize(size)
		_, _ = b.Write(received[:size])
		received = received[size:]
		if err = r.strip(b); err == nil {
			data = append(data, b.Bytes()...)
		}
		b.Release()
		if err != nil {
			break
		}
	}
	return data, r.inside(), err
}

func TestMessagesAreReadWhereverTheyAreCut(t *testing.T) {
	long := string(bytes.Repeat([]byte("0123456789"), 40)) // whose length takes two bytes
	received := slices.Concat(
		message(data("one ")), message(), message(data("")), message(data("two "), data("three ")),
		message(others, data("four "), others, others, data(long)), message(others), message(data(" five")),
	)
	want := "one two three four " + long + " five"
	for size := 1; size <= len(received); size++ {
		if got, inside, err := strip(received, size); err != nil || string(got) != want || inside {
			t.Fatalf("in pieces of %d: %q, inside: %v, %v", size, got, inside, err)
		}
	}
	for cut := 1; cut < len(received); cut++ {
		if got, inside, err := strip(received, cut, len(received)); err != nil || string(got) != want || inside {
			t.Fatalf("cut at %d: %q, inside: %v, %v", cut, got, inside, err)
		}
	}
}

func TestWhetherAMessageIsComplete(t *testing.T) {
	received := message(others, data("some"))
	for size := 1; size < len(received); size++ {
		if _, inside, err := strip(received[:size], size); err != nil || !inside {
			t.Errorf("%d of %d bytes: inside: %v, %v", size, len(received), inside, err)
		}
	}
}

func TestMalformedMessages(t *testing.T) {
	compressed := message(data("some"))
	compressed[0] = 1
	tag := func(number protowire.Number, kind protowire.Type) []byte {
		return protowire.AppendTag(nil, number, kind)
	}
	for name, test := range map[string]struct {
		received []byte
		err      error
	}{
		"compressed":                  {compressed, errCompressed},
		"a value beyond the message":  {message(append(tag(1, protowire.BytesType), 5, 'a')), errMalformed},
		"a huge value":                {message(protowire.AppendVarint(tag(1, protowire.BytesType), 1<<63)), errMalformed},
		"eight bytes that are not":    {message(append(tag(1, protowire.Fixed64Type), 1, 2, 3)), errMalformed},
		"four bytes that are not":     {message(append(tag(1, protowire.Fixed32Type), 1, 2, 3)), errMalformed},
		"a tag without a value":       {append(message(tag(1, protowire.BytesType)), 0), errMalformed},
		"a tag beyond the message":    {append(message([]byte{0x80}), 0), errMalformed},
		"a number beyond the message": {append(message(append(tag(1, protowire.VarintType), 0x80)), 0), errMalformed},
		"a number without an end":     {message(append(tag(1, protowire.VarintType), bytes.Repeat([]byte{0x80}, 20)...)), errMalformed},
		"a group":                     {message(tag(1, protowire.StartGroupType)), errMalformed},
		"the end of a group":          {message(tag(1, protowire.EndGroupType)), errMalformed},
		"no such type":                {message([]byte{1<<3 | 7}), errMalformed},
	} {
		for size := 1; size <= len(test.received); size++ {
			if got, _, err := strip(test.received, size); !errors.Is(err, test.err) {
				t.Errorf("%s: %q, %v", name, got, err)
			}
		}
	}
}

func TestAppendMessage(t *testing.T) {
	for _, size := range []int{0, 1, 127, 128, 16383, 16384, maxMessage, 1 << 21} {
		header := appendMessage(nil, size)
		if want := message(data(string(make([]byte, size)))); len(header) > maxHeader || !bytes.Equal(append(header, make([]byte, size)...), want) {
			t.Errorf("%d bytes: % x", size, header)
		}
	}
}

// reference reads messages with the protobuf library.
func reference(received []byte) (all []byte, inside bool, err error) {
	for len(received) > 0 {
		if received[0] != 0 {
			return all, true, errCompressed
		}
		if len(received) < 5 {
			return all, true, nil
		}
		size := uint64(binary.BigEndian.Uint32(received[1:]))
		body := received[5:]
		cut := size > uint64(len(body))
		if !cut {
			body = body[:size]
		}
		received = received[5+len(body):]
		for len(body) > 0 {
			tag, n := protowire.ConsumeVarint(body)
			if n < 0 {
				return all, true, protowire.ParseError(n)
			}
			body = body[n:]
			switch tag & 7 {
			case 0:
				if _, n = protowire.ConsumeVarint(body); n < 0 {
					return all, true, protowire.ParseError(n)
				}
			case 1:
				n = 8
			case 5:
				n = 4
			case 2:
				length, m := protowire.ConsumeVarint(body)
				if m < 0 || length > uint64(len(body)-m) {
					return all, true, errMalformed
				}
				if n = m + int(length); tag == dataTag {
					all = append(all, body[m:n]...)
				}
			default:
				return all, true, errMalformed
			}
			if n > len(body) {
				return all, true, errMalformed
			}
			body = body[n:]
		}
		if cut {
			return all, true, nil
		}
	}
	return all, false, nil
}

func FuzzMessages(f *testing.F) {
	f.Add(slices.Concat(message(data("one")), message(others, data("two"))), uint8(1), uint8(3))
	f.Add(message(data(string(make([]byte, 300)))), uint8(255), uint8(2))
	f.Add([]byte{0, 0, 0, 0, 1, 0x80, 0, 0}, uint8(1), uint8(1))
	f.Fuzz(func(t *testing.T, received []byte, first, second uint8) {
		whole, inside, err := strip(received, max(len(received), 1))
		pieces, insidePieces, errPieces := strip(received, int(first)+1, int(second)+1)
		if !errors.Is(errPieces, err) || !bytes.HasPrefix(pieces, whole) || err == nil && (len(pieces) != len(whole) || inside != insidePieces) {
			t.Fatalf("whole: %q, %v, %v; in pieces: %q, %v, %v", whole, inside, err, pieces, insidePieces, errPieces)
		}
		want, wantInside, wantErr := reference(received)
		if wantErr == nil && !wantInside && (err != nil || inside || !bytes.Equal(whole, want)) {
			t.Fatalf("%q, inside: %v, %v; want %q", whole, inside, err, want)
		}
		if wantErr != nil && err == nil && !inside {
			t.Fatalf("%q was taken in spite of %v", received, wantErr)
		}
	})
}
