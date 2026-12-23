package protocol

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/buf"
)

// The memory for an answer was somebody's before. What they left in it went to
// the client as padding.
func TestResponsePaddingIsNotWhatWasInMemory(t *testing.T) {
	for i := 0; i < 100; i++ {
		var used []*buf.Buffer
		for size := 128; size <= 2048; size *= 2 {
			for j := 0; j < 4; j++ {
				buffer := buf.NewSize(size)
				buffer.WriteString(strings.Repeat("secret, ", size/8))
				used = append(used, buffer)
			}
		}
		buf.ReleaseMulti(used)
		response := WriteTCPResponse(true, "connected", []byte("payload"))
		// The status, the message and its length, the padding and its length.
		padding := bytes.TrimSuffix(response.From(1+1+9+2), []byte("payload"))
		if len(padding) < tcpResponsePadding.Min || len(bytes.Trim(padding, paddingChars)) != 0 {
			t.Fatalf("the padding is %q", padding)
		}
		ok, message, err := ReadTCPResponse(response)
		if !ok || message != "connected" || err != nil || response.Len() != 7 {
			t.Fatalf("%v, %q, %v, with %d bytes after it", ok, message, err, response.Len())
		}
		response.Release()
	}
}
