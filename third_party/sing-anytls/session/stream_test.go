package session

import (
	"errors"
	"io"
	"net"
	"testing"

	"github.com/sagernet/sing/common/logger"
)

func TestSessionCloseWithConcurrentStreamIO(t *testing.T) {
	for range 16 {
		session := NewServerSession(stalledLink(t), nil, nil, logger.NOP())
		stream := newStream(1, session)
		session.streams[stream.id] = stream

		start := make(chan struct{})
		readErr := make(chan error, 1)
		writeErr := make(chan error, 1)
		go func() {
			<-start
			_, err := stream.Read(make([]byte, 1))
			readErr <- err
		}()
		go func() {
			<-start
			_, err := stream.Write([]byte{1})
			writeErr <- err
		}()
		close(start)
		if err := session.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-readErr; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read after session close: %v", err)
		}
		if err := <-writeErr; !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("write during session close: %v", err)
		}
		if _, err := stream.Write([]byte{1}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("write after session close: %v", err)
		}
	}
}
