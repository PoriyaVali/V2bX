package udpnat

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type handler func(conn *Conn) error

func (h handler) NewPacketConnection(_ context.Context, conn N.PacketConn, _ M.Metadata) error {
	return h(conn.(*Conn))
}

func (h handler) NewError(context.Context, error) {}

type discard struct{}

func (discard) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	buffer.Release()
	return nil
}

var metadata = M.Metadata{Source: M.ParseSocksaddr("192.0.2.1:1000"), Destination: M.ParseSocksaddr("198.51.100.7:443")}

func start(*Conn) (context.Context, N.PacketWriter) { return context.Background(), discard{} }

func datagram(size int) *buf.Buffer {
	buffer := buf.NewSize(size)
	buffer.Extend(size)
	return buffer
}

// What nobody reads is lost at some point, and a session at rest has no memory
// for datagrams.
func TestWhatWaitsIsLimited(t *testing.T) {
	for size, want := range map[int]int{100: mostDatagrams, 1250: mostData / 1250, 60000: mostData / 60000} {
		opened, end := make(chan *Conn, 1), make(chan struct{})
		s := New[int](handler(func(conn *Conn) error {
			opened <- conn
			<-end
			return nil
		}))
		for i := 0; i < 10000; i++ {
			s.NewPacket(1, datagram(size), metadata, start)
		}
		conn := <-opened
		datagrams, destinations, err := conn.ReadDatagrams()
		if err != nil || len(datagrams) != want || len(destinations) != want {
			t.Fatalf("%d datagrams of %d bytes waited, not %d: %v", len(datagrams), size, want, err)
		}
		conn.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
		if _, _, err = conn.ReadDatagrams(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
		if conn.taken != nil || conn.waiting != nil {
			t.Error("the session holds memory while there is nothing to read")
		}
		conn.SetReadDeadline(time.Time{})
		s.NewPacket(1, datagram(7), metadata, start)
		if datagrams, _, err = conn.ReadDatagrams(); err != nil || len(datagrams) != 1 || len(datagrams[0]) != 7 {
			t.Fatal(len(datagrams), err)
		}
		close(end)
	}
}

// Sessions end while datagrams come for them, are read and answered.
func TestSessionsEndAtAnyMoment(t *testing.T) {
	var sessions sync.WaitGroup
	s := New[int](handler(func(conn *Conn) error {
		defer sessions.Done()
		var both sync.WaitGroup
		both.Add(2)
		go func() {
			defer both.Done()
			buffer := buf.NewSize(2000)
			defer buffer.Release()
			for i := 0; ; i++ {
				var err error
				if i%2 == 0 {
					_, _, err = conn.ReadDatagrams()
				} else {
					buffer.Reset()
					_, err = conn.ReadPacket(buffer)
				}
				if err != nil {
					if err != io.ErrClosedPipe {
						t.Error(err)
					}
					return
				}
			}
		}()
		go func() {
			defer both.Done()
			for conn.WriteDatagrams([][]byte{make([]byte, 100)}, []M.Socksaddr{metadata.Destination}) == nil {
				_ = conn.LocalAddr()
			}
		}()
		time.Sleep(time.Millisecond)
		conn.Close()
		both.Wait()
		return net.ErrClosed
	}))
	var senders sync.WaitGroup
	for i := 0; i < 4; i++ {
		senders.Add(1)
		go func(i int) {
			defer senders.Done()
			until := time.Now().Add(300 * time.Millisecond)
			for n := 0; time.Now().Before(until); n++ {
				s.NewPacket(n%3, datagram(1+n%1500), metadata, func(conn *Conn) (context.Context, N.PacketWriter) {
					sessions.Add(1)
					return start(conn)
				})
			}
		}(i)
	}
	senders.Wait()
	sessions.Wait()
	time.Sleep(10 * time.Millisecond)
	s.access.Lock()
	defer s.access.Unlock()
	if len(s.sessions) != 0 {
		t.Errorf("%d sessions are left", len(s.sessions))
	}
}
