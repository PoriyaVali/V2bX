package counter

import (
	"bytes"
	"net"
	"os"
	"testing"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/network"
)

// Does the plain Read/Write path accumulate, or overwrite?
func TestConnCounterAccumulates(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	s := &TrafficStorage{}
	counted := NewConnCounter(c1, s)

	go func() {
		for i := 0; i < 3; i++ {
			c2.Write(make([]byte, 100))
		}
	}()

	buf3 := make([]byte, 100)
	total := 0
	for i := 0; i < 3; i++ {
		n, err := counted.Read(buf3)
		if err != nil {
			t.Fatal(err)
		}
		total += n
	}

	if got := s.UpCounter.Load(); got != int64(total) {
		t.Errorf("after reading %d bytes in 3 calls, UpCounter = %d (want %d)", total, got, total)
	}
}

// The buffer path, for comparison - this one is written with Add.
func TestReadBufferAccumulates(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	s := &TrafficStorage{}
	counted := NewConnCounter(c1, s).(*ConnCounter)

	go func() {
		for i := 0; i < 3; i++ {
			c2.Write(make([]byte, 100))
		}
	}()

	for i := 0; i < 3; i++ {
		b := buf.NewSize(100)
		if err := counted.ReadBuffer(b); err != nil {
			t.Fatal(err)
		}
		b.Release()
	}

	if got := s.UpCounter.Load(); got != 300 {
		t.Errorf("ReadBuffer path: UpCounter = %d (want 300)", got)
	}
}

// hungUp delivers what is written and fails all the same, as a QUIC stream does
// when the client hangs up as soon as it has everything.
type hungUp struct {
	net.Conn
	delivered int
}

func (c *hungUp) Write(b []byte) (int, error) {
	c.delivered = min(len(b), 700)
	return c.delivered, os.ErrDeadlineExceeded
}

// What reached the client is billed, though the write failed: the last one of a
// download often does.
func TestAWriteThatFailsIsCountedForWhatItDelivered(t *testing.T) {
	for _, size := range []int{500, 1000} {
		for name, write := range map[string]func(conn net.Conn, data []byte) error{
			"Write": func(conn net.Conn, data []byte) error {
				_, err := conn.Write(data)
				return err
			},
			"WriteBuffer": func(conn net.Conn, data []byte) error {
				return conn.(network.ExtendedWriter).WriteBuffer(buf.As(data).ToOwned())
			},
			"a copy": func(conn net.Conn, data []byte) error {
				_, err := bufio.Copy(conn, bytes.NewReader(data))
				return err
			},
		} {
			storage, conn := new(TrafficStorage), new(hungUp)
			_ = write(NewConnCounter(conn, storage), make([]byte, size))
			if counted := storage.DownCounter.Load(); counted == 0 || counted != int64(conn.delivered) {
				t.Errorf("%s of %d bytes: %d delivered, %d counted", name, size, conn.delivered, counted)
			}
		}
	}
}
