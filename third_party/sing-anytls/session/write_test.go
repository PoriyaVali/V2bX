package session

import (
	"bytes"
	"io"
	"net"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/anytls/sing-anytls/padding"
	"github.com/sagernet/sing/common/atomic"
	"github.com/sagernet/sing/common/logger"
)

// pacedLink is the node's end of a connection whose peer reads at most 4 KiB
// every interval: a throttled path, drained at a steady rate. A write on it
// returns once the peer has read all of it.
//
// It is an in-memory pipe, not loopback TCP. With socket buffers small enough
// to make writes wait, the kernel keeps closing the receive window and
// recovers through zero-window probes with growing backoff - stalls of
// seconds, more than these timings can tell apart from a dead peer.
func pacedLink(t *testing.T, interval time.Duration) net.Conn {
	t.Helper()
	node, peer := net.Pipe()
	t.Cleanup(func() { node.Close(); peer.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := peer.Read(buf); err != nil {
				return
			}
			time.Sleep(interval)
		}
	}()
	return node
}

// stalledLink is the node's end of a connection whose peer never reads: a
// client that stopped reading, or a path that died with data in flight.
func stalledLink(t *testing.T) net.Conn {
	t.Helper()
	node, peer := net.Pipe()
	t.Cleanup(func() { node.Close(); peer.Close() })
	return node
}

// 🔴 A control frame behind a data write that can never finish must not wait
// for it forever.
//
// Data writes carry no deadline, so a slow link is never cut. When the peer
// stops reading for good, though, the data writer holds the line until the
// operating system gives up on the connection - possibly never, while the
// peer keeps advertising a zero window - and a FIN behind it, from a stream
// being closed, waited just as long.
func TestControlFrameBehindStalledWriteIsBounded(t *testing.T) {
	var pad atomic.TypedValue[*padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &pad)
	s := NewServerSession(stalledLink(t), nil, &pad, logger.NOP())
	defer s.Close()

	dataErr := make(chan error, 1)
	go func() {
		_, err := s.writeDataFrame(1, make([]byte, 1<<20))
		dataErr <- err
	}()
	time.Sleep(300 * time.Millisecond) // the data writer is stuck holding the line
	ctrlErr := make(chan error, 1)
	go func() {
		_, err := s.writeConnWithin([]byte{cmdFIN, 0, 0, 0, 1, 0, 0}, 500*time.Millisecond)
		ctrlErr <- err
	}()

	select {
	case err := <-ctrlErr:
		if err == nil {
			t.Fatal("a control frame reported success on a connection that stopped draining")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a control frame behind a stalled data write waited without bound")
	}
	select {
	case err := <-dataErr:
		if err == nil {
			t.Fatal("the stalled data write reported success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stalled data write was never released")
	}
	if !s.IsClosed() {
		t.Fatal("the session was left open on a connection that cannot drain")
	}
}

// 🔴 A write that takes longer than a control frame's patience, but keeps
// moving, is a slow link, not a dead one: the session must survive it.
//
// The first bound on a control frame's wait counted only elapsed time, so a
// large write over a weak link that held the connection past it closed the
// session - every stream on it - although data was still leaving.
func TestControlFrameWaitsOutASlowButMovingWrite(t *testing.T) {
	if testing.Short() {
		t.Skip("drains a large write over a deliberately slow link")
	}
	var pad atomic.TypedValue[*padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &pad)
	// 16 KiB/s: 96 KiB takes six seconds, twice the patience below, and each
	// 16 KiB chunk one.
	s := NewServerSession(pacedLink(t, 250*time.Millisecond), nil, &pad, logger.NOP())
	defer s.Close()

	dataErr := make(chan error, 1)
	go func() {
		_, err := s.writeDataFrame(1, make([]byte, 96<<10))
		dataErr <- err
	}()
	time.Sleep(300 * time.Millisecond) // the data writer holds the line
	ctrlErr := make(chan error, 1)
	go func() {
		_, err := s.writeConnWithin([]byte{cmdFIN, 0, 0, 0, 2, 0, 0}, 3*time.Second)
		ctrlErr <- err
	}()

	if err := <-dataErr; err != nil {
		t.Fatalf("a slow but moving data write was cut: %v", err)
	}
	if err := <-ctrlErr; err != nil {
		t.Fatalf("the control frame failed behind a slow but moving write: %v", err)
	}
	if s.IsClosed() {
		t.Fatal("the session was closed although its write kept moving")
	}
}

// 🔴 Padded records count as progress too. A client pads its first packets
// with records sized by the server's scheme, each written on its own, and
// they left without the session noting it: a slow client whose padded packet
// took longer than a control frame's patience looked stalled and lost the
// session.
func TestControlFrameWaitsOutSlowPaddedRecords(t *testing.T) {
	if testing.Short() {
		t.Skip("drains padded records over a deliberately slow link")
	}
	var pad atomic.TypedValue[*padding.PaddingFactory]
	// One padded packet of six 12000-byte records: some 72 KB, four and a half
	// seconds at this rate, over twice the patience below.
	if !padding.UpdatePaddingScheme([]byte("stop=2\n1=12000-12000,12000-12000,12000-12000,12000-12000,12000-12000,12000-12000"), &pad) {
		t.Fatal("padding scheme rejected")
	}
	s := NewClientSession(pacedLink(t, 250*time.Millisecond), &pad, logger.NOP())
	defer s.Close()

	dataErr := make(chan error, 1)
	go func() {
		_, err := s.writeConnWithin(make([]byte, 100), 0)
		dataErr <- err
	}()
	time.Sleep(300 * time.Millisecond) // the padded write holds the line
	ctrlErr := make(chan error, 1)
	go func() {
		_, err := s.writeConnWithin([]byte{cmdFIN, 0, 0, 0, 2, 0, 0}, 2*time.Second)
		ctrlErr <- err
	}()

	if err := <-dataErr; err != nil {
		t.Fatalf("a slow but moving padded write was cut: %v", err)
	}
	if err := <-ctrlErr; err != nil {
		t.Fatalf("the control frame failed behind slow padded records: %v", err)
	}
	if s.IsClosed() {
		t.Fatal("the session was closed although its padded records kept leaving")
	}
}

// 🔴 One padded record larger than a chunk must show progress while it drains,
// not only once it is gone: a scheme may size a record at up to 64 KiB, and on
// a weak link such a record outlasts a control frame's patience by itself.
func TestControlFrameWaitsOutALargePaddedRecord(t *testing.T) {
	if testing.Short() {
		t.Skip("drains a large padded record over a deliberately slow link")
	}
	var pad atomic.TypedValue[*padding.PaddingFactory]
	// One 60000-byte record: three and a half seconds at this rate, well past
	// the patience below, in chunks of a second each.
	if !padding.UpdatePaddingScheme([]byte("stop=2\n1=60000-60000"), &pad) {
		t.Fatal("padding scheme rejected")
	}
	s := NewClientSession(pacedLink(t, 250*time.Millisecond), &pad, logger.NOP())
	defer s.Close()

	dataErr := make(chan error, 1)
	go func() {
		_, err := s.writeConnWithin(make([]byte, 100), 0)
		dataErr <- err
	}()
	time.Sleep(300 * time.Millisecond) // the padded record holds the line
	ctrlErr := make(chan error, 1)
	go func() {
		_, err := s.writeConnWithin([]byte{cmdFIN, 0, 0, 0, 2, 0, 0}, 2*time.Second)
		ctrlErr <- err
	}()

	if err := <-dataErr; err != nil {
		t.Fatalf("a large padded record that kept draining was cut: %v", err)
	}
	if err := <-ctrlErr; err != nil {
		t.Fatalf("the control frame failed behind a large padded record: %v", err)
	}
	if s.IsClosed() {
		t.Fatal("the session was closed although its padded record kept leaving")
	}
}

// 🔴 A control frame queued behind a long data write must neither cut that
// write short nor close the session.
//
// writeControlFrame set a five-second write deadline on the whole connection
// before waiting for the write lock. A data frame still draining over a slow
// link inherited that deadline and failed with a timeout, and the control
// frame, finding its deadline already spent once it got the lock, closed the
// session - every stream on it - over nothing but a slow link.
func TestControlFrameBehindSlowDataWrite(t *testing.T) {
	if testing.Short() {
		t.Skip("drains a frame over a deliberately slow link")
	}
	var pad atomic.TypedValue[*padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &pad)
	// 8 KiB/s, a heavily throttled mobile path.
	s := NewServerSession(pacedLink(t, 500*time.Millisecond), nil, &pad, logger.NOP())
	defer s.Close()

	// One full data frame: about eight seconds at this rate.
	data := make([]byte, 64000)
	dataErr := make(chan error, 1)
	go func() {
		_, err := s.writeDataFrame(1, data)
		dataErr <- err
	}()
	time.Sleep(300 * time.Millisecond) // the data writer holds the line
	ctrlErr := make(chan error, 1)
	go func() {
		_, err := s.writeControlFrame(newFrame(cmdSYNACK, 2))
		ctrlErr <- err
	}()

	if err := <-dataErr; err != nil {
		t.Fatalf("a data write was cut short by a control frame's deadline: %v", err)
	}
	if err := <-ctrlErr; err != nil {
		t.Fatalf("the control frame failed behind a slow data write: %v", err)
	}
	if s.IsClosed() {
		t.Fatal("the session was closed over a slow link")
	}
}

// 🔴 A write larger than one frame must arrive as well-formed frames. It was
// sent as a single frame whose 16-bit length had wrapped, and the client lost
// the session parsing the rest as headers.
func TestLargeWriteIsSplitIntoFrames(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	var pad atomic.TypedValue[*padding.PaddingFactory]
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &pad)
	s := NewServerSession(server, nil, &pad, logger.NOP())

	data := make([]byte, 200_000)
	for i := range data {
		data[i] = byte(i)
	}
	go func() { _, _ = s.writeDataFrame(7, data) }()

	var got []byte
	var hdr rawHeader
	for len(got) < len(data) {
		if _, err := io.ReadFull(client, hdr[:]); err != nil {
			t.Fatalf("after %d bytes: %v", len(got), err)
		}
		if hdr.Cmd() != cmdPSH || hdr.StreamID() != 7 {
			t.Fatalf("after %d bytes: frame cmd %d sid %d, want PSH on 7", len(got), hdr.Cmd(), hdr.StreamID())
		}
		chunk := make([]byte, hdr.Length())
		if _, err := io.ReadFull(client, chunk); err != nil {
			t.Fatal(err)
		}
		got = append(got, chunk...)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("the stream's bytes changed in transit")
	}
}

// takingLink takes every write at once and keeps the sizes of them.
type takingLink struct {
	net.Conn
	writes []int
}

func (l *takingLink) Write(b []byte) (int, error) {
	l.writes = append(l.writes, len(b))
	return len(b), nil
}

// 🔴 Regression: a download costs no memory of its own. sing copies it in
// pieces of 65535 bytes, and one with its header was put together in a new
// buffer of 65542 bytes, over the largest size that is pooled, so a node
// allocated and cleared 1.1 GB for every GB it sent.
//
// What leaves is unchanged: full chunks of 16 KiB, the header in the first of
// them, so the records on the wire look as they did.
func TestDownloadsAllocateNothing(t *testing.T) {
	const pieces = 200
	link := &takingLink{writes: make([]int, 0, 8*pieces)}
	s := NewServerSession(link, nil, nil, logger.NOP())
	data := make([]byte, maxFrameDataLen)
	if n, err := s.writeDataFrame(3, data); n != len(data) || err != nil {
		t.Fatalf("%d bytes written, %v", n, err)
	}
	if want := []int{writeChunk, writeChunk, writeChunk, writeChunk, headerOverHeadSize - 1}; !slices.Equal(link.writes, want) {
		t.Errorf("a piece left in writes of %v bytes, want %v", link.writes, want)
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range pieces {
		if _, err := s.writeDataFrame(3, data); err != nil {
			t.Fatal(err)
		}
	}
	runtime.ReadMemStats(&after)
	if each := (after.TotalAlloc - before.TotalAlloc) / pieces; each > writeChunk/2 {
		t.Errorf("%d bytes allocated for every %d sent", each, len(data))
	}
}
