package h2tunnel

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// recorder is a connection that remembers what each write to it brought.
type recorder struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
	before func() error
}

func (r *recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.before != nil {
		if err := r.before(); err != nil {
			return 0, err
		}
	}
	r.writes = append(r.writes, bytes.Clone(p))
	if r.Conn != nil {
		return r.Conn.Write(p)
	}
	return len(p), nil
}

func (r *recorder) take() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	writes := r.writes
	r.writes = nil
	return writes
}

func TestBatchJoinsWhatIsWrittenTogether(t *testing.T) {
	r := &recorder{}
	b := NewBatch(r)
	piece := func(size int, value byte) []byte { return bytes.Repeat([]byte{value}, size) }
	check := func(what string, want ...[]byte) {
		t.Helper()
		got := r.take()
		if len(got) != len(want) {
			t.Fatalf("%s: %d writes instead of %d", what, len(got), len(want))
		}
		for i := range want {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatalf("%s: write %d has %d bytes instead of %d, or others", what, i, len(got[i]), len(want[i]))
			}
		}
	}
	write := func(p []byte) {
		t.Helper()
		if n, err := b.Write(p); n != len(p) || err != nil {
			t.Fatal(n, err)
		}
	}
	write(piece(100, 1))
	check("alone", piece(100, 1))

	b.expect(true)
	write(piece(16000, 1))
	write(piece(300, 2))
	check("while more is to come")
	b.expect(false)
	write(piece(10, 3))
	check("with the last one", append(append(piece(16000, 1), piece(300, 2)...), piece(10, 3)...))

	b.expect(true)
	write(piece(5, 4))
	if err := b.flush(); err != nil {
		t.Fatal(err)
	}
	check("flushed", piece(5, 4))
	if err := b.flush(); err != nil {
		t.Fatal(err)
	}
	check("flushed again")
	write(piece(6, 5))
	check("after that", piece(6, 5))

	// Nothing is lost or overtaken where the buffer ends.
	b.expect(true)
	write(piece(batchSize-10, 6))
	write(piece(11, 7))
	check("what does not fit any more", piece(batchSize-10, 6))
	write(piece(batchSize+1, 8))
	check("what never fits", piece(11, 7), piece(batchSize+1, 8))

	failure := errors.New("broken")
	write(piece(1, 9))
	r.before = func() error { return failure }
	if err := b.flush(); !errors.Is(err, failure) {
		t.Error("flush of a broken connection:", err)
	}
	b.expect(true)
	write(piece(batchSize, 9))
	if _, err := b.Write(piece(1, 9)); !errors.Is(err, failure) {
		t.Error("write that sends what was held, to a broken connection:", err)
	}
}

// A client that takes a while gets no more at a time than before; one that
// keeps up gets more.
func TestBatchFollowsTheClient(t *testing.T) {
	r := &recorder{}
	b := NewBatch(r)
	full := func(count int) {
		for range count {
			if _, err := b.Write(make([]byte, b.burst.Load())); err != nil {
				t.Fatal(err)
			}
		}
	}
	expect := func(what string, want int64) {
		t.Helper()
		if got := b.burst.Load(); got != want {
			t.Fatalf("%s: %d bytes at a time instead of %d", what, got, want)
		}
	}
	expect("at first", MaxData)
	// Writes here take no time, but this process may be kept from running.
	eventually := func(want int64) {
		t.Helper()
		for range 50 {
			if full(quickWrites); b.burst.Load() == want {
				return
			}
		}
		t.Fatalf("a client that keeps up gets %d bytes at a time", b.burst.Load())
	}
	eventually(maxBurst)
	for range 100 {
		_, _ = b.Write([]byte("small ones say nothing"))
	}
	slow := func() error { time.Sleep(slowWrite + time.Millisecond); return nil }
	r.before = slow
	full(1)
	expect("after one that waited", maxBurst/2)
	full(5)
	expect("after several", MaxData)
	// Every other write waits on a link that is busy.
	for i := range 40 {
		if r.before = nil; i%2 == 0 {
			r.before = slow
		}
		full(1)
	}
	expect("on a busy link", MaxData)
	r.before = nil
	eventually(maxBurst)
}

// Streams that wait for each other to write do so in one go.
func TestFramesOfWaitingStreamsLeaveTogether(t *testing.T) {
	t.Run("plain", func(t *testing.T) { framesOfWaitingStreams(t, onItself) })
	t.Run("in records", func(t *testing.T) { framesOfWaitingStreams(t, inRecords) })
}

func framesOfWaitingStreams(t *testing.T, wrap func(net.Conn) net.Conn) {
	streams, done := make(chan *Stream, 4), make(chan struct{})
	defer close(done)
	r := &recorder{}
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		_ = s.Respond(http.StatusOK, nil, false)
		streams <- s
		<-done
	}}, func(c net.Conn) net.Conn { r.Conn = c; return wrap(r) }))
	var open []*Stream
	for id := range uint32(4) {
		c.open(2*id+1, false)
		open = append(open, <-streams)
	}
	r.take()
	reached, proceed := make(chan struct{}), make(chan struct{})
	r.mu.Lock()
	r.before = func() error { r.before = nil; close(reached); <-proceed; return nil }
	r.mu.Unlock()
	var writers sync.WaitGroup
	send := func(s *Stream) {
		writers.Go(func() {
			if _, err := s.Write([]byte("stream " + string(rune('0'+s.id)))); err != nil {
				t.Error(err)
			}
		})
	}
	send(open[0])
	<-reached
	for _, s := range open[1:] {
		send(s)
	}
	for deadline := time.Now().Add(5 * time.Second); open[0].conn.writers.Load() != 3; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the others do not wait")
		}
	}
	close(proceed)
	writers.Wait()
	if writes := r.take(); len(writes) != 2 || len(writes[1]) != 3*len(writes[0]) {
		t.Errorf("four frames left with %d writes", len(writes))
	}
	for range 4 {
		f := c.next("DATA", func(f http2.Frame) bool { _, ok := f.(*http2.DataFrame); return ok }).(*http2.DataFrame)
		if want := "stream " + string(rune('0'+f.StreamID)); string(f.Data()) != want {
			t.Errorf("stream %d received %q", f.StreamID, f.Data())
		}
	}
}

// A large write is several frames and one system call, once the client has
// shown that it keeps up.
func TestLargeWritesAreOneSystemCall(t *testing.T) {
	t.Run("plain", func(t *testing.T) { largeWrite(t, onItself) })
	t.Run("in records", func(t *testing.T) { largeWrite(t, inRecords) })
}

func largeWrite(t *testing.T, wrap func(net.Conn) net.Conn) {
	r := &recorder{}
	left, right := net.Pipe()
	defer left.Close()
	r.Conn = right
	written := make(chan int, 1)
	go func() {
		(&Server{Handle: func(s *Stream) {
			_ = s.Respond(http.StatusOK, nil, false)
			s.conn.batch.burst.Store(maxBurst)
			r.take()
			_, _ = s.WriteParts(make([]byte, 10), make([]byte, 65535))
			written <- len(r.take())
		}}).Serve(wrap(r))
	}()
	go func() { _, _ = io.Copy(io.Discard, left) }()
	_, _ = io.WriteString(left, http2.ClientPreface)
	c := &client{t: t, Conn: left, Framer: http2.NewFramer(left, nil)}
	c.encoder = newEncoder(c)
	c.do(c.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 20}))
	c.do(c.WriteWindowUpdate(0, 1<<20))
	c.open(1, false)
	if count := <-written; count != 1 {
		t.Errorf("64 KB took %d writes", count)
	}
}

// reads is a connection that counts them.
type reads struct {
	net.Conn
	count atomic.Int32
}

func (r *reads) Read(p []byte) (int, error) { r.count.Add(1); return r.Conn.Read(p) }

// A download is answered with thousands of small frames. Without TLS, which
// reads a record at a time, each took two system calls.
func TestSmallFramesAreReadTogether(t *testing.T) {
	var conn *reads
	c := dial(t, serve(t, &Server{Handle: echo}, func(c net.Conn) net.Conn { conn = &reads{Conn: c}; return conn }))
	c.open(1, false)
	if status := c.status(1); status != "200" {
		t.Fatal(status)
	}
	before := conn.count.Load()
	var frames []byte
	for range 50 {
		frames = appendUint32Frame(frames, http2.FrameWindowUpdate, 0, 1)
	}
	frames = append(appendHeader(frames, 4, http2.FrameData, 0, 1), "done"...)
	c.must(c.Conn.Write(frames))
	c.next("DATA", func(f http2.Frame) bool { _, ok := f.(*http2.DataFrame); return ok })
	if count := conn.count.Load() - before; count > 5 {
		t.Errorf("51 frames that arrived together took %d reads", count)
	}
}

// REALITY passes a stranger on to the site it hides behind, over the connection
// below, and ends one direction after the other.
func TestStrangersReachTheCoverSite(t *testing.T) {
	pair := func() (*net.TCPConn, *net.TCPConn) {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		a, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		b, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		return a.(*net.TCPConn), b.(*net.TCPConn)
	}
	for name, wrap := range map[string]func(net.Conn) net.Conn{
		"directly":               func(c net.Conn) net.Conn { return c },
		"behind a load balancer": func(c net.Conn) net.Conn { return proxied{c} },
	} {
		t.Run(name, func(t *testing.T) {
			client, accepted := pair()
			node, site := pair()
			b := NewBatch(wrap(accepted))
			if b.NetConn() == nil {
				t.Error("no connection below")
			}
			go func() {
				_, _ = io.Copy(node, b)
				_ = node.CloseWrite()
			}()
			go func() {
				_, _ = io.Copy(b, node)
				_ = b.CloseWrite()
			}()
			question, answer := bytes.Repeat([]byte("question"), 100000), bytes.Repeat([]byte("answer"), 100000)
			go func() {
				_, _ = client.Write(question)
				_ = client.CloseWrite()
			}()
			if got, err := io.ReadAll(site); err != nil || !bytes.Equal(got, question) {
				t.Errorf("the site was asked %d bytes, %v", len(got), err)
			}
			go func() { // after the client has said its last word
				_, _ = site.Write(answer)
				_ = site.Close()
			}()
			if got, err := io.ReadAll(client); err != nil || !bytes.Equal(got, answer) {
				t.Errorf("the client was told %d bytes, %v", len(got), err)
			}
		})
	}
}

// proxied is a connection whose first bytes said who it is from.
type proxied struct{ net.Conn }

func (p proxied) Raw() net.Conn { return p.Conn }
