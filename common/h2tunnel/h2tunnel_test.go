package h2tunnel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// serve runs s on a loopback address until the test ends, and checks that it
// leaves no handler behind. Its connections are what wrap makes of them.
func serve(t testing.TB, s *Server, wrap ...func(net.Conn) net.Conn) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var connections sync.WaitGroup
	var mu sync.Mutex
	var open []net.Conn
	connections.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			open = append(open, c)
			mu.Unlock()
			for _, wrap := range wrap {
				c = wrap(c)
			}
			connections.Go(func() { s.Serve(c) })
		}
	})
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		for _, c := range open {
			_ = c.Close()
		}
		mu.Unlock()
		done := make(chan struct{})
		go func() { connections.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("a connection is still being served after it was closed")
		}
	})
	return l.Addr().String()
}

// inRecords is a connection that is served as one with TLS is; onItself is not.
func inRecords(c net.Conn) net.Conn { return NewBatch(c) }
func onItself(c net.Conn) net.Conn  { return c }

// transport is Go's own HTTP/2 client, without TLS.
func transport(t testing.TB, address string) *http2.Transport {
	tr := &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}}
	t.Cleanup(tr.CloseIdleConnections)
	return tr
}

// client speaks HTTP/2 frame by frame.
type client struct {
	t testing.TB
	net.Conn
	*http2.Framer
	block   bytes.Buffer
	encoder *hpack.Encoder
}

func dial(t testing.TB, address string) *client {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	c := &client{t: t, Conn: conn, Framer: http2.NewFramer(conn, conn)}
	c.encoder = newEncoder(c)
	c.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	c.must(io.WriteString(conn, http2.ClientPreface))
	c.do(c.WriteSettings())
	return c
}

func newEncoder(c *client) *hpack.Encoder { return hpack.NewEncoder(&c.block) }

func (c *client) must(_ int, err error) { c.t.Helper(); c.do(err) }
func (c *client) do(err error) {
	c.t.Helper()
	if err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) open(id uint32, end bool, fields ...string) {
	c.t.Helper()
	c.do(c.request(id, end, fields...))
}

func (c *client) request(id uint32, end bool, fields ...string) error {
	c.block.Reset()
	if len(fields) == 0 {
		fields = []string{":method", "CONNECT", ":authority", "example.com:443"}
	}
	for i := 0; i < len(fields); i += 2 {
		_ = c.encoder.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]})
	}
	return c.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: c.block.Bytes(), EndHeaders: true, EndStream: end})
}

// next returns the first frame that want accepts, or fails.
func (c *client) next(what string, want func(http2.Frame) bool) http2.Frame {
	c.t.Helper()
	for {
		f, err := c.ReadFrame()
		if err != nil {
			c.t.Fatalf("waiting for %s: %v", what, err)
		}
		if want(f) {
			return f
		}
	}
}

func (c *client) reset(id uint32) http2.ErrCode {
	c.t.Helper()
	return c.next("RST_STREAM", func(f http2.Frame) bool {
		r, ok := f.(*http2.RSTStreamFrame)
		return ok && r.StreamID == id
	}).(*http2.RSTStreamFrame).ErrCode
}

func (c *client) status(id uint32) string {
	c.t.Helper()
	return c.next("an answer", func(f http2.Frame) bool {
		h, ok := f.(*http2.MetaHeadersFrame)
		return ok && h.StreamID == id
	}).(*http2.MetaHeadersFrame).PseudoValue("status")
}

func (c *client) goAway() http2.ErrCode {
	c.t.Helper()
	return c.next("GOAWAY", func(f http2.Frame) bool { _, ok := f.(*http2.GoAwayFrame); return ok }).(*http2.GoAwayFrame).ErrCode
}

// windows is how much a client may send, on the connection (0) and on streams.
type windows struct {
	sync.Mutex
	changed sync.Cond
	left    map[uint32]int64
	largest map[uint32]int64
	start   int64 // of a new stream, as the server says
	known   int64 // and as it knows that we know, see follow
	unheard int   // settings that were not acknowledged
	streams int   // that are allowed
	frame   int
	reset   map[uint32]http2.ErrCode
	ended   bool
}

func (c *client) windows() *windows {
	w := &windows{left: map[uint32]int64{0: 65535}, largest: map[uint32]int64{}, start: 65535, known: 65535, reset: map[uint32]http2.ErrCode{}}
	w.changed.L = w
	go func() {
		for {
			f, err := c.ReadFrame()
			w.Lock()
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if f.IsAck() {
					break
				}
				w.unheard++
				if v, ok := f.Value(http2.SettingInitialWindowSize); ok {
					w.start = int64(v)
				}
				if v, ok := f.Value(http2.SettingMaxConcurrentStreams); ok {
					w.streams = int(v)
				}
				if v, ok := f.Value(http2.SettingMaxFrameSize); ok {
					w.frame = int(v)
				}
			case *http2.RSTStreamFrame:
				w.reset[f.StreamID] = f.ErrCode
			case *http2.WindowUpdateFrame:
				w.left[f.StreamID] += int64(f.Increment)
				w.largest[f.StreamID] = max(w.largest[f.StreamID], w.left[f.StreamID])
			}
			w.ended = err != nil
			w.changed.Broadcast()
			w.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return w
}

// take waits until size more bytes may be sent on a stream, for so long.
func (w *windows) take(id uint32, size int64, patience time.Duration) bool {
	expired := false
	timer := time.AfterFunc(patience, func() {
		w.Lock()
		expired = true
		w.changed.Broadcast()
		w.Unlock()
	})
	defer timer.Stop()
	w.Lock()
	defer w.Unlock()
	for !w.ended && !expired && min(w.left[0], w.left[id]) < size {
		w.changed.Wait()
	}
	if w.ended || min(w.left[0], w.left[id]) < size {
		return false
	}
	w.left[0] -= size
	if id != 0 {
		w.left[id] -= size
	}
	return true
}

func echo(s *Stream) {
	if s.Respond(http.StatusOK, nil, false) != nil {
		return
	}
	if _, err := io.Copy(struct{ io.Writer }{s}, struct{ io.Reader }{s}); err == nil {
		_ = s.CloseWrite()
	}
}

func TestTunnelsCarryEverythingBothWays(t *testing.T) {
	secure := httptest.NewTLSServer(nil)
	secure.Close()
	config := &tls.Config{Certificates: secure.TLS.Certificates, NextProtos: []string{"h2"}}
	for name, wrap := range map[string]func(net.Conn) net.Conn{
		"plain":           onItself,
		"in records only": inRecords,
		"TLS":             func(c net.Conn) net.Conn { return tls.Server(NewBatch(c), config) },
	} {
		t.Run(name, func(t *testing.T) {
			tr := transport(t, serve(t, &Server{Handle: echo}, wrap))
			if name == "TLS" {
				plain := tr.DialTLSContext
				tr.DialTLSContext = func(ctx context.Context, network, address string, c *tls.Config) (net.Conn, error) {
					conn, err := plain(ctx, network, address, c)
					if err != nil {
						return nil, err
					}
					return tls.Client(conn, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}), nil
				}
			}
			carryEverything(t, tr)
		})
	}
}

func carryEverything(t *testing.T, tr *http2.Transport) {
	var wg sync.WaitGroup
	for i := range 60 {
		wg.Go(func() {
			random := rand.New(rand.NewPCG(uint64(i), 1))
			sent, received := sha256.New(), sha256.New()
			body, out := io.Pipe()
			size := 0
			go func() {
				b := make([]byte, 70000)
				for size < 2<<20 {
					n := 1 + random.IntN(len(b))
					if random.IntN(3) == 0 {
						n = 1 + random.IntN(40)
					}
					binary.LittleEndian.PutUint64(b[random.IntN(len(b)-8):], random.Uint64())
					sent.Write(b[:n])
					size += n
					if _, err := out.Write(b[:n]); err != nil {
						return
					}
				}
				out.Close()
			}()
			r, err := http.NewRequest("POST", "http://example.com/", body)
			if err != nil {
				t.Error(err)
				return
			}
			answer, err := tr.RoundTrip(r)
			if err != nil {
				t.Error(err)
				return
			}
			defer answer.Body.Close()
			n, err := io.Copy(received, answer.Body)
			if err != nil || int(n) != size || !bytes.Equal(sent.Sum(nil), received.Sum(nil)) {
				t.Errorf("tunnel %d: %d of %d bytes came back, error %v", i, n, size, err)
			}
		})
	}
	wg.Wait()
}

func TestStuckUploadsDoNotHoldUpTheOthers(t *testing.T) {
	release := make(chan struct{})
	address := serve(t, &Server{Handle: func(s *Stream) {
		s.Trust(time.Minute)
		if s.Path == "/stuck" {
			<-release
			return
		}
		n, _ := io.Copy(io.Discard, s)
		_ = s.Respond(http.StatusOK, http.Header{"Received": {fmt.Sprint(n)}}, true)
	}})
	t.Cleanup(func() { close(release) })
	tr := transport(t, address)
	for range 30 {
		r, _ := http.NewRequest("POST", "http://example.com/stuck", bytes.NewReader(make([]byte, 4<<20)))
		go func() {
			if answer, err := tr.RoundTrip(r); err == nil {
				answer.Body.Close()
			}
		}()
	}
	time.Sleep(200 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const size = 64 << 20
	r, _ := http.NewRequestWithContext(ctx, "POST", "http://example.com/", bytes.NewReader(make([]byte, size)))
	answer, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	answer.Body.Close()
	if got := answer.Header.Get("Received"); got != fmt.Sprint(size) {
		t.Fatal("received", got)
	}
}

// What a client may send on the connection has to come back when the uploads
// that used it up are given up, even though nobody reads them.
func TestConnectionWindowReturnsWithTheStreams(t *testing.T) {
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		s.Trust(time.Minute)
		<-s.closed(t)
	}}))
	c.open(1, false)
	w := c.windows()
	if !w.take(0, 2<<20, 5*time.Second) {
		t.Fatal("a trusted connection may send no more")
	}
	w.left[0] += 2 << 20
	data := make([]byte, 16384)
	id, sent := uint32(3), 0
	for w.take(0, int64(len(data)), 200*time.Millisecond) {
		w.Lock()
		w.left[0] += int64(len(data))
		w.left[id] = w.start
		w.Unlock()
		c.open(id, false)
		for w.take(id, int64(len(data)), 0) {
			c.do(c.WriteData(id, false, data))
			sent += len(data)
		}
		if id += 2; id > 400 {
			t.Fatal("the connection takes everything although nobody reads it")
		}
	}
	if sent < defaultBuffered || sent > defaultBuffered+connWindow+65536 {
		t.Errorf("the connection took %d bytes that nobody reads", sent)
	}
	for reset := uint32(1); reset < id; reset += 2 {
		c.do(c.WriteRSTStream(reset, http2.ErrCodeCancel))
	}
	if !w.take(0, connWindow/2, 5*time.Second) {
		t.Fatal("the connection still takes nothing after that")
	}
}

// closed is over when the client gives the stream up.
func (s *Stream) closed(t testing.TB) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.conn.mu.Lock()
		defer s.conn.mu.Unlock()
		for s.err == nil {
			s.writable.Wait()
		}
	}()
	return done
}

func TestReadDeadlineLeavesTheStreamUsable(t *testing.T) {
	failure := make(chan error, 1)
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		failure <- func() error {
			b := make([]byte, 16)
			_ = s.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
			if n, err := s.Read(b); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				return fmt.Errorf("read of nothing: %d, %v", n, err)
			}
			if err := s.Respond(http.StatusOK, nil, false); err != nil {
				return err
			}
			_ = s.SetReadDeadline(time.Now().Add(-time.Second))
			if _, err := s.Read(b); !errors.Is(err, os.ErrDeadlineExceeded) {
				return fmt.Errorf("read past its deadline: %v", err)
			}
			_ = s.SetReadDeadline(time.Time{})
			n, err := io.ReadFull(s, b[:5])
			if err != nil || string(b[:n]) != "hello" {
				return fmt.Errorf("after the deadline: %q, %v", b[:n], err)
			}
			if _, err = s.Write([]byte("world")); err != nil {
				return err
			}
			return s.CloseWrite()
		}()
	}}))
	c.open(1, false)
	if status := c.status(1); status != "200" {
		t.Fatal(status)
	}
	time.Sleep(20 * time.Millisecond)
	c.do(c.WriteData(1, true, []byte("hello")))
	if err := <-failure; err != nil {
		t.Fatal(err)
	}
	data := c.next("data", func(f http2.Frame) bool { _, ok := f.(*http2.DataFrame); return ok }).(*http2.DataFrame)
	if string(data.Data()) != "world" {
		t.Fatalf("%q", data.Data())
	}
}

func TestWritesWaitForTheirWindow(t *testing.T) {
	failure := make(chan error, 1)
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		failure <- func() error {
			if err := s.Respond(http.StatusOK, nil, false); err != nil {
				return err
			}
			_ = s.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
			n, err := s.Write(make([]byte, 100))
			if n != 10 || !errors.Is(err, os.ErrDeadlineExceeded) {
				return fmt.Errorf("wrote %d of the 10 bytes allowed: %v", n, err)
			}
			_ = s.SetWriteDeadline(time.Time{})
			if n, err = s.Write(make([]byte, 90)); n != 90 || err != nil {
				return fmt.Errorf("wrote %d of 90: %v", n, err)
			}
			return s.CloseWrite()
		}()
	}}))
	c.do(c.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 10}))
	c.open(1, true)
	got := 0
	c.next("the first ten bytes", func(f http2.Frame) bool {
		if d, ok := f.(*http2.DataFrame); ok {
			got += len(d.Data())
		}
		return got == 10
	})
	time.Sleep(100 * time.Millisecond)
	// Taking some of the window back makes it negative for this stream.
	c.do(c.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}))
	c.do(c.WriteWindowUpdate(1, 100))
	c.next("the end", func(f http2.Frame) bool {
		d, ok := f.(*http2.DataFrame)
		if ok {
			got += len(d.Data())
		}
		return ok && d.StreamEnded()
	})
	if err := <-failure; err != nil || got != 100 {
		t.Fatal(got, err)
	}
}

func TestClientsLearnHowAStreamEnded(t *testing.T) {
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		_ = s.Respond(http.StatusOK, nil, s.Path == "/answered")
		switch s.Path {
		case "/complete":
			_, _ = io.Copy(io.Discard, s)
			_ = s.CloseWrite()
		case "/unread":
			_ = s.CloseWrite()
		case "/panic":
			panic("the handler's")
		}
	}}))
	post := func(id uint32, path string, end bool) {
		t.Helper()
		c.open(id, end, ":method", "POST", ":scheme", "https", ":authority", "a", ":path", path)
	}
	post(1, "/cut", false)
	if code := c.reset(1); code != http2.ErrCodeCancel {
		t.Error("a tunnel that broke ended with", code)
	}
	post(3, "/unread", false)
	if code := c.reset(3); code != http2.ErrCodeNo {
		t.Error("an answer that was complete ended with", code)
	}
	post(5, "/panic", false)
	if code := c.reset(5); code != http2.ErrCodeInternal {
		t.Error("a handler that failed ended with", code)
	}
	post(7, "/answered", false)
	if code := c.reset(7); code != http2.ErrCodeNo {
		t.Error("an answer without a body ended with", code)
	}
	post(9, "/complete", true)
	post(11, "/answered", true)
	c.do(c.WritePing(false, [8]byte{1}))
	time.Sleep(50 * time.Millisecond)
	c.do(c.WritePing(false, [8]byte{2}))
	ended := map[uint32]bool{}
	c.next("ping", func(f http2.Frame) bool {
		switch f := f.(type) {
		case *http2.RSTStreamFrame:
			t.Errorf("stream %d was reset with %v although both sides had finished", f.StreamID, f.ErrCode)
		case *http2.DataFrame:
			ended[f.StreamID] = ended[f.StreamID] || f.StreamEnded()
		case *http2.MetaHeadersFrame:
			ended[f.StreamID] = ended[f.StreamID] || f.StreamEnded()
		case *http2.PingFrame:
			return f.Data == [8]byte{2}
		}
		return false
	})
	if !ended[9] || !ended[11] {
		t.Error("no end:", ended)
	}
}

func TestWindowFollowsTheReader(t *testing.T) {
	// The reader falls behind now and then if the machine is busy.
	const size, wide = 256 << 20, maxWindow * 3 / 4
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		if s.Path == "/slow" {
			b := make([]byte, 4096)
			for {
				time.Sleep(time.Millisecond)
				if _, err := s.Read(b); err != nil {
					return
				}
			}
		}
		_, _ = io.Copy(io.Discard, s)
		_ = s.Respond(http.StatusOK, nil, true)
	}}))
	w := c.windows()
	send := func(id uint32, path string, size int) {
		w.Lock()
		w.left[id] = startWindow
		w.Unlock()
		c.open(id, false, ":method", "POST", ":scheme", "https", ":authority", "a", ":path", path)
		data := make([]byte, 16384)
		for ; size > 0; size -= len(data) {
			w.Lock()
			done := w.largest[id] >= wide
			w.Unlock()
			if done {
				return
			}
			if !w.take(id, int64(len(data)), 5*time.Second) {
				t.Fatal("nothing more may be sent on", path)
			}
			c.do(c.WriteData(id, false, data))
		}
	}
	send(1, "/", size)
	send(3, "/slow", 2<<20)
	w.Lock()
	defer w.Unlock()
	if w.largest[1] < wide {
		t.Errorf("a reader that keeps up was given a window of %d bytes", w.largest[1])
	}
	if w.largest[3] > startWindow {
		t.Errorf("a slow reader was given a window of %d bytes", w.largest[3])
	}
}

func TestOneByteFramesShareABuffer(t *testing.T) {
	chunks := make(chan int, 1)
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		for {
			time.Sleep(10 * time.Millisecond)
			s.rmu.Lock()
			n, ended := len(s.chunks), s.finished != nil
			s.rmu.Unlock()
			if ended {
				chunks <- n
				return
			}
		}
	}}))
	c.open(1, false)
	for i := range 5000 {
		c.do(c.WriteData(1, i == 4999, []byte{1}))
	}
	if n := <-chunks; n > 6 {
		t.Fatalf("5000 bytes are held in %d buffers", n)
	}
}

func TestFloodsEndTheConnection(t *testing.T) {
	address := serve(t, &Server{Handle: echo})
	for name, flood := range map[string]func(*client, uint32) error{
		"ping":       func(c *client, _ uint32) error { return c.WritePing(false, [8]byte{}) },
		"settings":   func(c *client, _ uint32) error { return c.WriteSettings() },
		"empty data": func(c *client, _ uint32) error { return c.WriteData(1, false, nil) },
		"reset": func(c *client, i uint32) error {
			return errors.Join(c.request(2*i+3, false), c.WriteRSTStream(2*i+3, http2.ErrCodeCancel))
		},
		"priority": func(c *client, _ uint32) error { return c.WritePriority(1, http2.PriorityParam{Weight: 1}) },
		"unknown":  func(c *client, _ uint32) error { return c.WriteRawFrame(0x50, 0, 0, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			c := dial(t, address)
			c.open(1, false)
			go func() {
				for i := range uint32(4 * tolerance) {
					if flood(c, i) != nil {
						return
					}
				}
			}()
			if code := c.goAway(); code != http2.ErrCodeEnhanceYourCalm {
				t.Fatal("the connection ended with", code)
			}
		})
	}
}

// A client may ask for answers and never read them, all at once or slowly
// enough to be tolerated.
func TestAnswersNobodyReadsAreBounded(t *testing.T) {
	for name, ask := range map[string]func(*client){
		"flood": func(c *client) {
			for c.WritePing(false, [8]byte{}) == nil {
			}
		},
		"slowly": func(c *client) { _ = c.request(1, false) },
	} {
		t.Run(name, func(t *testing.T) {
			left, right := net.Pipe()
			defer left.Close()
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				(&Server{Handle: func(s *Stream) {
					for range 2 * maxControl / 17 { // as if pings came in
						s.conn.queue(make([]byte, 17), false)
					}
					<-s.closed(t)
				}}).Serve(NewBatch(right))
			}()
			greeting := make([]byte, 9)
			if _, err := io.ReadFull(left, greeting); err != nil {
				t.Fatal(err)
			}
			if _, err := io.CopyN(io.Discard, left, int64(greeting[2])+13); err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(left, http2.ClientPreface)
			c := &client{t: t, Conn: left, Framer: http2.NewFramer(left, nil)}
			c.encoder = newEncoder(c)
			_ = c.WriteSettings()
			go ask(c)
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("the connection goes on, and with it what it has to say")
			}
		})
	}
}

func TestQuietConnectionsEnd(t *testing.T) {
	address := serve(t, &Server{IdleTimeout: 100 * time.Millisecond, Handle: func(s *Stream) {
		if s.Path == "/longer" {
			s.Trust(500 * time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)
		_ = s.Respond(http.StatusOK, nil, true)
	}})
	ends := func(c *client) time.Duration {
		t.Helper()
		start := time.Now()
		if code := c.goAway(); code != http2.ErrCodeNo {
			t.Error("a quiet connection ended with", code)
		}
		if _, err := c.ReadFrame(); err == nil {
			t.Error("the connection stays open")
		}
		return time.Since(start)
	}
	if took := ends(dial(t, address)); took > 2*time.Second {
		t.Error("a connection without a request ended after", took)
	}
	for path, least := range map[string]time.Duration{"/": 0, "/longer": 400 * time.Millisecond} {
		c := dial(t, address)
		c.open(1, true, ":method", "GET", ":scheme", "https", ":authority", "a", ":path", path)
		if status := c.status(1); status != "200" { // after three times the idle timeout
			t.Error(status)
		}
		if took := ends(c); took < least {
			t.Errorf("%s: ended after %v", path, took)
		}
	}
}

// Nothing that a client sends may hold somebody up who has nothing to do with
// it, so a client that stops taking anything is given up.
func TestClientsThatTakeNothingAreGivenUp(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	failed := make(chan error, 1)
	go (&Server{IdleTimeout: 200 * time.Millisecond, Handle: func(s *Stream) {
		if err := s.Respond(http.StatusOK, nil, false); err != nil {
			failed <- err
			return
		}
		_, err := s.Write(make([]byte, 1000))
		failed <- err
	}}).Serve(right)
	go func() { _, _ = io.CopyN(io.Discard, left, int64(9+6*len(usual.Settings)+13)) }()
	_, _ = io.WriteString(left, http2.ClientPreface)
	c := &client{t: t, Conn: left, Framer: http2.NewFramer(left, nil)}
	c.encoder = hpack.NewEncoder(&c.block)
	c.do(c.WriteSettings())
	c.open(1, false)
	select {
	case err := <-failed:
		if err == nil {
			t.Fatal("written to nobody")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the write waits for ever")
	}
}

func TestMalformedRequestsAreRefused(t *testing.T) {
	address := serve(t, &Server{Handle: func(s *Stream) {
		_, _ = io.Copy(io.Discard, s)
		_ = s.Respond(http.StatusNoContent, nil, true)
	}})
	c := dial(t, address)
	id := uint32(1)
	for _, fields := range [][]string{
		{":method", "CONNECT"},
		{":method", "GET", ":scheme", "https", ":authority", "a"},
		{":method", "GET", ":path", "/", ":authority", "a"},
		{":method", "GET", ":scheme", "ftp", ":path", "/", ":authority", "a"},
		{":method", "GET", ":scheme", "https", ":path", "/", ":path", "/"},
		{":method", "GET", ":scheme", "https", ":path", "/", "connection", "close"},
		{":method", "GET", ":scheme", "https", ":path", "/", "te", "gzip"},
		{":method", "GET", ":scheme", "https", ":path", "/", "X-Upper", "a"},
		{":method", "GET", ":scheme", "https", ":path", "/", "content-length", "-1"},
		{":method", "GET", ":scheme", "https", ":path", "/", "content-length", "5"},
		{":method", "CONNECT", ":protocol", "websocket", ":scheme", "https", ":path", "/", ":authority", "a"},
		{":scheme", "https", ":path", "/", ":authority", "a"},
	} {
		c.open(id, true, fields...)
		if code := c.reset(id); code != http2.ErrCodeProtocol {
			t.Errorf("%v: %v", fields, code)
		}
		id += 2
	}
	// Longer and shorter than announced.
	for _, size := range []int{4, 6} {
		c.open(id, false, ":method", "POST", ":scheme", "https", ":path", "/", ":authority", "a", "content-length", "5")
		c.do(c.WriteData(id, true, make([]byte, size)))
		if code := c.reset(id); code != http2.ErrCodeProtocol {
			t.Errorf("%d bytes instead of 5: %v", size, code)
		}
		id += 2
	}
	c.open(id, true, ":method", "GET", ":scheme", "https", ":path", "/", ":authority", "a",
		"long", strings.Repeat("a", 6<<10), "longer", strings.Repeat("b", 6<<10), "longest", strings.Repeat("c", 6<<10))
	if status := c.status(id); status != "431" {
		t.Error("a header that is too long was answered with", status)
	}
	id += 2
	// A tunnel needs neither, but there are clients that send them.
	c.open(id, true, ":method", "CONNECT", ":scheme", "https", ":path", "/", ":authority", "a:1")
	if status := c.status(id); status != "204" {
		t.Error("CONNECT with a path was answered with", status)
	}
}

func TestMoreStreamsThanAllowedAreRefused(t *testing.T) {
	release := make(chan struct{})
	greeting := Greeting{Settings: []http2.Setting{{ID: http2.SettingMaxConcurrentStreams, Val: 3}}}
	c := dial(t, serve(t, &Server{Greeting: greeting, Handle: func(s *Stream) {
		<-release
		_ = s.Respond(http.StatusOK, nil, true)
	}}))
	for id := uint32(1); id <= 7; id += 2 {
		c.open(id, true)
	}
	if code := c.reset(7); code != http2.ErrCodeRefusedStream {
		t.Error("the fourth stream was reset with", code)
	}
	close(release)
	answered := 0
	c.next("the others", func(f http2.Frame) bool {
		if _, ok := f.(*http2.MetaHeadersFrame); ok {
			answered++
		}
		return answered == 3
	})
	c.open(9, true)
	if status := c.status(9); status != "200" {
		t.Error("after them:", status)
	}
}

func TestOrdinaryRequests(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /page", func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "example.com" || r.URL.Query().Get("a") != "1" || r.ProtoMajor != 2 {
			t.Errorf("%+v", r)
		}
		w.Header().Set("Content-Length", "4")
		w.Header().Set("X-Name", "value")
		_, _ = w.Write([]byte("page"))
	})
	mux.HandleFunc("POST /length", func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, n, r.ContentLength, err)
	})
	mux.HandleFunc("GET /nothing", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotModified) })
	tr := transport(t, serve(t, &Server{Handle: func(s *Stream) { s.ServeHTTP(mux) }}))
	for _, request := range []struct {
		method, path, body, answer string
		status                     int
	}{
		{"GET", "/page?a=1", "", "page", 200},
		{"HEAD", "/page?a=1", "", "", 200},
		{"POST", "/length", "12345", "5 5 <nil>", 202},
		{"GET", "/nothing", "", "", 304},
		{"GET", "/missing", "", "404 page not found\n", 404},
	} {
		r, _ := http.NewRequest(request.method, "http://example.com"+request.path, strings.NewReader(request.body))
		answer, err := tr.RoundTrip(r)
		if err != nil {
			t.Fatal(request, err)
		}
		body, err := io.ReadAll(answer.Body)
		answer.Body.Close()
		if err != nil || answer.StatusCode != request.status || string(body) != request.answer || answer.Header.Get("Date") == "" {
			t.Errorf("%s %s: %d %q %v %v", request.method, request.path, answer.StatusCode, body, answer.Header, err)
		}
	}
}

func TestStreamsEndWithTheirConnection(t *testing.T) {
	ended := make(chan error, 2)
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		_ = s.Respond(http.StatusOK, nil, false)
		if s.Authority == "reads:1" {
			_, err := s.Read(make([]byte, 1))
			ended <- err
			return
		}
		_, err := s.Write(make([]byte, 1<<20))
		ended <- err
	}}))
	c.open(1, false, ":method", "CONNECT", ":authority", "reads:1")
	c.open(3, false, ":method", "CONNECT", ":authority", "writes:1")
	c.status(1)
	c.Close()
	for range 2 {
		select {
		case err := <-ended:
			if err == nil || errors.Is(err, io.EOF) {
				t.Error("a tunnel that broke ended with", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a stream outlives its connection")
		}
	}
}

// FuzzFrames feeds a server whatever frames, and any bytes in them.
func FuzzFrames(f *testing.F) {
	f.Add([]byte{0, 1, 5, 1, 0, 0, 1, 0, 3, 'a', 'b', 'c'}, false)
	f.Fuzz(func(t *testing.T, input []byte, records bool) {
		left, right := net.Pipe()
		if records {
			right = inRecords(right)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			(&Server{MaxStreams: 4, Handle: echo}).Serve(right)
		}()
		go func() { _, _ = io.Copy(io.Discard, left) }()
		_ = left.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(left, http2.ClientPreface)
		framer := http2.NewFramer(left, nil)
		framer.AllowIllegalWrites = true
		_ = framer.WriteSettings()
		var block bytes.Buffer
		encoder := hpack.NewEncoder(&block)
		for len(input) >= 4 {
			kind, flags, id, size := input[0], input[1], uint32(input[2]), min(int(input[3]), len(input)-4)
			payload := input[4 : 4+size]
			input = input[4+size:]
			if kind == 0xff { // a request that is all right
				block.Reset()
				_ = encoder.WriteField(hpack.HeaderField{Name: ":method", Value: "CONNECT"})
				_ = encoder.WriteField(hpack.HeaderField{Name: ":authority", Value: "a:1"})
				kind, payload = byte(http2.FrameHeaders), block.Bytes()
			}
			if framer.WriteRawFrame(http2.FrameType(kind), http2.Flags(flags), id, payload) != nil {
				break
			}
		}
		_ = left.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the server does not notice the end")
		}
	})
}

// TestH2Spec runs the conformance tests of HTTP/2 where they are installed:
//
//	go install github.com/summerwind/h2spec/cmd/h2spec@latest
//	H2SPEC=$(go env GOPATH)/bin/h2spec go test -run TestH2Spec ./common/h2tunnel
func TestH2Spec(t *testing.T) {
	path := os.Getenv("H2SPEC")
	if path == "" {
		t.Skip("H2SPEC does not name the h2spec program")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write(make([]byte, 5))
	})
	small := Greeting{Settings: []http2.Setting{{ID: http2.SettingMaxFrameSize, Val: maxFrameSize}}}
	for _, test := range []struct {
		name     string
		wrap     func(net.Conn) net.Conn
		greeting Greeting
		failure  string
	}{
		{"plain", onItself, small, ""},
		{"in records", inRecords, small, ""},
		// h2spec takes it for granted that a frame of 20 KB is too large.
		{"as net/http", inRecords, usual, "Sends a large size HEADERS frame that exceeds the SETTINGS_MAX_FRAME_SIZE"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			_, port, _ := net.SplitHostPort(serve(t, &Server{Greeting: test.greeting, Handle: func(s *Stream) { s.ServeHTTP(mux) }}, test.wrap))
			out, err := exec.Command(path, "-h", "127.0.0.1", "-p", port, "--strict", "-o", "3").CombinedOutput()
			if test.failure != "" && strings.Contains(string(out), ", 1 failed") && strings.Contains(string(out), test.failure+"\n") {
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			t.Logf("%s", out[max(0, len(out)-200):])
		})
	}
}
