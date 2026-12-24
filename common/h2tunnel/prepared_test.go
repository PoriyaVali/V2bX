package h2tunnel

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

var (
	kind   = []hpack.HeaderField{{Name: "content-type", Value: "tunnel"}}
	result = []hpack.HeaderField{{Name: "result", Value: "fine"}, {Name: "reason", Value: ""}}
)

// frames are what the client is sent for a stream until its end, in short.
func (c *client) frames(id uint32, last string) (all []string) {
	c.t.Helper()
	c.next("the end of the stream", func(f http2.Frame) bool {
		if f.Header().StreamID != id {
			return false
		}
		frame := ""
		switch f := f.(type) {
		case *http2.MetaHeadersFrame:
			for _, field := range f.Fields {
				frame += field.Name + "=" + field.Value + " "
			}
			if f.StreamEnded() {
				frame += "end"
			}
		case *http2.DataFrame:
			frame = "data " + string(f.Data())
			if f.StreamEnded() {
				frame += " end"
			}
		case *http2.RSTStreamFrame:
			frame = "reset " + f.ErrCode.String()
		default:
			return false
		}
		frame = strings.TrimSpace(frame)
		all = append(all, frame)
		return frame == last
	})
	return all
}

func TestPreparedAnswersLeaveWithTheData(t *testing.T) {
	closed := make(chan error, 1)
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		s.Prepare(http.StatusOK, kind, result)
		s.Keep()
		go func() {
			if s.Path == "/data" {
				_, _ = s.WriteParts([]byte("one "), nil, []byte("two"))
			}
			if s.Method == "GET" {
				_, _ = io.Copy(io.Discard, s)
			}
			_ = s.Close()
			_ = s.Close()
			_, err := s.Write([]byte("late"))
			closed <- err
		}()
	}}))
	const begin, end = ":status=200 content-type=tunnel", "result=fine reason= end"
	for i, test := range []struct {
		path, method string
		want         []string
	}{
		{"/data", "POST", []string{begin, "data one two", end, "reset NO_ERROR"}},
		{"/data", "GET", []string{begin, "data one two", end}},
		{"/", "POST", []string{begin + " " + end, "reset NO_ERROR"}},
		{"/", "GET", []string{begin + " " + end}},
	} {
		id := uint32(2*i + 1)
		c.open(id, test.method == "GET", ":method", test.method, ":scheme", "https", ":authority", "a", ":path", test.path)
		if got := c.frames(id, test.want[len(test.want)-1]); !slices.Equal(got, test.want) {
			t.Errorf("%s %s:\n%q, want\n%q", test.method, test.path, got, test.want)
		}
		if err := <-closed; !errors.Is(err, net.ErrClosed) {
			t.Errorf("%s %s: a write after the end: %v", test.method, test.path, err)
		}
	}
	c.do(c.WritePing(false, [8]byte{1}))
	c.next("ping", func(f http2.Frame) bool {
		if f.Header().StreamID != 0 {
			t.Error("after its end a stream was sent", f)
		}
		_, ok := f.(*http2.PingFrame)
		return ok
	})
}

// A client that is still sending when its stream is closed hears how it ended
// before it hears that it was late.
func TestTheEndComesBeforeAnswersToLateData(t *testing.T) {
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		s.Prepare(http.StatusTeapot, kind, result)
	}}))
	want := []string{":status=418 content-type=tunnel result=fine reason= end", "reset NO_ERROR"}
	for id := uint32(1); id < 2000; id += 2 {
		c.open(id, false)
		for range 3 {
			c.do(c.WriteData(id, false, []byte("late")))
		}
		if got := c.frames(id, want[1]); !slices.Equal(got, want) {
			t.Fatalf("stream %d: %q", id, got)
		}
	}
}

func TestKeptStreamsOutliveTheirHandler(t *testing.T) {
	streams := make(chan *Stream, 1)
	c := dial(t, serve(t, &Server{IdleTimeout: 100 * time.Millisecond, Handle: func(s *Stream) {
		s.Prepare(http.StatusOK, kind, result)
		s.Keep()
		streams <- s
	}}))
	c.open(1, false)
	s := <-streams
	time.Sleep(300 * time.Millisecond) // three times what a connection without streams has
	c.do(c.WriteData(1, false, []byte("hello")))
	b := make([]byte, 10)
	if n, err := s.Read(b); err != nil || string(b[:n]) != "hello" {
		t.Fatalf("%q, %v", b[:n], err)
	}
	if _, err := s.Write(b[:5]); err != nil {
		t.Fatal(err)
	}
	if frames := c.frames(1, "data hello"); len(frames) != 2 {
		t.Error(frames)
	}
	begun := time.Now()
	_ = s.Close()
	if code := c.goAway(); code != http2.ErrCodeNo || time.Since(begun) < 50*time.Millisecond {
		t.Errorf("the connection ended with %v, %v after its last stream", code, time.Since(begun))
	}
}

// A panic is the end of a stream, whoever it was left to.
func TestKeptStreamsEndWithAPanic(t *testing.T) {
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		s.Keep()
		panic("the handler's")
	}}))
	c.open(1, false)
	if code := c.reset(1); code != http2.ErrCodeInternal {
		t.Error(code)
	}
}

func TestChunksAndParts(t *testing.T) {
	data := make([]byte, 3<<20)
	for i := range data {
		data[i] = byte(rand.Uint32())
	}
	address := serve(t, &Server{Handle: func(s *Stream) {
		s.Prepare(http.StatusOK, nil, nil)
		for wait := false; ; wait = !wait {
			chunk, err := s.ReadChunk(wait)
			if err != nil {
				if err != io.EOF {
					t.Error(err)
				}
				return
			}
			if chunk == nil {
				continue
			}
			var parts [][]byte
			for b := chunk.Bytes(); len(b) > 0; {
				size := min(1+rand.IntN(9000), len(b))
				parts = append(parts, b[:size], nil)
				b = b[size:]
			}
			n, err := s.WriteParts(parts...)
			if err != nil || n != chunk.Len() {
				t.Errorf("%d of %d bytes, %v", n, chunk.Len(), err)
			}
			chunk.Release()
		}
	}})
	r, _ := http.NewRequest("POST", "http://example.com/", bytes.NewReader(data))
	answer, err := transport(t, address).RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	if got, err := io.ReadAll(answer.Body); err != nil || !bytes.Equal(got, data) {
		t.Errorf("%d bytes of %d, equal: %v, %v", len(got), len(data), bytes.Equal(got, data), err)
	}
}

func TestCloseDoesNotWaitForTheClient(t *testing.T) {
	streams := make(chan *Stream, 2)
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		s.Prepare(http.StatusOK, kind, result)
		s.Keep()
		streams <- s
		_, _ = s.Write(make([]byte, 64<<20)) // which it never takes
	}}))
	c.do(c.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 30}))
	c.do(c.WriteWindowUpdate(0, 1<<30))
	c.open(1, false)
	c.open(3, false)
	time.Sleep(300 * time.Millisecond)
	for range 2 {
		s := <-streams
		done := make(chan struct{})
		go func() { _ = s.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("still closing")
		}
	}
	// What the client gets once it reads ends as it should.
	ends := 0
	c.next("the ends", func(f http2.Frame) bool {
		if h, ok := f.(*http2.MetaHeadersFrame); ok && h.StreamEnded() {
			ends++
		}
		return ends == 2
	})
}

func TestSilentClientsAreAsked(t *testing.T) {
	address := serve(t, &Server{PingAfter: 200 * time.Millisecond, PingTimeout: 300 * time.Millisecond, Handle: echo})
	silent := dial(t, address)
	silent.open(1, false)
	begun := time.Now()
	for {
		f, err := silent.ReadFrame()
		if err != nil {
			break
		}
		if p, ok := f.(*http2.PingFrame); ok && p.IsAck() {
			t.Fatal("an answer to nothing")
		}
	}
	if took := time.Since(begun); took < 400*time.Millisecond || took > 5*time.Second {
		t.Error("a client that says nothing was given up after", took)
	}
	c := dial(t, address)
	c.open(1, false)
	for pings := 0; pings < 5; {
		f, err := c.ReadFrame()
		if err != nil {
			t.Fatal("a client that answers was given up:", err)
		}
		if p, ok := f.(*http2.PingFrame); ok && !p.IsAck() {
			pings++
			c.do(c.WritePing(true, p.Data))
		}
	}
}

// gRPC clients send a ping for every round trip while they download.
func TestPingsThatMeasureADownloadAreFree(t *testing.T) {
	c := dial(t, serve(t, &Server{Handle: echo}))
	c.open(1, false)
	for i := range 3 * tolerance {
		c.do(c.WriteData(1, false, []byte("x")))
		c.do(c.WritePing(false, [8]byte{1}))
		data, ping := false, false
		c.next("data and an answer to the ping", func(f http2.Frame) bool {
			switch f := f.(type) {
			case *http2.GoAwayFrame:
				t.Fatalf("after %d pings the connection ended with %v", i, f.ErrCode)
			case *http2.DataFrame:
				data = true
			case *http2.PingFrame:
				ping = true
			}
			return data && ping
		})
	}
}

// Another node sends the connections of all its users over one, and every one
// of them ends with a frame or two that would be a flood by themselves.
func TestStreamsThatWereServedMayEnd(t *testing.T) {
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		s.Prepare(http.StatusOK, kind, result)
		_, _ = s.Write([]byte("x"))
	}}))
	for i := range uint32(3 * tolerance) {
		id := 2*i + 1
		c.open(id, false)
		c.next("the end of a stream", func(f http2.Frame) bool {
			if f, ok := f.(*http2.GoAwayFrame); ok {
				t.Fatalf("after %d streams the connection ended with %v", i, f.ErrCode)
			}
			h, ok := f.(*http2.MetaHeadersFrame)
			return ok && h.StreamID == id && h.StreamEnded()
		})
		c.do(c.WriteRSTStream(id, http2.ErrCodeNo))
	}
}
