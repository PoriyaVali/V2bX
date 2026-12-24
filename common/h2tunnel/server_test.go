package h2tunnel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// answer is all that a client is told on a stream.
func (c *client) answer(id uint32) string {
	c.t.Helper()
	var all []string
	size := 0
	for {
		f, err := c.ReadFrame()
		if err != nil {
			c.t.Fatalf("after %q: %v", all, err)
		}
		if f.Header().StreamID != id {
			continue
		}
		ended := false
		switch f := f.(type) {
		case *http2.MetaHeadersFrame:
			for _, field := range f.Fields {
				if field.Name == "date" {
					field.Value = "now"
				}
				all = append(all, field.Name+": "+field.Value)
			}
			ended = f.StreamEnded()
		case *http2.DataFrame:
			size += len(f.Data())
			ended = f.StreamEnded()
		case *http2.RSTStreamFrame:
			return strings.Join(append(all, fmt.Sprint(size, " bytes, ", f.ErrCode)), "\n")
		}
		if ended {
			return strings.Join(append(all, fmt.Sprint(size, " bytes")), "\n")
		}
	}
}

// Whoever looks at a node must not be able to tell that it is not an ordinary
// web server that answers.
func TestAnswersAreThoseOfNetHTTP(t *testing.T) {
	mux := http.NewServeMux()
	for path, handle := range map[string]http.HandlerFunc{
		"/nothing":    func(http.ResponseWriter, *http.Request) {},
		"/status":     func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) },
		"/none":       func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
		"/unmodified": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotModified) },
		"/fields": func(w http.ResponseWriter, _ *http.Request) {
			w.Header()["X-Zebra"] = []string{"1", "2"}
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			_, _ = w.Write(make([]byte, 100))
		},
		"/length": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "5")
			_, _ = w.Write([]byte("12345"))
		},
		"/flushed": func(w http.ResponseWriter, _ *http.Request) { w.(http.Flusher).Flush() },
	} {
		mux.HandleFunc(path, handle)
	}
	reference := &http.Server{Handler: mux, Protocols: new(http.Protocols)}
	reference.Protocols.SetUnencryptedHTTP2(true)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go reference.Serve(l)
	defer reference.Close()
	theirs := dial(t, l.Addr().String())
	ours := dial(t, serve(t, &Server{Handle: func(s *Stream) { s.ServeHTTP(mux) }}))
	id := uint32(1)
	for _, path := range []string{"/nothing", "/status", "/none", "/unmodified", "/fields", "/length", "/flushed", "/missing"} {
		for _, method := range []string{"GET", "HEAD", "POST", "OPTIONS"} {
			for _, c := range []*client{theirs, ours} {
				c.open(id, method != "POST", ":method", method, ":scheme", "http", ":authority", "a", ":path", path)
				if method == "POST" {
					c.do(c.WriteData(id, true, []byte("question")))
				}
			}
			if want, got := theirs.answer(id), ours.answer(id); got != want {
				t.Errorf("%s %s:\n%s\nnet/http:\n%s", method, path, got, want)
			}
			id += 2
		}
	}
}

func TestFallback(t *testing.T) {
	served := make(chan string, 10)
	web := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s %d %s", r.Proto, r.Method, r.URL, len(body), r.RemoteAddr)
	})}
	s := &Server{Handle: func(handler http.Handler) func(*Stream) { return func(s *Stream) { s.ServeHTTP(handler) } }(web.Handler)}
	h1 := NewHTTP1(web)
	s.Fallback = func(c net.Conn) {
		h1.Serve(c)
		served <- "done"
	}
	for name, wrap := range map[string]func(net.Conn) net.Conn{"plain": onItself, "in records": inRecords} {
		t.Run(name, func(t *testing.T) {
			address := serve(t, s, wrap)
			for _, request := range []struct{ request, answer string }{
				{"GET / HTTP/1.0\r\n\r\n", "HTTP/1.0 GET / 0"}, // shorter than HTTP/2's greeting
				{"POST /p HTTP/1.0\r\nContent-Length: 40000\r\n\r\n" + strings.Repeat("x", 40000), "HTTP/1.0 POST /p 40000"},
				{"PRI * HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", "HTTP/1.1 PRI * 0"},
			} {
				for _, slowly := range []bool{false, true} {
					c, err := net.Dial("tcp", address)
					if err != nil {
						t.Fatal(err)
					}
					_ = c.SetDeadline(time.Now().Add(10 * time.Second))
					rest := []byte(request.request)
					for i := 0; slowly && i < 30 && len(rest) > 1; i++ {
						_, _ = c.Write(rest[:1])
						rest = rest[1:]
						time.Sleep(time.Millisecond)
					}
					_, _ = c.Write(rest)
					got, err := io.ReadAll(c)
					if want := request.answer + " " + c.LocalAddr().String(); err != nil || !strings.HasSuffix(string(got), "\r\n\r\n"+want) {
						t.Errorf("%.20q: %q %v", request.request, got, err)
					}
					c.Close()
					<-served
				}
			}

			// Whoever says nothing is told nothing, and keeps nobody busy.
			c, err := net.Dial("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if n, err := c.Read(make([]byte, 1)); n > 0 || !errors.Is(err, context.DeadlineExceeded) && !isTimeout(err) {
				t.Error("before a word was said:", n, err)
			}
			c.Close()

			// One connection takes several requests.
			client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", address)
			}}}
			addresses := map[string]bool{}
			for range 5 {
				answer, err := client.Get("http://example.com/again")
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(answer.Body)
				answer.Body.Close()
				if !strings.HasPrefix(string(body), "HTTP/1.1 GET /again 0 ") {
					t.Errorf("%q", body)
				}
				addresses[string(body)] = true
			}
			if len(addresses) != 1 {
				t.Error("connections:", len(addresses))
			}
			client.CloseIdleConnections()
			<-served

			// HTTP/2 is served as before.
			answer, err := transport(t, address).RoundTrip(must(http.NewRequest("POST", "http://example.com/two", strings.NewReader("12345"))))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(answer.Body)
			answer.Body.Close()
			if !strings.HasPrefix(string(body), "HTTP/2.0 POST /two 5 ") {
				t.Errorf("%q", body)
			}
		})
	}
	if len(served) > 0 {
		t.Error("something else fell back:", len(served))
	}
}

// writes counts how often something is sent on a connection.
type writes struct {
	net.Conn
	n *atomic.Int32
}

func (w writes) Write(p []byte) (int, error) { w.n.Add(1); return w.Conn.Write(p) }

// What Chunked sends by itself has to fit into what net/http sends before and
// after it.
func TestChunkedAnswers(t *testing.T) {
	data := make([]byte, 300_000)
	_, _ = rand.NewChaCha8([32]byte{}).Read(data)
	sizes := []int{1, 100, 4096, 16384, 65536, 65537, 100_000}
	parts := func(b []byte) (parts [][]byte) {
		for len(b) > 0 {
			n := min(len(b), 1+len(b)/3)
			parts, b = append(parts, b[:n]), b[n:]
		}
		return parts
	}
	var sent atomic.Int32
	counted := make(chan int32, 100)
	h1 := NewHTTP1(&http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := w.(*Chunked)
		switch r.URL.Path {
		case "/length":
			w.Header().Set("Content-Length", "5")
			w.(http.Flusher).Flush()
			_, _ = w.Write([]byte("12"))
			_ = c.WriteParts([]byte("34"), []byte("5"))
			return
		case "/none":
			w.WriteHeader(http.StatusNoContent)
			w.(http.Flusher).Flush()
			return
		case "/short":
			_, _ = io.WriteString(w, "short")
			return
		case "/begun":
			_ = c.WriteParts([]byte("be"), []byte("gun"))
		case "/early":
			w.WriteHeader(http.StatusEarlyHints)
		}
		w.(http.Flusher).Flush()
		w.(http.Flusher).Flush()
		before := sent.Load()
		for i, size := range sizes {
			if i%2 == 0 {
				if err := c.WriteParts(parts(data[:size])...); err != nil {
					t.Error(err)
				}
			} else if n, err := w.Write(data[:size]); n != size || err != nil {
				t.Error(n, err)
			}
			_ = c.WriteParts()
			_, _ = w.Write(nil)
		}
		counted <- sent.Load() - before
	})})
	var want []byte
	for _, size := range sizes {
		want = append(want, data[:size]...)
	}
	secure := httptest.NewTLSServer(nil)
	defer secure.Close()
	config := &tls.Config{Certificates: secure.TLS.Certificates, NextProtos: []string{"http/1.1"}}
	var a Acceptor
	defer a.Close()
	for name, wrap := range map[string]func(net.Conn) net.Conn{
		"plain":      onItself,
		"in records": inRecords,
		"wrapped":    func(c net.Conn) net.Conn { return writes{c, &sent} },
		"TLS":        func(c net.Conn) net.Conn { return tls.Server(NewBatch(writes{c, &sent}), config) },
		"TLS alone":  func(c net.Conn) net.Conn { return tls.Server(c, config) },
	} {
		t.Run(name, func(t *testing.T) {
			l := must(net.Listen("tcp", "127.0.0.1:0"))
			ended := make(chan struct{}, 10)
			go a.Serve(l, func(c net.Conn) { h1.Serve(wrap(c)); ended <- struct{}{} })
			dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
				if err == nil && strings.HasPrefix(name, "TLS") {
					c = tls.Client(c, &tls.Config{InsecureSkipVerify: true})
				}
				return c, err
			}
			client := &http.Client{Transport: &http.Transport{DialContext: dial, MaxConnsPerHost: 1}, Timeout: 20 * time.Second}
			for _, method := range []string{"GET", "POST", "HEAD"} {
				for path, want := range map[string]string{"/": string(want), "/early": string(want), "/begun": "begun" + string(want), "/length": "12345", "/none": "", "/short": "short"} {
					answer, err := client.Do(must(http.NewRequest(method, "http://a"+path, nil)))
					if err != nil {
						t.Fatal(method, path, err)
					}
					got, err := io.ReadAll(answer.Body)
					answer.Body.Close()
					if method == "HEAD" {
						want = ""
					}
					if err != nil || string(got) != want {
						t.Errorf("%s %s: %d bytes of %d, %v", method, path, len(got), len(want), err)
					}
					if len(want) > 1000 {
						// TLS begins with small records, which are too many for one go.
						if n := <-counted; name == "TLS" && n > int32(len(sizes)+3) || name == "wrapped" && n != 22 {
							t.Error("system calls:", n)
						}
					}
					for len(counted) > 0 {
						<-counted
					}
				}
			}
			if len(ended) != 0 {
				t.Error("it took more than one connection")
			}
			client.CloseIdleConnections()
			<-ended

			// Before HTTP/1.1 an answer ends with the connection, and has no chunks.
			c := must(dial(context.Background(), "", ""))
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			_, _ = io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
			got, _ := io.ReadAll(c)
			if _, body, _ := bytes.Cut(got, []byte("\r\n\r\n")); !bytes.Equal(body, want) {
				t.Errorf("HTTP/1.0: %d bytes of %d", len(body), len(want))
			}
			<-counted
			c.Close()
			<-ended
		})
	}
}

// Half a chunk is the last that can be sent on a connection.
func TestChunkedAnswerThatIsCutOff(t *testing.T) {
	for name, wrap := range map[string]func(net.Conn) net.Conn{"plain": onItself, "wrapped": func(c net.Conn) net.Conn { return writes{c, new(atomic.Int32)} }} {
		t.Run(name, func(t *testing.T) {
			failed := make(chan error, 1)
			h1 := NewHTTP1(&http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.(http.Flusher).Flush()
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
				for b := make([]byte, 1<<16); ; {
					if _, err := w.Write(b); err != nil {
						failed <- err
						return
					}
				}
			})})
			l := must(net.Listen("tcp", "127.0.0.1:0"))
			defer l.Close()
			c := must(net.Dial("tcp", l.Addr().String()))
			defer c.Close()
			accepted := must(l.Accept())
			served := make(chan struct{})
			go func() { h1.Serve(wrap(accepted)); close(served) }()
			_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: a\r\n\r\n")
			if err := <-failed; !isTimeout(err) {
				t.Error(err)
			}
			select {
			case <-served:
			case <-time.After(5 * time.Second):
				t.Fatal("the connection goes on")
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			got, _ := io.ReadAll(c)
			if bytes.HasSuffix(got, []byte("0\r\n\r\n")) {
				t.Error("an answer that was cut off ends as if it were whole")
			}
		})
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func isTimeout(err error) bool {
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout()
}

func TestContextEndsWithTheStream(t *testing.T) {
	type running struct {
		stream  *Stream
		context context.Context
	}
	streams := make(chan running, 1)
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		s.Answer(func(_ *Response, r *http.Request) {
			s.Keep()
			if at, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); !ok || at.String() != s.LocalAddr().String() {
				t.Error("accepted at", at)
			}
			streams <- running{s, r.Context()}
		})
	}}))
	over := func(what string, r running) {
		t.Helper()
		select {
		case <-r.context.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("it goes on after", what)
		}
		if err := r.stream.Context().Err(); err == nil {
			t.Error("a new context goes on after", what)
		}
		_ = r.stream.Close()
	}
	id := uint32(1)
	next := func() running {
		c.open(id, false, ":method", "POST", ":scheme", "https", ":authority", "a", ":path", "/")
		id += 2
		r := <-streams
		if r.context.Err() != nil {
			t.Fatal("over before it began")
		}
		return r
	}
	r := next()
	c.do(c.WriteRSTStream(id-2, http2.ErrCodeCancel))
	over("the client gave it up", r)
	r = next()
	_ = r.stream.Close()
	over("it was closed", r)
	r = next()
	c.Close()
	over("the connection broke", r)
}

func TestHowKeptStreamsEnd(t *testing.T) {
	streams := make(chan *Stream, 1)
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		s.Keep()
		if s.Path != "/unanswered" {
			_ = s.Respond(http.StatusOK, nil, false)
			_, _ = s.Write([]byte("12345"))
		}
		streams <- s
	}}))
	id := uint32(1)
	for _, test := range []struct {
		path, answer string
		finished     bool
		end          func(*Stream) error
	}{
		{"/", ":status: 200\n5 bytes", true, (*Stream).End},
		{"/", ":status: 200\n5 bytes\n", false, (*Stream).End},
		{"/", ":status: 200\n5 bytes, CANCEL", true, (*Stream).Close},
		{"/", ":status: 200\n5 bytes, CANCEL", false, (*Stream).Close},
		{"/unanswered", "0 bytes, CANCEL", true, (*Stream).End},
		{"/unanswered", "0 bytes, CANCEL", false, (*Stream).End},
	} {
		c.open(id, test.finished, ":method", "POST", ":scheme", "https", ":authority", "a", ":path", test.path)
		s := <-streams
		for range 2 {
			_ = test.end(s)
		}
		if _, err := s.Write([]byte("more")); err == nil {
			t.Error("written after the end")
		}
		want, more := strings.CutSuffix(test.answer, "\n")
		if got := c.answer(id); got != want {
			t.Errorf("%+v: %q", test, got)
		}
		if more { // it may stop sending
			if code := c.reset(id); code != http2.ErrCodeNo {
				t.Error("reset with", code)
			}
		}
		id += 2
	}
}

// Whoever connects sees the greeting. If this fails after an update of Go or of
// gRPC, theirs is a new one, and ours should follow.
func TestGreetingIsThatOfNetHTTP(t *testing.T) {
	const maxHeaderBytes = 8192
	reference := &http.Server{Handler: http.NotFoundHandler(), Protocols: new(http.Protocols), MaxHeaderBytes: maxHeaderBytes}
	reference.Protocols.SetUnencryptedHTTP2(true)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go reference.Serve(l)
	defer reference.Close()
	greeting := func(address string) string {
		c := dial(t, address)
		id := uint32(1)
		c.open(id, true, ":method", "GET", ":scheme", "http", ":authority", "a", ":path", "/")
		var all []string
		for {
			f, err := c.ReadFrame()
			if err != nil {
				t.Fatal(err)
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					_ = f.ForeachSetting(func(s http2.Setting) error { all = append(all, s.String()); return nil })
				}
			case *http2.WindowUpdateFrame:
				all = append(all, fmt.Sprint("window of ", f.StreamID, " + ", f.Increment))
			case *http2.MetaHeadersFrame:
				return strings.Join(all, "\n")
			}
		}
	}
	ours := greeting(serve(t, &Server{Greeting: NetHTTP(maxHeaderBytes), Handle: func(s *Stream) { s.ServeHTTP(reference.Handler) }}))
	if theirs := greeting(l.Addr().String()); ours != theirs {
		t.Errorf("ours:\n%s\nnet/http:\n%s", ours, theirs)
	}
}

// follow does what the server's latest settings say.
func (c *client) follow(w *windows) {
	c.t.Helper()
	time.Sleep(20 * time.Millisecond)
	w.Lock()
	defer w.Unlock()
	for id := range w.left {
		if id != 0 {
			w.left[id] += w.start - w.known
		}
	}
	for w.known = w.start; w.unheard > 0; w.unheard-- {
		c.do(c.WriteSettingsAck())
	}
}

// What a stranger sends is worth no more memory than any web server spends.
func TestStrangersGetWhatTheGreetingSays(t *testing.T) {
	const more = 3
	trust := make(chan struct{})
	c := dial(t, serve(t, &Server{MaxStreams: 300, MaxBuffered: 64 << 20, Handle: func(s *Stream) {
		<-trust
		s.Trust(time.Minute)
		_, _ = io.Copy(io.Discard, s)
		_ = s.Respond(http.StatusOK, nil, true)
	}}))
	w := c.windows()
	c.follow(w)
	id := uint32(1)
	for ; id < 2*(250+more); id += 2 {
		c.open(id, false)
	}
	data, sent := make([]byte, 16384), 0
	for stream := uint32(1); stream < 100; stream += 2 {
		w.Lock()
		w.left[stream] = w.known
		w.Unlock()
		for sent < 8<<20 && w.take(stream, int64(len(data)), 20*time.Millisecond) {
			c.do(c.WriteData(stream, false, data))
			sent += len(data)
		}
	}
	if sent != 1<<20 {
		t.Errorf("a stranger's connection takes %d bytes that nobody reads", sent)
	}
	w.Lock()
	refused := len(w.reset)
	w.Unlock()
	if refused != more {
		t.Error("streams refused:", refused)
	}

	close(trust)
	if !w.take(0, connWindow, 5*time.Second) {
		t.Error("a trusted connection takes no more")
	}
	c.follow(w)
	w.Lock()
	defer w.Unlock()
	if w.streams != 300 || w.frame != maxFrameSize {
		t.Errorf("%d streams with frames of %d bytes are allowed", w.streams, w.frame)
	}
}

// A client may send large frames, and go on to for a while after it was told not
// to. They are handed on as they arrive.
func TestLargeFrames(t *testing.T) {
	const size = 1 << 20
	first, sums := make(chan struct{}, 1), make(chan string, 1)
	c := dial(t, serve(t, &Server{Handle: func(s *Stream) {
		s.Trust(time.Minute)
		sum := sha256.New()
		for n := 0; ; {
			chunk, err := s.ReadChunk(true)
			if err != nil {
				sums <- fmt.Sprintf("%d %x %v", n, sum.Sum(nil), err)
				return
			}
			if n == 0 {
				first <- struct{}{}
			}
			n += chunk.Len()
			sum.Write(chunk.Bytes())
			chunk.Release()
		}
	}}))
	data := make([]byte, size)
	_, _ = rand.NewChaCha8([32]byte{}).Read(data)
	for id, padding := range []int{0, 1, 200} {
		id := uint32(2*id + 1)
		c.open(id, false, ":method", "POST", ":scheme", "https", ":authority", "a", ":path", "/")
		payload, flags := data, http2.FlagDataEndStream
		if padding > 0 { // of which one says how much it is
			payload = append(append([]byte{byte(padding - 1)}, data[:size-padding]...), make([]byte, padding-1)...)
			flags |= http2.FlagDataPadded
		}
		header := appendHeader(nil, len(payload), http2.FrameData, flags, id)
		c.must(c.Conn.Write(append(header, payload[:size/2]...)))
		select {
		case <-first:
		case <-time.After(5 * time.Second):
			t.Fatal("nothing arrives before all of the frame has")
		}
		c.must(c.Conn.Write(payload[size/2:]))
		body := data[:size-padding]
		if got, want := <-sums, fmt.Sprintf("%d %x EOF", len(body), sha256.Sum256(body)); got != want {
			t.Errorf("with %d bytes of padding: %s", padding, got)
		}
	}
	c.must(c.Conn.Write(appendHeader(nil, size+1, http2.FrameData, 0, 9)))
	if code := c.goAway(); code != http2.ErrCodeFrameSize {
		t.Error("a frame that is too large:", code)
	}
}

func TestLongFramesWithoutDataEndTheConnection(t *testing.T) {
	address := serve(t, &Server{Handle: echo})
	for _, kind := range []http2.FrameType{http2.FrameHeaders, http2.FrameSettings, 0x77} {
		c := dial(t, address)
		c.must(c.Conn.Write(appendHeader(nil, 100<<10, kind, http2.FlagHeadersEndHeaders, 1)))
		if code := c.goAway(); code != http2.ErrCodeEnhanceYourCalm {
			t.Error(kind, code)
		}
	}
}

// Requests come with a large window, so that they need no round trips. It must
// not have a client fill the memory when nobody reads them.
func TestStreamWindowGoesBackWhileNothingIsRead(t *testing.T) {
	const wide = startWindow
	read := make(chan struct{})
	var received atomic.Int64
	c := dial(t, serve(t, &Server{MaxBuffered: 64 << 20, MaxStreams: 250, Handle: func(s *Stream) {
		s.Trust(time.Minute)
		if s.Path != "/read" {
			<-read
		}
		n, _ := io.Copy(io.Discard, s)
		received.Add(n)
		_ = s.Respond(http.StatusOK, nil, true)
	}}))
	w := c.windows()
	id := uint32(1)
	open := func(path string) uint32 {
		id += 2
		w.Lock()
		w.left[id] = w.known
		w.Unlock()
		c.open(id, false, ":method", "POST", ":scheme", "https", ":authority", "a", ":path", path)
		return id
	}
	data := make([]byte, 16384)
	sent := int64(0)
	send := func(id uint32, size int) (n int) {
		for ; n < size && w.take(id, int64(len(data)), 30*time.Millisecond); n += len(data) {
			c.do(c.WriteData(id, false, data))
			sent += int64(len(data))
		}
		return n
	}
	if c.follow(w); w.known != wide {
		t.Fatal("a new stream may bring", w.known)
	}

	// Read so far that its window needs no renewal yet, and then left alone.
	quiet := open("/read")
	send(quiet, wide/8)

	stuck := 0
	for range 30 {
		n := send(open("/"), 2*wide)
		if stuck += n; n > wide {
			t.Error("a stream that nobody reads took", n)
		}
		c.follow(w)
	}
	if stuck > crowded+wide+30*narrowWindow {
		t.Errorf("%d MB came for nobody", stuck>>20)
	}
	if w.known != narrowWindow {
		t.Error("meanwhile a new stream may bring", w.known)
	}
	if n := send(quiet, 4*wide); n != 4*wide {
		t.Error("a stream that is read took no more than", n)
	}

	close(read)
	c.follow(w)
	for deadline := time.Now().Add(5 * time.Second); w.known != wide; c.follow(w) {
		if time.Now().After(deadline) {
			t.Fatal("after that a new stream may bring", w.known)
		}
	}
	if n := send(open("/"), wide); n != wide {
		t.Error("a new stream took", n)
	}
	for i := uint32(3); i <= id; i += 2 {
		c.do(c.WriteData(i, true, nil))
	}
	for deadline := time.Now().Add(5 * time.Second); received.Load() != sent; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("received %d of %d", received.Load(), sent)
		}
	}
}

// Go's client has its own idea of the windows. If ours were another, uploads
// would hang or be refused.
func TestUploadsWhileTheWindowChanges(t *testing.T) {
	address := serve(t, &Server{MaxBuffered: 64 << 20, MaxStreams: 250, Handle: func(s *Stream) {
		s.Trust(time.Minute)
		sum, n := sha256.New(), int64(0)
		for {
			chunk, err := s.ReadChunk(true)
			if err != nil {
				break
			}
			if n += int64(chunk.Len()); rand.IntN(40) == 0 {
				time.Sleep(time.Duration(rand.IntN(30)) * time.Millisecond) // enough for others to pile up
			}
			sum.Write(chunk.Bytes())
			chunk.Release()
		}
		_ = s.Respond(http.StatusOK, http.Header{"Sum": {fmt.Sprintf("%d %x", n, sum.Sum(nil))}}, true)
	}})
	tr := transport(t, address)
	var clients sync.WaitGroup
	for range 40 {
		clients.Go(func() {
			for range 6 {
				body := make([]byte, rand.IntN(1<<20))
				_, _ = rand.NewChaCha8([32]byte{byte(len(body))}).Read(body)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				r, _ := http.NewRequestWithContext(ctx, "POST", "http://example.com/", bytes.NewReader(body))
				answer, err := tr.RoundTrip(r)
				if err == nil {
					answer.Body.Close()
					if want := fmt.Sprintf("%d %x", len(body), sha256.Sum256(body)); answer.Header.Get("Sum") != want {
						err = errors.New("something else arrived")
					}
				}
				if cancel(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	clients.Wait()
}

type flaky struct {
	net.Listener
	failures atomic.Int32
}

type temporary struct{ error }

func (temporary) Temporary() bool { return true }

func (f *flaky) Accept() (net.Conn, error) {
	if f.failures.Add(-1) >= 0 {
		return nil, temporary{errors.New("too many open files")}
	}
	return f.Listener.Accept()
}

func TestAcceptor(t *testing.T) {
	var a Acceptor
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &flaky{Listener: l}
	f.failures.Store(3)
	var serving atomic.Int32
	ended := make(chan error, 1)
	go func() {
		ended <- a.Serve(f, func(c net.Conn) {
			serving.Add(1)
			defer serving.Add(-1)
			b := make([]byte, 1)
			for {
				if _, err := io.ReadFull(c, b); err != nil || b[0] == 'q' {
					return
				}
				_, _ = c.Write(b)
			}
		})
	}()
	var clients []net.Conn
	for range 10 {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write([]byte("a"))
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			t.Fatal("after errors that pass:", err)
		}
		clients = append(clients, c)
	}
	_, _ = clients[0].Write([]byte("q"))
	if _, err := clients[0].Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Error("a connection that is done with:", err)
	}
	_ = a.Close()
	if err := <-ended; !errors.Is(err, net.ErrClosed) {
		t.Error("the listener ended with", err)
	}
	if again, err := net.Listen("tcp", l.Addr().String()); err != nil {
		t.Error("the port is not free:", err)
	} else {
		if err := a.Serve(again, nil); !errors.Is(err, net.ErrClosed) {
			t.Error("served after the end:", err)
		}
		if _, err := again.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Error("a listener that came too late is left open")
		}
	}
	for _, c := range clients[1:] {
		if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
			t.Error("a connection outlives the end:", err)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); serving.Load() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("still serving", serving.Load())
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.open) != 0 {
		t.Error("still tracked:", slices.Collect(func(yield func(string) bool) {
			for c := range a.open {
				yield(fmt.Sprintf("%T", c))
			}
		}))
	}
}
