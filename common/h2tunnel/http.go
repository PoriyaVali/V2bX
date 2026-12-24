package h2tunnel

import (
	"context"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// ServeHTTP has h answer the request, as an ordinary web server would.
func (s *Stream) ServeHTTP(h http.Handler) {
	s.Answer(func(w *Response, r *http.Request) { h.ServeHTTP(w, r) })
}

// Answer calls answer as net/http calls a handler. The context of the request
// ends with the stream. If the stream is kept, w may be used only until then.
func (s *Stream) Answer(answer func(w *Response, r *http.Request)) {
	r, err := s.request()
	if err != nil {
		_ = s.reset(http2.ErrCodeProtocol)
		return
	}
	w := &Response{stream: s, header: http.Header{}}
	if r.Method == http.MethodOptions && r.RequestURI == "*" {
		// It is about the server, which net/http answers for.
		w.header.Set("Content-Length", "0")
		_, _ = io.CopyN(io.Discard, r.Body, 4<<10)
	} else {
		answer(w, r)
	}
	s.conn.mu.Lock()
	kept := s.kept
	s.conn.mu.Unlock()
	if !kept {
		w.finish()
	}
}

func (s *Stream) request() (*http.Request, error) {
	target, err := url.ParseRequestURI(s.Path)
	if s.Method == http.MethodConnect {
		target, err = &url.URL{Host: s.Authority}, nil
	}
	if err != nil {
		return nil, err
	}
	r := &http.Request{
		Method: s.Method, URL: target, RequestURI: s.Path, Host: s.Authority, Header: s.Header,
		Proto: "HTTP/2.0", ProtoMajor: 2, ContentLength: s.declared, Body: io.NopCloser(s),
		RemoteAddr: s.RemoteAddr().String(),
	}
	if s.bodyless {
		r.Body, r.ContentLength = http.NoBody, 0
	}
	return r.WithContext(context.WithValue(s.Context(), http.LocalAddrContextKey, s.LocalAddr())), nil
}

// Response answers a stream the way net/http does. What is written first waits,
// up to maxBegun, for the end or a Flush; the rest does not.
type Response struct {
	stream *Stream
	header http.Header
	status int
	sent   bool // the header is
	begun  []byte
}

const maxBegun = 4 << 10

func (w *Response) Header() http.Header { return w.header }

func (w *Response) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
}

func (w *Response) hasBody() bool {
	return w.status != http.StatusNoContent && w.status != http.StatusNotModified
}

func (w *Response) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	switch {
	case !w.hasBody():
		return 0, http.ErrBodyNotAllowed
	case !w.sent && len(w.begun)+len(p) <= maxBegun:
		w.begun = append(w.begun, p...)
		return len(p), nil
	case !w.sent:
		if err := w.send(p, false); err != nil {
			return 0, err
		}
		return len(p), nil
	case w.stream.Method == http.MethodHead:
		return len(p), nil
	}
	return w.stream.Write(p)
}

func (w *Response) Flush() {
	w.WriteHeader(http.StatusOK)
	if !w.sent {
		_ = w.send(nil, false)
	}
}

// finish ends the answer, which without a word is an empty one.
func (w *Response) finish() {
	w.WriteHeader(http.StatusOK)
	if w.sent {
		_ = w.stream.CloseWrite()
	} else {
		_ = w.send(nil, true)
	}
}

// send sends the header and what there is of the body, which more follows.
func (w *Response) send(more []byte, end bool) error {
	w.sent = true
	header, length, size := w.header, w.header.Get("Content-Length"), len(w.begun)+len(more)
	head := w.stream.Method == http.MethodHead
	if length != "" {
		header = maps.Clone(header)
		delete(header, "Content-Length")
	} else if end && w.hasBody() && (size > 0 || !head) {
		length = strconv.Itoa(size)
	}
	last := make([]hpack.HeaderField, 0, 3)
	if size > 0 && header["Content-Type"] == nil && header.Get("Content-Encoding") == "" {
		sample := append(w.begun, more[:min(len(more), 512)]...)
		last = append(last, hpack.HeaderField{Name: "content-type", Value: http.DetectContentType(sample)})
	}
	if length != "" {
		last = append(last, hpack.HeaderField{Name: "content-length", Value: length})
	}
	if header["Date"] == nil {
		last = append(last, hpack.HeaderField{Name: "date", Value: time.Now().UTC().Format(http.TimeFormat)})
	}
	if head || size == 0 {
		return w.stream.respond(w.status, header, head || end, last)
	}
	var flags http2.Flags
	if end {
		flags = http2.FlagDataEndStream
	}
	w.stream.Prepare(w.status, fieldsOf(header, last), nil)
	_, err := w.stream.writeParts(flags, [][]byte{w.begun, more})
	if err == nil && end {
		w.stream.sent()
	}
	return err
}
