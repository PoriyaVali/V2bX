package h2tunnel

import (
	"io"
	"net/http"
	"net/url"
	"time"
)

// ServeHTTP has h answer the request, as an ordinary web server would.
func (s *Stream) ServeHTTP(h http.Handler) {
	target, err := url.ParseRequestURI(s.Path)
	if s.Method == http.MethodConnect {
		target, err = &url.URL{Host: s.Authority}, nil
	}
	if err != nil {
		_ = s.Respond(http.StatusBadRequest, nil, true)
		return
	}
	w := &response{stream: s, header: http.Header{}}
	h.ServeHTTP(w, &http.Request{
		Method: s.Method, URL: target, RequestURI: s.Path, Host: s.Authority, Header: s.Header,
		Proto: "HTTP/2.0", ProtoMajor: 2, ContentLength: s.declared, Body: io.NopCloser(s),
		RemoteAddr: s.RemoteAddr().String(),
	})
	w.finish()
}

type response struct {
	stream *Stream
	header http.Header
	status int
	sent   bool // the header is; it waits for a body, or for the answer's end
}

func (w *response) Header() http.Header { return w.header }

func (w *response) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
}

func (w *response) Write(p []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	if w.stream.Method == http.MethodHead || w.status == http.StatusNoContent || w.status == http.StatusNotModified {
		return len(p), nil
	}
	if len(p) == 0 {
		return 0, nil
	}
	if !w.sent {
		if err := w.send(false); err != nil {
			return 0, err
		}
	}
	return w.stream.Write(p)
}

func (w *response) send(end bool) error {
	w.sent = true
	if w.header.Get("Date") == "" {
		w.header.Set("Date", time.Now().UTC().Format(http.TimeFormat))
	}
	return w.stream.Respond(w.status, w.header, end)
}

func (w *response) finish() {
	w.WriteHeader(http.StatusOK)
	if !w.sent {
		_ = w.send(true)
		return
	}
	_ = w.stream.CloseWrite()
}
