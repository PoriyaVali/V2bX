package h2tunnel

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Acceptor accepts connections until it is closed, and then closes them all.
type Acceptor struct {
	mu     sync.Mutex
	closed bool
	open   map[io.Closer]struct{} // listeners and connections
}

// Serve gives serve each connection that l accepts, on a goroutine of its own,
// and closes it when serve returns. It returns when l ends.
func (a *Acceptor) Serve(l net.Listener, serve func(net.Conn)) error {
	if !a.track(l) {
		return net.ErrClosed
	}
	defer a.close(l)
	var delay time.Duration
	for {
		c, err := l.Accept()
		if err == nil {
			delay = 0
			go func() {
				if a.track(c) {
					defer a.close(c)
					serve(c)
				}
			}()
			continue
		}
		var temporary interface{ Temporary() bool }
		if errors.Is(err, net.ErrClosed) || a.isClosed() || !errors.As(err, &temporary) || !temporary.Temporary() {
			return err
		}
		delay = min(max(2*delay, 5*time.Millisecond), time.Second)
		time.Sleep(delay)
	}
}

// Close closes the listeners and all connections.
func (a *Acceptor) Close() error {
	a.mu.Lock()
	open := a.open
	a.closed, a.open = true, nil
	a.mu.Unlock()
	for c := range open {
		if _, ok := c.(net.Listener); ok {
			_ = c.Close()
		} else {
			go c.Close() // TLS says goodbye, for which it may have to wait
		}
	}
	return nil
}

func (a *Acceptor) isClosed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.closed
}

// track has Close close c as well, or does so at once if it was called before.
func (a *Acceptor) track(c io.Closer) bool {
	a.mu.Lock()
	closed := a.closed
	if !closed {
		if a.open == nil {
			a.open = map[io.Closer]struct{}{}
		}
		a.open[c] = struct{}{}
	}
	a.mu.Unlock()
	if closed {
		_ = c.Close()
	}
	return !closed
}

func (a *Acceptor) close(c io.Closer) {
	a.mu.Lock()
	delete(a.open, c)
	a.mu.Unlock()
	_ = c.Close()
}

// ClientSentHTTP has whoever takes a TLS server for one without TLS hear what
// net/http tells them, given why the handshake failed.
func ClientSentHTTP(handshake error) {
	var record tls.RecordHeaderError
	if !errors.As(handshake, &record) || record.Conn == nil {
		return
	}
	switch string(record.RecordHeader[:]) {
	case "GET /", "HEAD ", "POST ", "PUT /", "OPTIO":
		_, _ = io.WriteString(record.Conn, "HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n")
	}
}
