package grpctunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/buf"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
)

// hunk is what clients send and expect: one or, in TunMulti, more data fields.
type hunk [][]byte

// codec does what the generated code of the clients does.
type codec struct{}

func (codec) Name() string { return "proto" }

func (codec) Marshal(v any) (mem.BufferSlice, error) {
	var b []byte
	for _, p := range *v.(*hunk) {
		b = protowire.AppendBytes(protowire.AppendTag(b, 1, protowire.BytesType), p)
	}
	return mem.BufferSlice{mem.SliceBuffer(b)}, nil
}

func (codec) Unmarshal(data mem.BufferSlice, v any) error {
	h := v.(*hunk)
	*h = nil
	for b := data.Materialize(); len(b) > 0; {
		number, kind, n := protowire.ConsumeTag(b)
		if n < 0 || number != 1 || kind != protowire.BytesType {
			return fmt.Errorf("not a field with data: %v, %v, %d", number, kind, n)
		}
		p, m := protowire.ConsumeBytes(b[n:])
		if m < 0 {
			return protowire.ParseError(m)
		}
		*h = append(*h, p)
		b = b[n+m:]
	}
	return nil
}

var _ encoding.CodecV2 = codec{}

func serve(t testing.TB, s *Server) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Serve(l)
	}()
	t.Cleanup(func() {
		_ = s.Close()
		<-done
	})
	return l.Addr().String()
}

func secured(t testing.TB) (func(context.Context, net.Conn) (net.Conn, error), credentials.TransportCredentials) {
	t.Helper()
	secure := httptest.NewTLSServer(nil)
	config := secure.TLS.Clone()
	secure.Close()
	config.NextProtos = []string{"h2"}
	return func(ctx context.Context, c net.Conn) (net.Conn, error) {
		conn := tls.Server(c, config)
		return conn, conn.HandshakeContext(ctx)
	}, credentials.NewTLS(&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
}

func dial(t testing.TB, address string, options ...grpc.DialOption) *grpc.ClientConn {
	t.Helper()
	c, err := grpc.NewClient("passthrough:///"+address, append([]grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithDefaultCallOptions(grpc.ForceCodecV2(codec{})),
	}, options...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func call(t testing.TB, ctx context.Context, c *grpc.ClientConn, path string) grpc.ClientStream {
	t.Helper()
	s, err := c.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true}, path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var paths = []string{"/GunService/Tun", "/GunService/TunMulti"}

func echo(c *Conn) {
	defer c.Close()
	_, _ = io.Copy(struct{ io.Writer }{c}, struct{ io.Reader }{c})
}

// echoChunks is echo in the ways the cores read and write.
func echoChunks(c *Conn) {
	defer c.Close()
	for {
		first, err := c.ReadChunk(true)
		if err != nil {
			return
		}
		second, _ := c.ReadChunk(false)
		if second == nil {
			if err = c.WriteBuffer(first); err != nil {
				return
			}
			continue
		}
		err = c.WriteParts(first.Bytes(), nil, second.Bytes())
		first.Release()
		second.Release()
		if err != nil {
			return
		}
		b := buf.NewSize(1000)
		if err = c.ReadBuffer(b); err == nil {
			err = c.WriteBuffer(b)
		} else {
			b.Release()
		}
		if err != nil {
			return
		}
	}
}

func TestCallsCarryEverythingBothWays(t *testing.T) {
	handshake, credentials := secured(t)
	sent := make([]byte, 6<<20)
	for i := range sent {
		sent[i] = byte(rand.Uint32())
	}
	for _, secure := range []bool{false, true} {
		for name, handle := range map[string]func(*Conn){"bytes": echo, "chunks": echoChunks} {
			for _, path := range paths {
				t.Run(fmt.Sprintf("TLS=%v/%s%s", secure, name, path), func(t *testing.T) {
					t.Parallel()
					s, options := &Server{Paths: paths, Handle: handle}, []grpc.DialOption(nil)
					if secure {
						s.Handshake = handshake
						options = append(options, grpc.WithTransportCredentials(credentials))
					}
					stream := call(t, t.Context(), dial(t, serve(t, s), options...), path)
					go func() {
						for left := sent; len(left) > 0; {
							var h hunk
							for range 1 + rand.IntN(3) {
								size := min(rand.IntN(40000), len(left))
								if rand.IntN(4) == 0 {
									size = min(rand.IntN(3), len(left))
								}
								h = append(h, left[:size])
								left = left[size:]
								if path == paths[0] {
									break
								}
							}
							if err := stream.SendMsg(&h); err != nil {
								t.Error(err)
								return
							}
						}
						_ = stream.CloseSend()
					}()
					var got []byte
					for {
						var h hunk
						if err := stream.RecvMsg(&h); err != nil {
							if err != io.EOF {
								t.Error("the call ended with", err)
							}
							break
						}
						if len(h) != 1 {
							t.Fatal(len(h), "fields in a message")
						}
						got = append(got, h[0]...)
					}
					if !bytes.Equal(got, sent) {
						t.Errorf("%d bytes came back of %d, and they are not the same", len(got), len(sent))
					}
				})
			}
		}
	}
}

// answers is what a server says to a request, in full.
func answers(t *testing.T, address string, fields ...string) (all []string) {
	t.Helper()
	c, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err = io.WriteString(c, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	f := http2.NewFramer(c, c)
	f.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	var block bytes.Buffer
	e := hpack.NewEncoder(&block)
	for i := 0; i < len(fields); i += 2 {
		_ = e.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]})
	}
	if err = errors.Join(f.WriteSettings(), f.WriteHeaders(http2.HeadersFrameParam{
		StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true,
	}), f.WriteData(1, true, nil)); err != nil {
		t.Fatal(err)
	}
	for {
		frame, err := f.ReadFrame()
		if err != nil {
			t.Fatalf("%q: after %q: %v", fields, all, err)
		}
		if frame.Header().StreamID != 1 {
			continue
		}
		switch frame := frame.(type) {
		case *http2.MetaHeadersFrame:
			for _, field := range frame.Fields {
				if field.Name != "date" {
					all = append(all, field.Name+": "+field.Value)
				}
			}
			if frame.StreamEnded() {
				return all
			}
		case *http2.RSTStreamFrame:
			return append(all, "reset "+frame.ErrCode.String())
		default:
			all = append(all, frame.Header().Type.String())
		}
	}
}

// greeted is what a server says before it was asked anything.
func greeted(t *testing.T, address string) string {
	t.Helper()
	c, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	framer := http2.NewFramer(c, c)
	_, _ = io.WriteString(c, http2.ClientPreface)
	_ = framer.WriteSettings()
	_ = framer.WritePing(false, [8]byte{})
	var all []string
	for {
		f, err := framer.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if ping, ok := f.(*http2.PingFrame); ok && ping.IsAck() {
			return strings.Join(all, "\n")
		}
		all = append(all, f.Header().String())
		if s, ok := f.(*http2.SettingsFrame); ok {
			_ = s.ForeachSetting(func(s http2.Setting) error { all = append(all, s.String()); return nil })
		}
	}
}

// What a stranger is told must not tell this server from the one that other
// nodes run.
func TestRefusalsAreThoseOfGRPC(t *testing.T) {
	names := grpc.NewServer(grpc.ForceServerCodecV2(codec{}))
	desc := &grpc.ServiceDesc{ServiceName: "a/b.Gun Service", HandlerType: (*any)(nil)}
	for _, method := range []string{"Tun", "TunMulti"} {
		desc.Streams = append(desc.Streams, grpc.StreamDesc{StreamName: method, ServerStreams: true, ClientStreams: true, Handler: func(_ any, s grpc.ServerStream) error {
			var h hunk
			for s.RecvMsg(&h) == nil {
			}
			return nil
		}})
	}
	names.RegisterService(desc, struct{}{})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = names.Serve(l) }()
	defer names.Stop()
	address := serve(t, &Server{Paths: []string{"/a/b.Gun Service/Tun", "/a/b.Gun Service/TunMulti"}, Handle: echo})
	if got, want := greeted(t, address), greeted(t, l.Addr().String()); got != want {
		t.Errorf("the first words are\n%s\nand those of grpc\n%s", got, want)
	}

	for _, test := range []struct{ method, path, contentType string }{
		{"POST", "/a/b.Gun Service/Tun", "application/grpc"}, // is served
		{"POST", "/a/b.Gun Service/Tun", "application/grpc+proto"},
		{"POST", "/a/b.Gun Service/Tun", "application/grpc;proto"},
		{"POST", "/a/b.Gun Service/Tun", "application/grpc+"},
		{"POST", "/a/b.Gun Service/Tun", "Application/gRPC+Proto"},
		{"POST", "/a/b.Gun Service/Tun", "application/grpcs"},
		{"POST", "/a/b.Gun Service/Tun", "text/html"},
		{"POST", "/a/b.Gun Service/Tun", ""},
		{"GET", "/a/b.Gun Service/Tun", "application/grpc"},
		{"GET", "/a/b.Gun Service/Tun", "application/grpc+proto"},
		{"GET", "/", ""},
		{"POST", "/a/b.Gun Service/Other", "application/grpc"},
		{"POST", "/a/b.Gun Service/50%\u00e9\n", "application/grpc"},
		{"POST", "/other.Service/Tun", "application/grpc"},
		{"POST", "/other.Service/Tun", "application/grpc+proto"},
		{"POST", "/", "application/grpc"},
		{"POST", "/Tun", "application/grpc"},
		{"POST", "Tun", "application/grpc"},
		{"POST", "*", "application/grpc"},
	} {
		fields := []string{":method", test.method, ":scheme", "http", ":authority", "a", ":path", test.path, "te", "trailers"}
		if test.contentType != "" {
			fields = append(fields, "content-type", test.contentType)
		}
		want, got := answers(t, l.Addr().String(), fields...), answers(t, address, fields...)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s %s %q:\n%q, grpc:\n%q", test.method, test.path, test.contentType, got, want)
		}
	}
}

func TestClientsMayEscapeTheNameOfTheService(t *testing.T) {
	c := dial(t, serve(t, &Server{Paths: []string{"/my%20service/a+b/Tun"}, Handle: echo}))
	for path, want := range map[string]codes.Code{
		"/my%20service/a+b/Tun": codes.OK, "/my service/a+b/Tun": codes.OK, "/my%20service%2Fa%2Bb/Tun": codes.OK,
		"/my%20service/a+b/tun": codes.Unimplemented, "/my+service/a+b/Tun": codes.Unimplemented,
	} {
		s := call(t, t.Context(), c, path)
		_ = s.SendMsg(&hunk{[]byte("x")})
		_ = s.CloseSend()
		var h hunk
		err := s.RecvMsg(&h)
		if err == nil {
			if err = s.RecvMsg(&h); err == io.EOF {
				err = nil
			}
		}
		if status.Code(err) != want {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func TestHowAConnectionEnds(t *testing.T) {
	conns := make(chan *Conn, 1)
	address := serve(t, &Server{Paths: paths, Handle: func(c *Conn) { conns <- c }})
	client := dial(t, address)
	begin := func() (grpc.ClientStream, context.CancelFunc, *Conn) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		s := call(t, ctx, client, paths[0])
		if err := s.SendMsg(&hunk{[]byte("hello")}); err != nil {
			t.Fatal(err)
		}
		c := <-conns
		b := make([]byte, 100)
		if n, err := c.Read(b); err != nil || string(b[:n]) != "hello" {
			t.Fatalf("%q, %v", b[:n], err)
		}
		return s, cancel, c
	}

	t.Run("the client has sent everything", func(t *testing.T) {
		s, cancel, c := begin()
		defer cancel()
		_ = s.CloseSend()
		if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Error(n, err)
		}
		if _, err := c.Write([]byte("bye")); err != nil {
			t.Error("the answer after it:", err)
		}
		_ = c.Close()
		var h hunk
		if err := s.RecvMsg(&h); err != nil || string(h[0]) != "bye" {
			t.Error(h, err)
		}
		if err := s.RecvMsg(&h); err != io.EOF {
			t.Error("the call ended with", err)
		}
	})
	t.Run("the client goes away", func(t *testing.T) {
		_, cancel, c := begin()
		time.AfterFunc(20*time.Millisecond, cancel)
		if n, err := c.Read(make([]byte, 1)); n != 0 || errors.Is(err, io.EOF) || !errors.Is(err, net.ErrClosed) {
			t.Error(n, err)
		}
		if _, err := c.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
			t.Error("a write after it:", err)
		}
	})
	t.Run("the node closes it", func(t *testing.T) {
		s, cancel, c := begin()
		defer cancel()
		_ = c.Close()
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Error("a read after it:", err)
		}
		if _, err := c.Write([]byte("late")); !errors.Is(err, net.ErrClosed) {
			t.Error("a write after it:", err)
		}
		if err := s.RecvMsg(new(hunk)); err != io.EOF {
			t.Error("the client was told", err)
		}
	})
	t.Run("a deadline", func(t *testing.T) {
		s, cancel, c := begin()
		defer cancel()
		_ = c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		var timeout net.Error
		if _, err := c.Read(make([]byte, 1)); !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Error(err)
		}
		_ = c.SetReadDeadline(time.Time{})
		_ = s.SendMsg(&hunk{[]byte("more")})
		b := make([]byte, 10)
		if n, err := c.Read(b); string(b[:n]) != "more" {
			t.Errorf("after it: %q, %v", b[:n], err)
		}
		_ = c.Close()
	})
	t.Run("nonsense", func(t *testing.T) {
		s, cancel, c := begin()
		defer cancel()
		_ = s.SendMsg(&hunk{[]byte("fine")})
		done := make(chan error)
		go func() {
			b, err := io.ReadAll(c)
			if string(b) != "fine" {
				t.Errorf("%q", b)
			}
			done <- err
		}()
		_ = s.CloseSend()
		if err := <-done; err != nil {
			t.Error(err)
		}
		_ = c.Close()
	})
}

// A relay in front of a node opens the connections of all users as calls on one.
func TestManyCallsOnOneConnection(t *testing.T) {
	const calls = 3000
	var mu sync.Mutex
	addresses := map[string]bool{}
	c := dial(t, serve(t, &Server{Paths: paths, Handle: func(c *Conn) {
		mu.Lock()
		addresses[c.RemoteAddr().String()] = true
		mu.Unlock()
		go echo(c)
	}}))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	streams := make([]grpc.ClientStream, calls)
	for i := range streams {
		streams[i] = call(t, ctx, c, paths[i%2])
	}
	var all sync.WaitGroup
	for i, s := range streams {
		all.Go(func() {
			for round := range 3 {
				want := fmt.Sprintf("%d of call %d", round, i)
				if err := s.SendMsg(&hunk{[]byte(want)}); err != nil {
					t.Error(err)
					return
				}
				var h hunk
				if err := s.RecvMsg(&h); err != nil || string(bytes.Join(h, nil)) != want {
					t.Errorf("%q instead of %q, %v", h, want, err)
					return
				}
			}
			if i%3 != 0 { // the others are closed by the deadline's cancel
				_ = s.CloseSend()
				if err := s.RecvMsg(new(hunk)); err != io.EOF {
					t.Error(err)
				}
			}
		})
	}
	all.Wait()
	if len(addresses) != 1 {
		t.Error(len(addresses), "connections")
	}
}

// Most calls end while the other side still sends.
func TestCallsThatAreCutShortLeaveTheOthersAlone(t *testing.T) {
	c := dial(t, serve(t, &Server{Paths: paths, Handle: func(c *Conn) {
		if c.Header().Get("Cut") != "" {
			_, _ = c.Read(make([]byte, 1))
			_ = c.Close()
			return
		}
		echo(c)
	}}))
	kept := call(t, t.Context(), c, paths[0])
	data := make([]byte, 30000)
	for i := range 3000 {
		ctx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(t.Context(), "cut", "yes"))
		s := call(t, ctx, c, paths[0])
		for s.SendMsg(&hunk{data}) == nil && i%2 == 0 {
		}
		cancel()
	}
	if err := kept.SendMsg(&hunk{[]byte("still here")}); err != nil {
		t.Fatal(err)
	}
	var h hunk
	if err := kept.RecvMsg(&h); err != nil || string(h[0]) != "still here" {
		t.Error(h, err)
	}
}

func TestClosingTheServerEndsEverything(t *testing.T) {
	before := runtime.NumGoroutine()
	handshake, credentials := secured(t)
	conns := make(chan *Conn, 10)
	s := &Server{Paths: paths, Handshake: handshake, Handle: func(c *Conn) { conns <- c }}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- s.Serve(l) }()
	var clients []*grpc.ClientConn
	for range 5 {
		client := dial(t, l.Addr().String(), grpc.WithTransportCredentials(credentials))
		clients = append(clients, client)
		call(t, t.Context(), client, paths[0])
	}
	silent, err := net.Dial("tcp", l.Addr().String()) // which never begins with TLS
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	var open []*Conn
	for range 5 {
		open = append(open, <-conns)
	}
	_ = s.Close()
	if err := <-served; !errors.Is(err, net.ErrClosed) {
		t.Error("Serve returned", err)
	}
	for _, c := range open {
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
		_ = c.Close()
	}
	_ = silent.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := silent.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "timeout") {
		t.Error("a connection in its handshake:", err)
	}
	if err := s.Serve(l); !errors.Is(err, net.ErrClosed) {
		t.Error("Serve after Close returned", err)
	}
	for _, c := range clients {
		_ = c.Close()
	}
	for deadline := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			stacks := make([]byte, 1<<20)
			t.Fatalf("%d goroutines, %d before:\n%s", runtime.NumGoroutine(), before, stacks[:runtime.Stack(stacks, true)])
		}
	}
}

// pipes is a listener without a network, which synctest cannot wait for.
type pipes chan net.Conn

func (p pipes) Accept() (net.Conn, error) {
	if c, ok := <-p; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (p pipes) Close() error   { return nil }
func (p pipes) Addr() net.Addr { return &net.TCPAddr{} }

func (p pipes) dial() net.Conn {
	client, server := net.Pipe()
	p <- server
	return client
}

func TestConnectionsWithoutCallsEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := make(pipes)
		s := &Server{Paths: paths, Handle: echo}
		go func() { _ = s.Serve(l) }()
		defer func() { close(l); _ = s.Close() }()
		// ends is how long a connection lasts if its client only reads.
		ends := func(c net.Conn) time.Duration {
			begun := time.Now()
			_, _ = io.Copy(io.Discard, c)
			return time.Since(begun).Round(time.Second)
		}
		if took := ends(l.dial()); took != handshakeTimeout {
			t.Error("a client that says nothing is served for", took)
		}
		c := l.dial()
		go func() {
			_, _ = io.WriteString(c, http2.ClientPreface)
			_ = http2.NewFramer(c, nil).WriteSettings()
		}()
		if took := ends(c); took != idleStranger {
			t.Error("a client without a call is served for", took)
		}
		for path, want := range map[string]time.Duration{paths[0]: idleUser, "/another/Tun": idleStranger} {
			client := dial(t, "pipe", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return l.dial(), nil }))
			s := call(t, t.Context(), client, path)
			say := func() error { return errors.Join(s.SendMsg(&hunk{[]byte("x")}), s.RecvMsg(new(hunk))) }
			if err := say(); path != paths[0] {
				if status.Code(err) != codes.Unimplemented {
					t.Error(err)
				}
			} else {
				time.Sleep(3 * idleUser)
				if err = errors.Join(err, say()); err != nil {
					t.Error("a call that was quiet for long:", err)
				}
				_ = s.CloseSend()
				if err = s.RecvMsg(new(hunk)); err != io.EOF {
					t.Error(err)
				}
			}
			begun := time.Now()
			for client.GetState() == connectivity.Ready && client.WaitForStateChange(t.Context(), connectivity.Ready) {
			}
			if took := time.Since(begun).Round(time.Second); took != want {
				t.Errorf("after a call to %s the connection lasts %v", path, took)
			}
			_ = client.Close()
		}
	})
}

// Clients behind a NAT that forgets them are asked whether they are there, if
// the node is set so.
func TestClientsAreAskedWhetherTheyAreThere(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := make(pipes)
		conns := make(chan *Conn, 1)
		s := &Server{Paths: paths, PingAfter: time.Minute, PingTimeout: 10 * time.Second, Handle: func(c *Conn) { conns <- c }}
		go func() { _ = s.Serve(l) }()
		defer func() { close(l); _ = s.Close() }()
		var raw *deaf
		client := dial(t, "pipe", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			raw = &deaf{Conn: l.dial()}
			return raw, nil
		}), grpc.WithKeepaliveParams(keepalive.ClientParameters{}))
		call(t, t.Context(), client, paths[0])
		c := <-conns
		time.Sleep(time.Hour) // the client answers
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := c.Read(make([]byte, 1)); errors.Is(err, net.ErrClosed) {
			t.Fatal("a client that answers was given up:", err)
		}
		_ = c.SetReadDeadline(time.Time{})
		raw.mute()
		begun := time.Now()
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
		if took := time.Since(begun); took < 10*time.Second || took > 71*time.Second {
			t.Error("a client that is gone was given up after", took)
		}
		_ = c.Close()
		_ = client.Close()
	})
}

// deaf is a connection whose client disappears without a word.
type deaf struct {
	net.Conn
	mu   sync.Mutex
	gone bool
}

func (d *deaf) mute() {
	d.mu.Lock()
	d.gone = true
	d.mu.Unlock()
}

func (d *deaf) Write(p []byte) (int, error) {
	d.mu.Lock()
	gone := d.gone
	d.mu.Unlock()
	if gone {
		return len(p), nil
	}
	return d.Conn.Write(p)
}

func TestTheClientsHeaderIsThere(t *testing.T) {
	headers := make(chan http.Header, 1)
	c := dial(t, serve(t, &Server{Paths: paths, Handle: func(c *Conn) {
		headers <- c.Header()
		if c.Carrier().RemoteAddr() != c.RemoteAddr() && c.Carrier().RemoteAddr().String() != c.RemoteAddr().String() {
			t.Error(c.Carrier().RemoteAddr(), c.RemoteAddr())
		}
		_ = c.Close()
	}}), grpc.WithUserAgent("client"))
	call(t, metadata.AppendToOutgoingContext(t.Context(), "x-forwarded-for", "192.0.2.1"), c, paths[0])
	if h := <-headers; h.Get("X-Forwarded-For") != "192.0.2.1" || !strings.HasPrefix(h.Get("User-Agent"), "client") {
		t.Error(h)
	}
}
