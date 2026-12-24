package vmess

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/sing/common/buf"
	E "github.com/metacubex/sing/common/exceptions"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

const muxTestTimeout = 10 * time.Second

// muxTestClient is the client's end of a mux connection, frame by frame.
type muxTestClient struct {
	t testing.TB
	net.Conn
	ended chan error // what HandleMuxConnection returned
}

type muxTestStream struct {
	net.Conn
	N.PacketConn
	destination M.Socksaddr
}

func (s *muxTestStream) Close() error {
	if s.Conn != nil {
		return s.Conn.Close()
	}
	return s.PacketConn.Close()
}

type muxTestHandler chan *muxTestStream

func (h muxTestHandler) handler() testHandler {
	return testHandler{
		connection: func(_ context.Context, conn net.Conn, destination M.Socksaddr) {
			h <- &muxTestStream{Conn: conn, destination: destination}
		},
		packetConnection: func(_ context.Context, conn N.PacketConn, destination M.Socksaddr) {
			h <- &muxTestStream{PacketConn: conn, destination: destination}
		},
	}
}

// next is the stream the handler got next.
func (h muxTestHandler) next(t testing.TB) *muxTestStream {
	t.Helper()
	select {
	case stream := <-h:
		return stream
	case <-time.After(muxTestTimeout):
		t.Fatal("the server opened no stream")
		return nil
	}
}

func dialMux(t testing.TB, wrap ...func(net.Conn) net.Conn) (*muxTestClient, muxTestHandler) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range wrap {
		accepted = w(accepted)
	}
	handler := make(muxTestHandler, 16)
	client := &muxTestClient{t: t, Conn: conn, ended: make(chan error, 1)}
	go func() {
		err := serveTestMux(accepted, handler.handler())
		accepted.Close()
		client.ended <- err
	}()
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(2 * muxTestTimeout))
	return client, handler
}

var (
	muxTestSite = M.ParseSocksaddrHostPort("192.0.2.1", 443)
	muxTestDNS  = M.ParseSocksaddrHostPort("192.0.2.53", 53)
)

// muxTestFrame is a frame as Xray's client writes it.
func muxTestFrame(id uint16, status byte, option byte, network byte, destination M.Socksaddr, data []byte) []byte {
	meta := binary.BigEndian.AppendUint16(nil, id)
	meta = append(meta, status, option)
	if network != 0 {
		address := buf.New()
		defer address.Release()
		if err := AddressSerializer.WriteAddrPort(address, destination); err != nil {
			panic(err)
		}
		meta = append(append(meta, network), address.Bytes()...)
	}
	frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(meta))), meta...)
	if option&OptionData != 0 {
		frame = append(binary.BigEndian.AppendUint16(frame, uint16(len(data))), data...)
	}
	return frame
}

func (c *muxTestClient) send(frames ...[]byte) {
	c.t.Helper()
	if _, err := c.Write(bytes.Join(frames, nil)); err != nil {
		c.t.Fatal(err)
	}
}

type muxReceived struct {
	id             uint16
	status, option byte
	source         M.Socksaddr
	data           []byte
}

func (c *muxTestClient) receive() (f muxReceived, err error) {
	var length uint16
	if err = binary.Read(c, binary.BigEndian, &length); err != nil {
		return
	}
	meta := make([]byte, length)
	if _, err = io.ReadFull(c, meta); err != nil {
		return
	}
	f.id, f.status, f.option = binary.BigEndian.Uint16(meta), meta[2], meta[3]
	if len(meta) > 4 {
		if meta[4] != NetworkUDP {
			return f, E.New("network ", meta[4])
		}
		rest := bytes.NewReader(meta[5:])
		if f.source, err = AddressSerializer.ReadAddrPort(rest); err != nil {
			return
		}
		if rest.Len() > 0 {
			return f, E.New(rest.Len(), " bytes behind the address")
		}
	}
	if f.option&OptionData != 0 {
		if err = binary.Read(c, binary.BigEndian, &length); err != nil {
			return
		}
		f.data = make([]byte, length)
		_, err = io.ReadFull(c, f.data)
	}
	return
}

func (c *muxTestClient) mustReceive() muxReceived {
	c.t.Helper()
	f, err := c.receive()
	if err != nil {
		c.t.Fatal(err)
	}
	return f
}

// muxWithin fails the test if f takes as long as a stuck stream would.
func muxWithin(t testing.TB, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(muxTestTimeout):
		stacks := make([]byte, 1<<20)
		t.Fatalf("%s: still waiting\n%s", what, stacks[:runtime.Stack(stacks, true)])
	}
}

// A client that ends a stream has forgotten it: Xray's answers every frame
// that still comes for it with another end. The rest of a download used to be
// fetched, sent and billed all the same.
func TestMuxAStreamTheClientEndsTakesNoMoreData(t *testing.T) {
	client, handler := dialMux(t)
	client.send(muxTestFrame(1, StatusNew, OptionData, NetworkTCP, muxTestSite, []byte("GET /")))
	stream := handler.next(t)
	sent := make(chan int, 1)
	go func() {
		total, piece := 0, make([]byte, 16<<10)
		for total < 1<<30 {
			n, err := stream.Conn.Write(piece)
			if err != nil {
				break
			}
			total += n
		}
		sent <- total
	}()
	client.mustReceive()
	client.send(muxTestFrame(1, StatusEnd, 0, 0, M.Socksaddr{}, nil))
	go io.Copy(io.Discard, client)
	select {
	case total := <-sent:
		if total == 1<<30 {
			t.Fatal("the whole gigabyte was sent to a client that had left")
		}
		t.Log("sent ", total>>10, " KB")
	case <-time.After(muxTestTimeout):
		t.Fatal("still sending to a client that has left")
	}
}

// What the client sent before the end still goes to the destination: an app
// that connects, writes and closes.
func TestMuxAStreamDeliversWhatCameBeforeItsEnd(t *testing.T) {
	client, handler := dialMux(t)
	var want []byte
	frames := [][]byte{muxTestFrame(1, StatusNew, 0, NetworkTCP, muxTestSite, nil)}
	for i := range 40 {
		piece := bytes.Repeat([]byte{byte(i)}, 1000+i)
		want = append(want, piece...)
		frames = append(frames, muxTestFrame(1, StatusKeep, OptionData, 0, M.Socksaddr{}, piece))
	}
	client.send(append(frames, muxTestFrame(1, StatusEnd, 0, 0, M.Socksaddr{}, nil))...)
	stream := handler.next(t)
	time.Sleep(50 * time.Millisecond) // the dial
	var got []byte
	muxWithin(t, "reading the upload", func() {
		piece := make([]byte, 1500)
		for {
			n, err := stream.Conn.Read(piece)
			got = append(got, piece[:n]...)
			if err != nil {
				return
			}
		}
	})
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes of %d", len(got), len(want))
	}
	// The client knows; it is not told.
	stream.Close()
	client.send(muxTestFrame(2, StatusNew, OptionData, NetworkTCP, muxTestSite, []byte("hello")))
	second := handler.next(t)
	if _, err := second.Conn.Write([]byte("answer")); err != nil {
		t.Fatal(err)
	}
	if f := client.mustReceive(); f.id != 2 || string(f.data) != "answer" {
		t.Fatalf("got %+v", f)
	}
}

// Frames for streams the server does not know are answered, by one goroutine:
// it was one for each frame, and they stayed for as long as the client did not
// read.
func TestMuxUnknownStreamsStartNoGoroutineEach(t *testing.T) {
	client, _ := dialMux(t)
	client.SetDeadline(time.Now().Add(3 * time.Second))
	before := runtime.NumGoroutine()
	var burst []byte
	for i := range 4096 {
		burst = append(burst, muxTestFrame(uint16(i), StatusKeep, OptionData, 0, M.Socksaddr{}, []byte("x"))...)
	}
	for range 400 {
		if _, err := client.Write(burst); err != nil {
			break // the server gave up on this client
		}
	}
	if n := runtime.NumGoroutine() - before; n > 50 {
		t.Fatalf("%d goroutines wait for a client that reads nothing", n)
	}
}

func TestMuxUnknownStreamIsAnswered(t *testing.T) {
	client, _ := dialMux(t)
	client.send(muxTestFrame(7, StatusKeep, OptionData, 0, M.Socksaddr{}, []byte("x")))
	if f := client.mustReceive(); f.id != 7 || f.status != StatusEnd {
		t.Fatalf("got %+v", f)
	}
}

// A second stream with the ID of the first one replaced it, and nobody ended
// the first: its goroutines and its connection stayed.
func TestMuxAStreamWithAnotherOnesIDEndsIt(t *testing.T) {
	client, handler := dialMux(t)
	client.send(muxTestFrame(1, StatusNew, OptionData, NetworkTCP, muxTestSite, []byte("one")))
	first := handler.next(t)
	client.send(muxTestFrame(1, StatusNew, OptionData, NetworkTCP, muxTestSite, []byte("two")))
	second := handler.next(t)
	muxWithin(t, "reading the first stream", func() {
		got, _ := io.ReadAll(first.Conn)
		if string(got) != "one" {
			t.Errorf("the first stream got %q", got)
		}
	})
	if _, err := first.Conn.Write([]byte("late")); err == nil {
		t.Error("the first stream can still answer on the second one's ID")
	}
	first.Close()
	client.send(muxTestFrame(1, StatusKeep, OptionData, 0, M.Socksaddr{}, []byte("three")))
	got := make([]byte, 8)
	muxWithin(t, "reading the second stream", func() {
		if _, err := io.ReadFull(second.Conn, got); err != nil {
			t.Error(err)
		}
	})
	if string(got) != "twothree" {
		t.Fatalf("the second stream got %q", got)
	}
}

// All streams end with their connection, those of its last moment too.
func TestMuxStreamsEndWithTheirConnection(t *testing.T) {
	for range 200 {
		client, handler := dialMux(t)
		const streams = 8
		var frames [][]byte
		for i := range streams {
			if i%2 == 0 {
				frames = append(frames, muxTestFrame(uint16(i), StatusNew, OptionData, NetworkTCP, muxTestSite, []byte("x")))
			} else {
				frames = append(frames, muxTestFrame(uint16(i), StatusNew, OptionData, NetworkUDP, muxTestDNS, []byte("x")))
			}
		}
		client.send(frames...)
		client.Close()
		muxWithin(t, "the connection's end", func() { <-client.ended })
		for range streams {
			stream := handler.next(t)
			muxWithin(t, "a stream's end", func() {
				if stream.Conn != nil {
					io.Copy(io.Discard, stream.Conn)
					return
				}
				for {
					buffer := buf.NewPacket()
					_, err := stream.ReadPacket(buffer)
					buffer.Release()
					if err != nil {
						return
					}
				}
			})
			if stream.Conn != nil {
				if _, err := stream.Conn.Write([]byte("x")); err == nil {
					t.Fatal("a stream of a lost connection takes data")
				}
			}
			stream.Close()
		}
	}
}

// muxResponseConn is a connection whose first write carries the response of
// the protocol under mux.cool, as VLESS's and VMess's do.
type muxResponseConn struct {
	net.Conn
	responseWritten bool
}

func (c *muxResponseConn) Write(p []byte) (int, error) {
	if !c.responseWritten {
		c.responseWritten = true
		if _, err := c.Conn.Write([]byte("response")); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(p)
}

func (c *muxResponseConn) FrontHeadroom() int {
	if c.responseWritten {
		return 0
	}
	return 8
}

// The frames of streams that answer at the same time are whole, and so is the
// response in front of the first of them.
func TestMuxStreamsAnswerAtTheSameTime(t *testing.T) {
	for range 30 {
		client, handler := dialMux(t, func(conn net.Conn) net.Conn { return &muxResponseConn{Conn: conn} })
		const streams, writes = 6, 40
		var frames [][]byte
		for i := range streams {
			network, destination := byte(NetworkTCP), muxTestSite
			if i%2 == 1 {
				network, destination = NetworkUDP, muxTestDNS
			}
			frames = append(frames, muxTestFrame(uint16(i), StatusNew, OptionData, network, destination, []byte{byte(i)}))
		}
		client.send(frames...)
		var writers sync.WaitGroup
		for range streams {
			stream := handler.next(t)
			writers.Add(1)
			go func() {
				defer writers.Done()
				defer stream.Close()
				first := make([]byte, 1)
				if stream.Conn != nil {
					io.ReadFull(stream.Conn, first)
				} else {
					buffer := buf.NewPacket()
					stream.ReadPacket(buffer)
					copy(first, buffer.Bytes())
					buffer.Release()
				}
				for i := range writes {
					data := bytes.Repeat(first, 100*(i%30)+1)
					buffer := buf.NewSize(1024 + len(data))
					buffer.Resize(1024, 0)
					buffer.Write(data)
					switch {
					case stream.Conn == nil:
						if err := stream.WritePacket(buffer, muxTestDNS); err != nil {
							t.Error(err)
						}
					case i%2 == 0:
						if _, err := stream.Conn.Write(data); err != nil {
							t.Error(err)
						}
						buffer.Release()
					default:
						if err := stream.Conn.(N.ExtendedWriter).WriteBuffer(buffer); err != nil {
							t.Error(err)
						}
					}
				}
			}()
		}
		response := make([]byte, 8)
		if _, err := io.ReadFull(client, response); err != nil || string(response) != "response" {
			t.Fatalf("the response is %q: %v", response, err)
		}
		received := make([]int, streams)
		for left := streams; left > 0; {
			f := client.mustReceive()
			if f.status == StatusEnd {
				left--
				continue
			}
			if want := bytes.Repeat([]byte{byte(f.id)}, 100*(received[f.id]%30)+1); !bytes.Equal(f.data, want) {
				t.Fatalf("frame %d of stream %d has %d bytes", received[f.id], f.id, len(f.data))
			}
			received[f.id]++
		}
		writers.Wait()
		for id, n := range received {
			if n != writes {
				t.Fatalf("stream %d: %d frames of %d", id, n, writes)
			}
		}
		client.Close()
	}
}

// A frame's length has 16 bits. A longer write went out as one frame with the
// rest of the length.
func TestMuxWritesLongerThanAFrame(t *testing.T) {
	client, handler := dialMux(t)
	client.send(muxTestFrame(1, StatusNew, OptionData, NetworkTCP, muxTestSite, []byte("x")))
	stream := handler.next(t)
	want := make([]byte, 300_000)
	for i := range want {
		want[i] = byte(i * i >> 8)
	}
	go func() {
		stream.Conn.Write(want[:200_000])
		stream.Conn.(N.ExtendedWriter).WriteBuffer(buf.As(want[200_000:]))
		stream.Close()
	}()
	var got []byte
	for {
		f := client.mustReceive()
		if f.status == StatusEnd {
			break
		}
		got = append(got, f.data...)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes of %d", len(got), len(want))
	}
}

// Datagrams keep their edges, order and addresses, in both directions.
func TestMuxDatagrams(t *testing.T) {
	client, handler := dialMux(t)
	peers := []M.Socksaddr{
		muxTestDNS,
		M.ParseSocksaddrHostPort("2001:db8::1", 3478),
		M.ParseSocksaddrHostPort("stun.example.org", 19302),
	}
	sizes := []int{1, 2, 99, 1200, 1400, 2047, 2048, 2049, 8192, 16000, 32768, 60000, 1, 65000}
	datagram := func(i int) []byte {
		data := make([]byte, sizes[i%len(sizes)])
		for j := range data {
			data[j] = byte(i + j)
		}
		return data
	}
	const count = 200
	go func() {
		client.send(muxTestFrame(0, StatusNew, OptionData, NetworkUDP, muxTestDNS, []byte("first")))
		// Without an address, it is the stream's.
		client.send(muxTestFrame(0, StatusKeep, OptionData, 0, M.Socksaddr{}, []byte("second")))
		var frames [][]byte
		for i := range count {
			frames = append(frames, muxTestFrame(0, StatusKeep, OptionData, NetworkUDP, peers[i%len(peers)], datagram(i)))
			if i%7 == 0 || i > 150 {
				client.send(frames...)
				frames = nil
			}
		}
		client.send(frames...)
	}()
	stream := handler.next(t)
	if stream.destination != muxTestDNS {
		t.Fatal("the stream goes to ", stream.destination)
	}
	muxWithin(t, "datagrams up and down", func() {
		for i := -2; i < count; i++ {
			buffer := buf.NewSize(65535)
			peer, err := stream.ReadPacket(buffer)
			if err != nil {
				t.Error(err)
				return
			}
			want, from := []byte("first"), muxTestDNS
			if i == -1 {
				want = []byte("second")
			} else if i >= 0 {
				want, from = datagram(i), peers[i%len(peers)]
			}
			if !bytes.Equal(buffer.Bytes(), want) || peer != from {
				t.Errorf("datagram %d: %d bytes of %d for %v, not %v", i, buffer.Len(), len(want), peer, from)
				return
			}
			buffer.Release()
		}
	})
	if t.Failed() {
		return
	}
	go func() {
		for i := range count {
			data := datagram(i)
			buffer := buf.NewSize(min(65535, 512+len(data)))
			buffer.Resize(buffer.Cap()-len(data), 0)
			buffer.Write(data)
			if err := stream.WritePacket(buffer, peers[i%len(peers)]); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for i := range count {
		f := client.mustReceive()
		if f.id != 0 || f.status != StatusKeep || f.source != peers[i%len(peers)] || !bytes.Equal(f.data, datagram(i)) {
			t.Fatalf("datagram %d: stream %d, status %d, from %v, %d bytes", i, f.id, f.status, f.source, len(f.data))
		}
	}
}

type muxCountedConn struct {
	net.Conn
	writes atomic.Int32
}

func (c *muxCountedConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

// Datagrams that come and go together take one read and one write.
func TestMuxDatagramsTogether(t *testing.T) {
	var conn *muxCountedConn
	client, handler := dialMux(t, func(c net.Conn) net.Conn {
		conn = &muxCountedConn{Conn: c}
		return conn
	})
	const count = 100
	peers := []M.Socksaddr{muxTestDNS, {}, M.ParseSocksaddrHostPort("stun.example.org", 19302), M.ParseSocksaddrHostPort("2001:db8::1", 3478)}
	datagram := func(i int) []byte { return bytes.Repeat([]byte{byte(i)}, 100+i*13) }
	var frames [][]byte
	for i := range count {
		status := byte(StatusKeep)
		if i == 0 {
			status = StatusNew
		}
		frames = append(frames, muxTestFrame(0, status, OptionData, NetworkUDP, peers[i%2*2], datagram(i)))
	}
	client.send(frames...)
	stream := handler.next(t).PacketConn.(interface {
		N.PacketConn
		ReadDatagrams() ([][]byte, []M.Socksaddr, error)
		WriteDatagrams([][]byte, []M.Socksaddr) error
	})
	read, calls := 0, 0
	muxWithin(t, "datagrams up", func() {
		for ; read < count; calls++ {
			time.Sleep(20 * time.Millisecond)
			datagrams, destinations, err := stream.ReadDatagrams()
			if err != nil || len(datagrams) == 0 || len(datagrams) != len(destinations) {
				t.Errorf("%d datagrams for %d destinations: %v", len(datagrams), len(destinations), err)
				return
			}
			for i, data := range datagrams {
				if !bytes.Equal(data, datagram(read)) || destinations[i] != peers[read%2*2] {
					t.Errorf("datagram %d: %d bytes for %v", read, len(data), destinations[i])
					return
				}
				read++
			}
		}
	})
	if t.Failed() {
		return
	}
	if calls > 5 {
		t.Errorf("%d reads for %d datagrams", calls, count)
	}

	var datagrams [][]byte
	var sources []M.Socksaddr
	for i := range count {
		datagrams = append(datagrams, datagram(i))
		sources = append(sources, peers[i%len(peers)])
	}
	datagrams = append(datagrams, bytes.Repeat([]byte("L"), 60_000), []byte("last"))
	sources = append(sources, muxTestDNS, muxTestDNS)
	if err := stream.WriteDatagrams(datagrams, sources); err != nil {
		t.Fatal(err)
	}
	// They are the caller's again.
	last := append([]byte(nil), datagrams[len(datagrams)-1]...)
	want := make([][]byte, len(datagrams))
	for i, data := range datagrams {
		want[i] = append([]byte(nil), data...)
		clear(data)
	}
	want[len(want)-1] = last
	for i := range want {
		if f := client.mustReceive(); f.status != StatusKeep || f.source != sources[i] || !bytes.Equal(f.data, want[i]) {
			t.Fatalf("datagram %d: status %d, from %v, %d bytes", i, f.status, f.source, len(f.data))
		}
	}
	// 74 KB, a datagram of 60 KB and another one.
	if writes := conn.writes.Load(); writes > 5 {
		t.Errorf("%d writes", writes)
	}
}

// Read deadlines are the stream's own: sing would read with a goroutine for
// each read to add them.
func TestMuxReadDeadline(t *testing.T) {
	client, handler := dialMux(t)
	client.send(muxTestFrame(0, StatusNew, 0, NetworkUDP, muxTestDNS, nil), muxTestFrame(1, StatusNew, 0, NetworkTCP, muxTestSite, nil))
	for range 2 {
		stream := handler.next(t)
		var id uint16
		var read func() error
		var setDeadline func(time.Time) error
		if stream.Conn != nil {
			id = 1
			read = func() error {
				_, err := stream.Conn.Read(make([]byte, 100))
				return err
			}
			setDeadline = stream.Conn.SetReadDeadline
		} else {
			read = func() error {
				buffer := buf.NewPacket()
				defer buffer.Release()
				_, err := stream.ReadPacket(buffer)
				return err
			}
			setDeadline = stream.PacketConn.SetReadDeadline
		}
		if err := setDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		muxWithin(t, "a read with a deadline", func() {
			if err := read(); !errors.Is(err, os.ErrDeadlineExceeded) || !E.IsTimeout(err) {
				t.Errorf("a read past its deadline: %v", err)
			}
		})
		// A deadline that moves while a read waits.
		setDeadline(time.Now().Add(time.Hour))
		go func() {
			time.Sleep(30 * time.Millisecond)
			setDeadline(time.Now())
		}()
		muxWithin(t, "a read whose deadline moves", func() {
			if err := read(); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("a read past its deadline: %v", err)
			}
		})
		// And one that is taken back.
		setDeadline(time.Now().Add(20 * time.Millisecond))
		setDeadline(time.Time{})
		go func() {
			time.Sleep(60 * time.Millisecond)
			client.send(muxTestFrame(id, StatusKeep, OptionData, 0, M.Socksaddr{}, []byte("late")))
		}()
		muxWithin(t, "a read without a deadline", func() {
			if err := read(); err != nil {
				t.Error(err)
			}
		})
	}
}

// Closing a stream does not wait for a client that reads nothing: the user it
// belongs to may be on their way out.
func TestMuxCloseDoesNotWaitForTheClient(t *testing.T) {
	client, handler := dialMux(t)
	client.send(
		muxTestFrame(1, StatusNew, OptionData, NetworkTCP, muxTestSite, []byte("x")),
		muxTestFrame(2, StatusNew, OptionData, NetworkTCP, muxTestSite, []byte("x")),
	)
	first, second := handler.next(t), handler.next(t)
	stuck := make(chan struct{})
	go func() {
		defer close(stuck)
		piece := make([]byte, 32<<10)
		for {
			if _, err := first.Conn.Write(piece); err != nil {
				return
			}
		}
	}()
	time.Sleep(300 * time.Millisecond) // until the socket takes no more
	muxWithin(t, "closing beside a stuck write", func() { second.Close() })
	muxWithin(t, "closing a stuck stream", func() { first.Close() })
	client.Close()
	muxWithin(t, "the stuck write", func() { <-stuck })
}

// The client learns once that a stream is over, however much it had under way.
func TestMuxAnEndIsToldOnce(t *testing.T) {
	client, handler := dialMux(t)
	for range 3 {
		client.send(muxTestFrame(5, StatusNew, OptionData, NetworkTCP, muxTestSite, []byte("x")))
		handler.next(t).Close()
		for range 100 {
			client.send(muxTestFrame(5, StatusKeep, OptionData, 0, M.Socksaddr{}, []byte("more")))
		}
		client.send(muxTestFrame(5, StatusEnd, 0, 0, M.Socksaddr{}, nil))
		client.send(muxTestFrame(6, StatusNew, OptionData, NetworkTCP, muxTestSite, []byte("x")))
		stream := handler.next(t)
		// Written after the frames above were read.
		stream.Conn.Write([]byte("answer"))
		if f := client.mustReceive(); f.id != 5 || f.status != StatusEnd {
			t.Fatalf("stream %d, status %d", f.id, f.status)
		}
		if f := client.mustReceive(); f.id != 6 || f.status != StatusKeep {
			t.Fatalf("stream %d, status %d", f.id, f.status)
		}
		// Nor is it told of an end of its own.
		client.send(muxTestFrame(6, StatusEnd, 0, 0, M.Socksaddr{}, nil))
		muxWithin(t, "the end of the stream", func() { io.Copy(io.Discard, stream.Conn) })
		stream.Close()
	}
}

type muxStuckConn struct {
	net.Conn
	closed chan struct{}
	once   sync.Once
}

func (c *muxStuckConn) Write([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}

func (c *muxStuckConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// A client that has streams ended and reads nothing of it does not get to pile
// up answers here.
func TestMuxEndsNobodyReads(t *testing.T) {
	client, _ := dialMux(t, func(c net.Conn) net.Conn {
		return &muxStuckConn{Conn: c, closed: make(chan struct{})}
	})
	var frames [][]byte
	for id := range 3 * muxMaxEnds {
		frames = append(frames, muxTestFrame(uint16(id), StatusKeep, OptionData, 0, M.Socksaddr{}, []byte("x")))
	}
	client.Write(bytes.Join(frames, nil))
	muxWithin(t, "the connection's end", func() { <-client.ended })
}

// A connection nobody uses any more goes; one with a stream stays.
func TestMuxConnectionsWithoutAStreamEnd(t *testing.T) {
	defer func(timeout time.Duration) { muxIdleTimeout = timeout }(muxIdleTimeout)
	muxIdleTimeout = 100 * time.Millisecond

	unused, _ := dialMux(t)
	muxWithin(t, "the end of an unused connection", func() { <-unused.ended })

	client, handler := dialMux(t)
	client.send(muxTestFrame(1, StatusNew, 0, NetworkTCP, muxTestSite, nil))
	stream := handler.next(t)
	select {
	case err := <-client.ended:
		t.Fatal("a connection with a stream ended: ", err)
	case <-time.After(3 * muxIdleTimeout):
	}
	stream.Close()
	muxWithin(t, "the end of a connection without a stream", func() { <-client.ended })
}

// While nothing is on its way, a stream holds no buffer, and its connection a
// small one.
func TestMuxIdleStreamsHoldLittle(t *testing.T) {
	const flows = 300
	read := func() uint64 {
		runtime.GC()
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}
	var streams []*muxTestStream
	before := read()
	for range flows {
		client, handler := dialMux(t)
		data := bytes.Repeat([]byte("x"), 1200)
		client.send(muxTestFrame(0, StatusNew, OptionData, NetworkUDP, muxTestDNS, data))
		for range 20 {
			client.send(bytes.Repeat(muxTestFrame(0, StatusKeep, OptionData, NetworkUDP, muxTestDNS, data), 10))
		}
		stream := handler.next(t)
		buffer := buf.NewSize(2000)
		for range 201 {
			buffer.Reset()
			if _, err := stream.ReadPacket(buffer); err != nil {
				t.Fatal(err)
			}
		}
		buffer.Release()
		buffer = buf.NewSize(1500)
		buffer.Resize(300, 0)
		buffer.Write(data)
		if err := stream.WritePacket(buffer, muxTestDNS); err != nil {
			t.Fatal(err)
		}
		streams = append(streams, stream)
	}
	time.Sleep(100 * time.Millisecond)
	perFlow := (read() - before) / flows
	t.Log("heap for a quiet flow: ", perFlow, " bytes, both ends of its connection included")
	if perFlow > 9<<10 {
		t.Fatal("too much")
	}
	runtime.KeepAlive(streams)
}

// Whatever comes in, the server neither panics nor leaves a stream behind.
func FuzzMuxServer(f *testing.F) {
	f.Add(muxTestFrame(1, StatusNew, OptionData, NetworkTCP, muxTestSite, []byte("hello")))
	f.Add(append(muxTestFrame(0, StatusNew, OptionData, NetworkUDP, muxTestDNS, []byte("query")),
		muxTestFrame(0, StatusKeep, OptionData, NetworkUDP, M.ParseSocksaddrHostPort("dns.example.org", 53), []byte("query"))...))
	f.Add(append(muxTestFrame(1, StatusNew, 0, NetworkTCP, muxTestSite, nil), muxTestFrame(1, StatusEnd, OptionError, 0, M.Socksaddr{}, nil)...))
	f.Add(append(muxTestFrame(9, StatusKeep, OptionData, 0, M.Socksaddr{}, []byte("x")), muxTestFrame(9, StatusKeepAlive, OptionData, 0, M.Socksaddr{}, []byte("x"))...))
	f.Add([]byte{0, 4, 0, 1, 2, 1, 255, 255, 1})
	f.Add([]byte{255, 255, 0, 1, 1, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		before := runtime.NumGoroutine()
		client, server := net.Pipe()
		go func() {
			serveTestMux(server, muxFuzzHandler)
			server.Close()
		}()
		go io.Copy(io.Discard, client)
		client.SetWriteDeadline(time.Now().Add(muxTestTimeout))
		client.Write(data)
		client.Close()
		for began := time.Now(); runtime.NumGoroutine() > before; time.Sleep(100 * time.Microsecond) {
			if time.Since(began) > muxTestTimeout {
				stacks := make([]byte, 1<<20)
				t.Fatalf("goroutines are left:\n%s", stacks[:runtime.Stack(stacks, true)])
			}
		}
	})
}

// muxFuzzHandler sends back what comes, until the stream ends.
var muxFuzzHandler = testHandler{
	connection: func(_ context.Context, conn net.Conn, _ M.Socksaddr) {
		defer conn.Close()
		piece := make([]byte, 333)
		for {
			n, err := conn.Read(piece)
			if err != nil {
				return
			}
			conn.Write(piece[:n])
		}
	},
	packetConnection: func(_ context.Context, conn N.PacketConn, _ M.Socksaddr) {
		defer conn.Close()
		for {
			buffer := buf.NewSize(65535)
			buffer.Resize(300, 0)
			destination, err := conn.ReadPacket(buffer)
			if err != nil {
				buffer.Release()
				return
			}
			conn.WritePacket(buffer, destination)
		}
	},
}
