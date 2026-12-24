// Package quicprobe speaks TUIC and Hysteria 2 to a node one message at a
// time, so that the tests of every core can send what no real client does.
package quicprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"
	"github.com/metacubex/quic-go/http3"
	"github.com/metacubex/quic-go/quicvarint"
	"github.com/metacubex/tls"
)

// Protocol is how the UDP of one of the two protocols looks.
type Protocol struct {
	// Dial logs in. largest is the size of the largest datagram frame the
	// client says it takes, which decides how a node cuts what it sends; 0 is
	// what clients say.
	Dial func(ctx context.Context, address string, largest int64) (*quic.Conn, error)
	// Packet is one piece of a datagram for destination.
	Packet func(session, id uint16, total, piece byte, destination netip.AddrPort, data []byte) []byte
	// Data is what a whole datagram from the node carries, and its session.
	Data func(message []byte) (session uint16, data []byte, ok bool)
}

// Connect is the QUIC connection of a client that has not logged in. largest is
// as for Protocol.Dial.
func Connect(ctx context.Context, address string, largest int64) (*quic.Conn, error) {
	return quic.DialAddr(ctx, address, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", NextProtos: []string{"h3"}},
		&quic.Config{EnableDatagrams: true, MaxDatagramFrameSize: largest})
}

func TUIC(user uuid.UUID, password string) Protocol {
	return Protocol{
		Dial: func(ctx context.Context, address string, largest int64) (*quic.Conn, error) {
			conn, err := Connect(ctx, address, largest)
			if err != nil {
				return nil, err
			}
			state := conn.ConnectionState().TLS
			token, err := state.ExportKeyingMaterial(string(user[:]), []byte(password), 32)
			if err != nil {
				return nil, err
			}
			stream, err := conn.OpenUniStreamSync(ctx)
			if err != nil {
				return nil, err
			}
			if _, err = stream.Write(append(append([]byte{5, 0}, user[:]...), token...)); err != nil {
				return nil, err
			}
			return conn, stream.Close()
		},
		Packet: TUICPacket,
		Data: func(message []byte) (uint16, []byte, bool) {
			if len(message) < 11 || message[1] != 2 || message[6] != 1 {
				return 0, nil, false
			}
			size := int(binary.BigEndian.Uint16(message[8:]))
			return binary.BigEndian.Uint16(message[2:]), message[max(0, len(message)-size):], true
		},
	}
}

// TUICPacket is one piece of a datagram for destination; none with a zero one.
func TUICPacket(session, id uint16, total, piece byte, destination netip.AddrPort, data []byte) []byte {
	message := binary.BigEndian.AppendUint16([]byte{5, 2}, session)
	message = binary.BigEndian.AppendUint16(message, id)
	message = binary.BigEndian.AppendUint16(append(message, total, piece), uint16(len(data)))
	switch {
	case !destination.IsValid():
		message = append(message, 0xff)
	case destination.Addr().Is4():
		message = append(append(message, 1), destination.Addr().AsSlice()...)
		message = binary.BigEndian.AppendUint16(message, destination.Port())
	default:
		message = append(append(message, 2), destination.Addr().AsSlice()...)
		message = binary.BigEndian.AppendUint16(message, destination.Port())
	}
	return append(message, data...)
}

func Hysteria2(password string) Protocol {
	return Protocol{
		Dial: func(ctx context.Context, address string, largest int64) (*quic.Conn, error) {
			var conn *quic.Conn
			transport := &http3.Transport{Dial: func(ctx context.Context, _ string, _ *tls.Config, _ *quic.Config) (c *quic.Conn, err error) {
				conn, err = Connect(ctx, address, largest)
				return conn, err
			}}
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://hysteria/auth", nil)
			if err != nil {
				return nil, err
			}
			request.Header.Set("Hysteria-Auth", password)
			request.Header.Set("Hysteria-CC-RX", "0")
			request.Header.Set("Hysteria-Padding", "padding")
			response, err := transport.RoundTrip(request)
			if err != nil {
				return nil, err
			}
			response.Body.Close()
			if response.StatusCode != 233 {
				return nil, fmt.Errorf("the node answers %d to the login", response.StatusCode)
			}
			return conn, nil
		},
		Packet: func(session, id uint16, total, piece byte, destination netip.AddrPort, data []byte) []byte {
			message := binary.BigEndian.AppendUint32(nil, uint32(session))
			message = append(binary.BigEndian.AppendUint16(message, id), piece, total)
			address := destination.String()
			message = append(quicvarint.Append(message, uint64(len(address))), address...)
			return append(message, data...)
		},
		Data: func(message []byte) (uint16, []byte, bool) {
			if len(message) < 9 || message[7] > 1 {
				return 0, nil, false
			}
			length, n, err := quicvarint.Parse(message[8:])
			if err != nil || uint64(len(message)-8-n) < length {
				return 0, nil, false
			}
			return uint16(binary.BigEndian.Uint32(message)), message[8+n+int(length):], true
		},
	}
}

// Answers says whether the node still carries the UDP of a client that has
// nothing odd about it.
func (p Protocol) Answers(address string, echo netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := p.Dial(ctx, address, 0)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	return p.Exchange(ctx, conn, 1, echo)
}

// Exchange sends a datagram to an echo server and waits for the answer. Either
// may be lost, as on any path: it asks again until ctx is done.
func (p Protocol) Exchange(ctx context.Context, conn *quic.Conn, session uint16, echo netip.AddrPort) error {
	want := fmt.Sprint("hello, session ", session)
	for id := uint16(1); ; id++ {
		if err := conn.SendDatagram(p.Packet(session, id, 1, 0, echo, []byte(want))); err != nil {
			return err
		}
		patience, enough := context.WithTimeout(ctx, 500*time.Millisecond)
		answered, err := p.answered(patience, conn, session, want)
		enough()
		if answered || ctx.Err() != nil || !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
	}
}

func (p Protocol) answered(ctx context.Context, conn *quic.Conn, session uint16, want string) (bool, error) {
	for {
		message, err := conn.ReceiveDatagram(ctx)
		if err != nil {
			return false, err
		}
		if from, data, ok := p.Data(message); ok && from == session && string(data) == want {
			return true, nil
		}
	}
}

// SmallDatagrams has clients that say they take datagrams of every small size
// ask for answers that are larger. A node cuts an answer by what is left of
// that size once its own header is in; it may be nothing, or less. Then it
// makes sure that the node still serves the others.
func (p Protocol) SmallDatagrams(address string) error {
	source, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	defer source.Close()
	go func() {
		request := make([]byte, 2000)
		for {
			n, from, err := source.ReadFromUDPAddrPort(request)
			if err != nil {
				return
			}
			answer := request[:n]
			if string(answer) == "much" {
				answer = make([]byte, 4000) // Hysteria sends no more than 4096 with its header
			}
			source.WriteToUDPAddrPort(answer, from)
		}
	}()
	from := source.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var clients sync.WaitGroup
	errs := make(chan error, 200)
	slots := make(chan struct{}, 8)
	for largest := int64(1); largest <= 90; largest++ {
		clients.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			conn, err := p.Dial(ctx, address, largest)
			if err != nil {
				errs <- fmt.Errorf("the client that takes %d bytes: %w", largest, err)
				return
			}
			defer conn.CloseWithError(0, "")
			for session := range uint16(3) {
				conn.SendDatagram(p.Packet(session+2, 1, 1, 0, from, []byte("much")))
			}
			patience, enough := context.WithTimeout(ctx, 200*time.Millisecond)
			defer enough()
			for patience.Err() == nil {
				conn.ReceiveDatagram(patience)
			}
		})
	}
	clients.Wait()
	close(errs)
	for e := range errs {
		err = errors.Join(err, e)
	}
	return errors.Join(err, p.Answers(address, from))
}

// Unfinished sends the first piece of many datagrams whose other pieces never
// come, each of a session of its own. A client may lose a piece, or send none:
// that must not cost the node more the longer it goes on. The node has to run
// in this process.
func (p Protocol) Unfinished(address string, echo netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := p.Dial(ctx, address, 0)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	if err = p.Exchange(ctx, conn, 1, echo); err != nil {
		return err
	}
	goroutines, heap := usage()
	for i := range uint16(20000) {
		if err = conn.SendDatagram(p.Packet(i+10, i, 255, 0, echo, []byte("a piece"))); err != nil {
			return err
		}
	}
	if err = p.Exchange(ctx, conn, 2, echo); err != nil {
		return err
	}
	moreGoroutines, moreHeap := usage()
	moreGoroutines -= goroutines
	moreHeap -= heap
	if moreGoroutines > 100 || moreHeap > 8<<20 {
		return fmt.Errorf("pieces that belong to nothing cost %d goroutines and %d KB", moreGoroutines, moreHeap>>10)
	}
	return nil
}

func usage() (goroutines int, heap int64) {
	runtime.GC()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	return runtime.NumGoroutine(), int64(memory.HeapAlloc)
}
