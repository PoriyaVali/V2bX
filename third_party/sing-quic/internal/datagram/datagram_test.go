package datagram

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"math"
	"math/big"
	mathrand "math/rand"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	quicmonotime "github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func content(size int) []byte {
	data := make([]byte, size)
	mathrand.New(mathrand.NewSource(int64(size))).Read(data)
	return data
}

func managed(data []byte) *buf.Buffer {
	buffer := buf.NewSize(len(data))
	buffer.Write(data)
	return buffer
}

func TestPiecesOfSeveralDatagramsInAnyOrder(t *testing.T) {
	type piece struct {
		session   uint32
		id        uint16
		total, no uint8
		data      []byte
	}
	var pieces []piece
	want := map[[2]int][]byte{}
	// As many as can be under way without one taking the place of another.
	for session := range 2 {
		for id := range 20 {
			data := content(3000 + 10*session + id)
			want[[2]int{session, id}] = data
			for no := range 3 {
				p := piece{uint32(session), uint16(id), 3, uint8(no), data[no*len(data)/3 : (no+1)*len(data)/3]}
				pieces = append(pieces, p)
				if no == 1 {
					pieces = append(pieces, p) // comes twice
				}
			}
		}
	}
	mathrand.New(mathrand.NewSource(1)).Shuffle(len(pieces), func(i, j int) { pieces[i], pieces[j] = pieces[j], pieces[i] })
	var table Pieces[int]
	for _, p := range pieces {
		// Only the first piece tells the destination.
		header := 0
		if p.no == 0 {
			header = int(p.id) + 100
		}
		whole, first := table.Add(p.session, p.id, p.total, p.no, header, managed(p.data))
		if whole == nil {
			continue
		}
		key := [2]int{int(p.session), int(p.id)}
		if !bytes.Equal(whole.Bytes(), want[key]) || first != int(p.id)+100 {
			t.Fatalf("datagram %v: %d bytes for %d", key, whole.Len(), first)
		}
		whole.Release()
		delete(want, key)
	}
	if len(want) != 0 {
		t.Fatalf("%d datagrams are missing", len(want))
	}
}

// Their sum used to be counted in 16 bits by TUIC, and what had no room ended
// the process.
func TestPiecesOfMoreThanADatagram(t *testing.T) {
	var table Pieces[int]
	for _, size := range []int{32768, 40000, 65535} {
		for no := range uint8(2) {
			if whole, _ := table.Add(1, 1, 2, no, 0, managed(make([]byte, size))); whole != nil {
				t.Fatalf("a datagram of %d bytes", whole.Len())
			}
		}
	}
	for no := range 255 {
		if whole, _ := table.Add(1, 2, 255, uint8(no), 0, managed(make([]byte, 1200))); whole != nil {
			t.Fatalf("a datagram of %d bytes", whole.Len())
		}
	}
	if whole, _ := table.Add(1, 3, 2, 2, 0, managed(make([]byte, 10))); whole != nil {
		t.Fatal("the third piece of two")
	}
	largest := content(math.MaxUint16)
	table.Add(1, 4, 2, 1, 0, managed(largest[40000:]))
	if whole, _ := table.Add(1, 4, 2, 0, 0, managed(largest[:40000])); whole == nil || !bytes.Equal(whole.Bytes(), largest) {
		t.Fatal("the largest datagram is not put together")
	}
}

// What a client never finishes is kept only until there is something newer.
func TestUnfinishedDatagramsAreFew(t *testing.T) {
	var table Pieces[int]
	for i := range 100000 {
		table.Add(uint32(i/50000), uint16(i), 255, uint8(i%255), 0, managed(make([]byte, 1000)))
	}
	kept := 0
	for i := range table.datagrams {
		for _, piece := range table.datagrams[i].pieces {
			if piece != nil {
				kept += piece.Len()
			}
		}
	}
	if kept == 0 || kept > places*1000 {
		t.Fatalf("%d bytes are kept", kept)
	}
	table.Add(9, 9, 2, 0, 7, managed([]byte("he")))
	if whole, first := table.Add(9, 9, 2, 1, 0, managed([]byte("llo"))); whole == nil || string(whole.Bytes()) != "hello" || first != 7 {
		t.Fatal("no room for a new datagram")
	}
}

type fakeConn struct {
	most int
	peer net.Addr
	sent [][]byte
}

func (c *fakeConn) SendDatagram(message []byte) error {
	if len(message) > c.most {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(c.most)}
	}
	c.sent = append(c.sent, bytes.Clone(message))
	return nil
}

func (c *fakeConn) RemoteAddr() net.Addr                              { return c.peer }
func (c *fakeConn) SetCongestionControl(congestion.CongestionControl) {}

func numbered(message []byte, total, piece uint8, length int) []byte {
	return binary.BigEndian.AppendUint16(append(message, total, piece), uint16(length))
}

func TestMessagesKeepToWhatThereIsRoomFor(t *testing.T) {
	home := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1000}
	conn := &fakeConn{most: 1500, peer: home}
	path := &Path{conn: conn, peer: M.AddrFromNet(home).Unmap()}
	path.packet.Store(1280)
	path.most.Store(math.MaxInt32)
	lengths := func(datagram int) []int {
		t.Helper()
		conn.sent = nil
		data := content(datagram)
		if err := path.Send(data, numbered); err != nil {
			t.Fatal(err)
		}
		var got []int
		var joined []byte
		for i, message := range conn.sent {
			if int(message[0]) != len(conn.sent) || int(message[1]) != i || int(binary.BigEndian.Uint16(message[2:])) != len(message)-4 {
				t.Fatalf("message %d of %d says %v", i, len(conn.sent), message[:4])
			}
			got = append(got, len(message))
			joined = append(joined, message[4:]...)
		}
		if !bytes.Equal(joined, data) {
			t.Fatal("the pieces are not the datagram")
		}
		return got
	}
	check := func(when string, datagram int, want ...int) {
		t.Helper()
		got := lengths(datagram)
		if len(got) != len(want) {
			t.Fatalf("%s, a datagram of %d bytes takes %v, not %v", when, datagram, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s, a datagram of %d bytes takes %v, not %v", when, datagram, got, want)
			}
		}
	}
	check("at first", 0, 4)
	check("at first", 1232, 1236)
	check("at first", 1233, 1236, 5)
	path.packet.Store(1452)
	check("with larger packets", 1404, 1408)
	check("with larger packets", 1405, 1408, 5)
	check("with larger packets", 4000, 1408, 1408, 1196)
	// The same network, another port: hopping, or a router that forgot.
	conn.peer = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 2000}
	check("from another port", 1404, 1408)
	conn.peer = &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 1000}
	check("from another network", 1404, 1197, 215)
	conn.peer = home
	conn.most = 1276 // mihomo's TUIC client
	check("with a client that takes less", 1267, 1271)
	check("with a client that takes less", 1300, 1276, 32)
	conn.most = 100
	check("with a client that takes little", 200, 100, 100, 12)
	conn.most = 4
	if err := path.Send(content(10), numbered); err == nil {
		t.Fatal("sent without any room")
	}
}

func connected(t *testing.T, connectionID int) (server, client *quic.Conn) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	config := &quic.Config{EnableDatagrams: true, DisablePathManager: true}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{NextProtos: []string{"test"},
		Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}}}, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	transport := &quic.Transport{Conn: socket, ConnectionIDLength: connectionID}
	t.Cleanup(func() { transport.Close(); socket.Close() })
	client, err = transport.Dial(ctx, listener.Addr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"test"}}, config)
	if err != nil {
		t.Fatal(err)
	}
	if server, err = listener.Accept(ctx); err != nil {
		t.Fatal(err)
	}
	return server, client
}

// quic-go throws away a message that turns out to be too large for a packet,
// and says nothing. Those of every size have to arrive, before and after it
// has found out what the path takes, whatever connection ID the client wants.
func TestDatagramsOfEverySizeArrive(t *testing.T) {
	for _, connectionID := range []int{4, 20} {
		server, client := connected(t, connectionID)
		path := NewPath(server)
		path.SetCongestionControl(steady{})
		// Something has to be under way for the path to be tried.
		found, deadline := time.Now(), time.Now().Add(10*time.Second)
		for path.packet.Load() < 1420 && time.Now().Before(deadline) {
			server.SendDatagram([]byte("more"))
			time.Sleep(time.Millisecond)
		}
		if path.packet.Load() < 1420 {
			t.Fatalf("packets have %d bytes after %v", path.packet.Load(), time.Since(found))
		}
		var pieces Pieces[int]
		whole := 0
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		for size := 1100; size <= 1500; size++ {
			data := content(size)
			if err := path.Send(data, numbered); err != nil {
				t.Fatal(err)
			}
			for {
				message, err := client.ReceiveDatagram(ctx)
				if err != nil {
					t.Fatalf("connection ID of %d bytes, datagram of %d: %v", connectionID, size, err)
				}
				if string(message) == "more" {
					continue
				}
				if message[0] == 1 {
					whole = size
					if !bytes.Equal(message[4:], data) {
						t.Fatal("another datagram")
					}
					break
				}
				if joined, _ := pieces.Add(0, uint16(size), message[0], message[1], 0, buf.As(message[4:])); joined != nil {
					if !bytes.Equal(joined.Bytes(), data) {
						t.Fatal("another datagram")
					}
					break
				}
			}
		}
		cancel()
		if want := int(path.packet.Load()) - packetOverhead - 4; whole != want {
			t.Errorf("up to %d bytes go in one message, not %d", whole, want)
		}
	}
}

type monotime = quicmonotime.Time

// steady sends as if nothing was ever lost.
type steady struct{ congestion.CongestionControl }

func (steady) SetRTTStatsProvider(congestion.RTTStatsProvider) {}
func (steady) TimeUntilSend(congestion.ByteCount) (_ monotime) { return }
func (steady) HasPacingBudget(monotime) bool                   { return true }
func (steady) CanSend(congestion.ByteCount) bool               { return true }
func (steady) MaybeExitSlowStart()                             {}
func (steady) OnRetransmissionTimeout(bool)                    {}
func (steady) SetMaxDatagramSize(congestion.ByteCount)         {}
func (steady) InSlowStart() bool                               { return false }
func (steady) InRecovery() bool                                { return false }
func (steady) GetCongestionWindow() congestion.ByteCount       { return 1 << 20 }
func (steady) OnPacketSent(monotime, congestion.ByteCount, congestion.PacketNumber, congestion.ByteCount, bool) {
}
func (steady) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime) {
}
func (steady) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}
