package sing

import (
	"bytes"
	"io"
	"math/rand"
	"net"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/common/udprelay"
	"github.com/PoriyaVali/V2bX/conf"
	vCore "github.com/PoriyaVali/V2bX/core"
	"github.com/PoriyaVali/V2bX/internal/udpecho"
	"github.com/PoriyaVali/V2bX/limiter"
	boxuot "github.com/sagernet/sing-box/common/uot"
	"github.com/sagernet/sing-box/transport/trojan"
	"github.com/sagernet/sing-shadowsocks/shadowaead"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

// 🔴 All users of a Shadowsocks node send their UDP to one socket. When one of
// them had sent 64 datagrams more than the speed limit let through, nobody's
// were read any more - until there was room, or for good if that session ended
// before there was.
func TestSing_AUserAtTheSpeedLimitHoldsUpNobodysUDP(t *testing.T) {
	b, info, port := ssNode(t, true)
	limited := panel.UserInfo{Id: 7, Uuid: "3b1f6c1e-5d7a-4c55-9b0e-6f2d7e8a9c10", SpeedLimit: 1}
	other := panel.UserInfo{Id: 8, Uuid: "3b1f6c1e-5d7a-4c55-9b0e-6f2d7e8a9c11"}
	users := []panel.UserInfo{limited, other}
	b.AddUsers(&vCore.AddUsersParams{Tag: "ss", Users: users, NodeInfo: info})
	limiter.AddLimiter("ss", &conf.LimitConfig{}, users, map[int]int{})
	t.Cleanup(func() { limiter.DeleteLimiter("ss") })
	echo, err := udpecho.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	flow := func(user panel.UserInfo) net.PacketConn {
		raw, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { raw.Close() })
		m, _ := shadowaead.New("aes-128-gcm", nil, user.Uuid)
		return m.DialPacketConn(raw)
	}
	served := func(when string) {
		t.Helper()
		conn := flow(other)
		for i := range 5 {
			started := time.Now()
			conn.SetDeadline(started.Add(3 * time.Second))
			if _, err := conn.WriteTo([]byte("hello"), echo.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			answer := make([]byte, 100)
			if n, _, err := conn.ReadFrom(answer); err != nil || string(answer[:n]) != "hello" {
				t.Fatalf("%s, the other user's datagram %d is not answered: %v", when, i+1, err)
			}
			if took := time.Since(started); took > time.Second {
				t.Errorf("%s, the other user waits %v for an answer", when, took)
			}
		}
	}
	served("at first")
	flood, stop, stopped := flow(limited), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for { // 40 Mbit/s
			for range 5 {
				_, _ = flood.WriteTo(make([]byte, 1000), echo.LocalAddr())
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	defer func() { close(stop); <-stopped }()
	time.Sleep(200 * time.Millisecond)
	served("while a user sends too fast")
	b.DelUsers([]panel.UserInfo{limited}, "ss", info)
	served("after that user is gone")
}

// 🔴 A UDP session that the node refuses, to an address of a private network
// for example, left a goroutine and the state of its connection behind, for as
// long as the process ran.
func TestSing_RefusedUDPLeavesNothingBehind(t *testing.T) {
	b, info, port := ssNode(t, false)
	user := panel.UserInfo{Id: 7, Uuid: "3b1f6c1e-5d7a-4c55-9b0e-6f2d7e8a9c10"}
	b.AddUsers(&vCore.AddUsersParams{Tag: "ss", Users: []panel.UserInfo{user}, NodeInfo: info})
	limiter.AddLimiter("ss", &conf.LimitConfig{}, []panel.UserInfo{user}, map[int]int{})
	t.Cleanup(func() { limiter.DeleteLimiter("ss") })
	node := "127.0.0.1:" + strconv.Itoa(port)
	m, _ := shadowaead.New("aes-128-gcm", nil, user.Uuid)
	refused := M.ParseSocksaddr("10.1.2.3:53")
	const sessions = 100
	before := runtime.NumGoroutine()
	for range sessions {
		raw, err := net.Dial("udp", node)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.DialPacketConn(raw).WriteTo([]byte("hello"), refused); err != nil {
			t.Fatal(err)
		}
		raw.Close()
		// the same over TCP
		stream, err := net.Dial("tcp", node)
		if err != nil {
			t.Fatal(err)
		}
		conn := m.DialEarlyConn(stream, M.Socksaddr{Fqdn: uot.MagicAddress})
		over := uot.NewLazyConn(conn, uot.Request{IsConnect: true, Destination: refused})
		if _, err := over.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		stream.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := stream.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
			t.Fatal("not refused: ", err)
		}
		stream.Close()
	}
	left := 0
	for range 50 {
		if left = runtime.NumGoroutine() - before; left < sessions/10 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Errorf("%d goroutines are left of %d refused sessions", left, 2*sessions)
}

// The batches of a stream are what sing-box's own code writes and reads one
// datagram at a time.
func TestStreamsOfDatagramsAreFramedAsSingBoxFramesThem(t *testing.T) {
	addresses := []M.Socksaddr{
		M.ParseSocksaddr("198.51.100.7:443"), M.ParseSocksaddr("[2001:db8::7]:4433"), M.ParseSocksaddr("example.com:53"),
	}
	type datagram struct {
		data    []byte
		address M.Socksaddr
	}
	for name, stream := range map[string]struct {
		wrap func(conn net.Conn) N.PacketConn
		one  bool // address
	}{
		"trojan":           {wrap: func(conn net.Conn) N.PacketConn { return &trojan.PacketConn{Conn: conn} }},
		"UDP over TCP":     {wrap: func(conn net.Conn) N.PacketConn { return &boxuot.Conn{Conn: uot.NewConn(conn, uot.Request{})} }},
		"UDP over TCP, v2": {one: true, wrap: func(conn net.Conn) N.PacketConn { return overTCP(conn, addresses[0]) }},
	} {
		var sent []datagram
		var datagrams [][]byte
		var to []M.Socksaddr
		for i := range 400 {
			data := make([]byte, []int{1250, 1250, 40, 1, 9000, 0}[i%6])
			rand.New(rand.NewSource(int64(i))).Read(data)
			address := addresses[i/10%3]
			if stream.one {
				address = addresses[0]
			}
			sent = append(sent, datagram{data, address})
			datagrams, to = append(datagrams, data), append(to, address)
		}
		check := func(t *testing.T, i int, data []byte, address M.Socksaddr) {
			t.Helper()
			if !bytes.Equal(data, sent[i].data) || address != sent[i].address {
				t.Fatalf("datagram %d of %d bytes with %v is one of %d with %v", i, len(sent[i].data), sent[i].address, len(data), address)
			}
		}
		t.Run(name+", written together", func(t *testing.T) {
			near, far := net.Pipe()
			defer near.Close()
			defer far.Close()
			client := stream.wrap(near)
			if _, one := udprelay.NewWriter(client).(interface{ Upstream() any }); one {
				t.Fatal("written one at a time")
			}
			written := make(chan error, 1)
			go func() { written <- udprelay.NewWriter(client).WriteDatagrams(datagrams, to) }()
			reader := stream.wrap(far)
			for i := range sent {
				buffer := buf.NewPacket()
				address, err := reader.ReadPacket(buffer)
				if err != nil {
					t.Fatal(i, err)
				}
				check(t, i, buffer.Bytes(), address)
				buffer.Release()
			}
			if err := <-written; err != nil {
				t.Fatal(err)
			}
		})
		t.Run(name+", read together", func(t *testing.T) {
			near, far := net.Pipe()
			defer near.Close()
			go func() {
				defer far.Close()
				writer := stream.wrap(far)
				for _, d := range sent {
					buffer := buf.NewSize(len(d.data) + 300)
					buffer.Resize(300, 0)
					buffer.Write(d.data)
					if err := writer.WritePacket(buffer, d.address); err != nil {
						return
					}
				}
			}()
			reader := udprelay.NewReader(stream.wrap(near))
			for i := 0; i < len(sent); {
				come, from, err := reader.ReadDatagrams()
				if err != nil {
					t.Fatal(i, err)
				}
				for j := range come {
					check(t, i, come[j], from[j])
					i++
				}
			}
			if _, _, err := reader.ReadDatagrams(); err != io.EOF && err != io.ErrUnexpectedEOF {
				t.Fatal("after the last: ", err)
			}
		})
	}
}

func overTCP(conn net.Conn, destination M.Socksaddr) N.PacketConn {
	request := uot.Request{IsConnect: true, Destination: destination}
	return &boxuot.Conn{Conn: uot.NewConn(conn, request), Request: request}
}
