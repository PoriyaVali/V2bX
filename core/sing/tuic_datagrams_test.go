//go:build with_quic

package sing

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/conf"
	vCore "github.com/PoriyaVali/V2bX/core"
	"github.com/PoriyaVali/V2bX/internal/udpecho"
	"github.com/PoriyaVali/V2bX/limiter"
	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/quic-go"
)

// tuicClient speaks to a TUIC node as its user, one message at a time.
type tuicClient struct {
	*testing.T
	*quic.Conn
}

func dialTUIC(t *testing.T, port int, user uuid.UUID) *tuicClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, fmt.Sprint("127.0.0.1:", port), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}},
		&quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	state := conn.ConnectionState().TLS
	token, err := state.ExportKeyingMaterial(string(user[:]), []byte(user.String()), 32)
	if err != nil {
		t.Fatal(err)
	}
	c := &tuicClient{t, conn}
	c.stream(append(append([]byte{5, 0}, user[:]...), token...))
	return c
}

func (c *tuicClient) stream(message []byte) {
	c.Helper()
	stream, err := c.OpenUniStreamSync(c.T.Context())
	if err != nil {
		c.Fatal(err)
	}
	defer stream.Close()
	if _, err = stream.Write(message); err != nil {
		c.Fatal(err)
	}
}

// tuicPacket is one piece of a datagram for the destination; none with a zero one.
func tuicPacket(session, id uint16, total, piece byte, destination netip.AddrPort, data []byte) []byte {
	message := binary.BigEndian.AppendUint16([]byte{5, 2}, session)
	message = binary.BigEndian.AppendUint16(message, id)
	message = binary.BigEndian.AppendUint16(append(message, total, piece), uint16(len(data)))
	if destination.IsValid() {
		message = append(append(message, 1), destination.Addr().AsSlice()...)
		message = binary.BigEndian.AppendUint16(message, destination.Port())
	} else {
		message = append(message, 0xff)
	}
	return append(message, data...)
}

// answers says whether the node still serves the connection.
func (c *tuicClient) answers(session uint16, echo netip.AddrPort) error {
	if err := c.SendDatagram(tuicPacket(session, 1, 1, 0, echo, []byte("hello"))); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.T.Context(), 3*time.Second)
	defer cancel()
	for {
		answer, err := c.ReceiveDatagram(ctx)
		if err != nil {
			return err
		}
		if len(answer) > 5 && binary.BigEndian.Uint16(answer[2:]) == session && string(answer[len(answer)-5:]) == "hello" {
			return nil
		}
	}
}

func tuicNode(t *testing.T) (port int, user uuid.UUID) {
	t.Helper()
	b, _, _ := ssNode(t, true)
	tuic := &panel.TuicNode{}
	tuic.ServerPort = freeTCPUDPPort(t)
	info := &panel.NodeInfo{Type: "tuic", Security: panel.Tls, Tuic: tuic, Common: &tuic.CommonNode}
	if err := b.AddNode("tuic", info, tlsNodeOptions(t)); err != nil {
		t.Fatal(err)
	}
	user = uuid.Must(uuid.NewV4())
	users := []panel.UserInfo{{Id: 1, Uuid: user.String()}}
	if _, err := b.AddUsers(&vCore.AddUsersParams{Tag: "tuic", Users: users, NodeInfo: info}); err != nil {
		t.Fatal(err)
	}
	limiter.AddLimiter("tuic", &conf.LimitConfig{}, users, map[int]int{})
	t.Cleanup(func() { limiter.DeleteLimiter("tuic") })
	return tuic.ServerPort, user
}

// 🔴 The pieces of a datagram were added up in 16 bits, and what did not fit
// then ended the process: two pieces of 40000 bytes from any user were enough.
func TestSing_TUICDatagramsTooLargeInPieces(t *testing.T) {
	port, user := tuicNode(t)
	echo, err := udpecho.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	target := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	client := dialTUIC(t, port, user)
	if err = client.answers(1, target); err != nil {
		t.Fatal(err)
	}
	for id, size := range map[uint16]int{10: 40000, 11: 32768, 12: 65535} {
		client.stream(tuicPacket(1, id, 2, 0, target, make([]byte, size)))
		client.stream(tuicPacket(1, id, 2, 1, netip.AddrPort{}, make([]byte, size)))
	}
	time.Sleep(300 * time.Millisecond)
	if err = client.answers(1, target); err != nil {
		t.Error("after pieces of too large datagrams: ", err)
	}
}

// Every piece but the first says that it has no address; so can the first.
func TestSing_TUICWithoutADestination(t *testing.T) {
	port, user := tuicNode(t)
	echo, err := udpecho.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	target := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	client := dialTUIC(t, port, user)
	for i := range 3 {
		client.SendDatagram(tuicPacket(uint16(20+i), 1, 1, 0, netip.AddrPort{}, []byte("where to?")))
		stream, err := client.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		stream.Write([]byte{5, 1, 0xff, 'x'})
	}
	time.Sleep(300 * time.Millisecond)
	if err = client.answers(1, target); err != nil {
		t.Error("after messages for nowhere: ", err)
	}
	// The session of such a datagram goes on with those that have one.
	if err = client.answers(20, target); err != nil {
		t.Error("the session is over: ", err)
	}
}
