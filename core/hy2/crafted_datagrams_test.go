package hy2

import (
	"fmt"
	"net"
	"testing"

	"github.com/PoriyaVali/V2bX/api/panel"
	"github.com/PoriyaVali/V2bX/internal/quicprobe"
	"github.com/PoriyaVali/V2bX/internal/udpecho"
)

func craftedNode(t *testing.T) (address string) {
	t.Helper()
	r := newHyRig(t)
	r.h.allowPrivate = true // the test's own server
	r.addNode(t, "crafted", panel.UserInfo{Id: 1, Uuid: "user"})
	return fmt.Sprint("127.0.0.1:", r.infos["crafted"].Common.ServerPort)
}

// 🔴 A client says how large a datagram it takes. An answer that came to more
// than 255 pieces of that size ended the process.
func TestHy2_ClientsThatTakeOnlySmallDatagrams(t *testing.T) {
	if err := quicprobe.Hysteria2("user").SmallDatagrams(craftedNode(t)); err != nil {
		t.Fatal(err)
	}
}

// Each piece made a session, whether or not the others ever came.
func TestHy2_PiecesOfDatagramsThatNeverComeWhole(t *testing.T) {
	echo, err := udpecho.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	if err = quicprobe.Hysteria2("user").Unfinished(craftedNode(t), echo.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
		t.Fatal(err)
	}
}
