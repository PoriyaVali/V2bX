package vless

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type noopVLESSHandler struct{}

func (noopVLESSHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}
func (noopVLESSHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func TestVLESSConcurrentUpdateUsersAndNewConnection(t *testing.T) {
	svc := NewService[int](logger.NOP(), noopVLESSHandler{})
	const (
		u1 = "11111111-1111-1111-1111-111111111111"
		u2 = "22222222-2222-2222-2222-222222222222"
	)
	svc.UpdateUsers([]int{1, 2}, []string{u1, u2}, []string{FlowVision, ""})

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				svc.UpdateUsers([]int{1, 2}, []string{u1, u2}, []string{FlowVision, ""})
			} else {
				svc.UpdateUsers([]int{2}, []string{u2}, []string{""})
			}
		}
	}()

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				c1, c2 := net.Pipe()
				go func() {
					// Version 0 + 16-byte UUID + 0 addons + cmd 1 + port 80 + ipv4 1.2.3.4
					pkt := []byte{0, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0, 1, 0, 80, 1, 1, 2, 3, 4}
					_, _ = c2.Write(pkt)
					_ = c2.Close()
				}()
				_ = svc.NewConnection(context.Background(), c1, M.Socksaddr{}, nil)
				_ = c1.Close()
			}
		}()
	}

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()
}
