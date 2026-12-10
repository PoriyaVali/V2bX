package vmess

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type noopVMessHandler struct{}

func (noopVMessHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}
func (noopVMessHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func TestVMessConcurrentUpdateUsersAndNewConnection(t *testing.T) {
	svc := NewService[int](noopVMessHandler{})
	const (
		u1 = "11111111-1111-1111-1111-111111111111"
		u2 = "22222222-2222-2222-2222-222222222222"
	)
	if err := svc.UpdateUsers([]int{1, 2}, []string{u1, u2}, []int{0, 1}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(); err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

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
				_ = svc.UpdateUsers([]int{1, 2}, []string{u1, u2}, []int{0, 1})
			} else {
				_ = svc.UpdateUsers([]int{1}, []string{u1}, []int{0})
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
					_, _ = c2.Write(make([]byte, 80))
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
