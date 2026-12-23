package shadowaead

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type noopHandler struct{}

func (noopHandler) NewConnection(context.Context, net.Conn, M.Metadata) error { return nil }
func (noopHandler) NewPacketConnection(context.Context, N.PacketConn, M.Metadata) error {
	return nil
}
func (noopHandler) NewError(context.Context, error) {}

func TestMultiServiceConcurrentUpdateUsersAndAuth(t *testing.T) {
	svc, err := NewMultiService[int]("aes-128-gcm", 5, noopHandler{})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.UpdateUsersWithPasswords([]int{1, 2}, []string{"pass-1", "pass-2"}); err != nil {
		t.Fatal(err)
	}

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
				_ = svc.UpdateUsersWithPasswords([]int{1, 2, 3}, []string{"p1", "p2", "p3"})
			} else {
				_ = svc.UpdateUsers([]int{1}, [][]byte{make([]byte, 16)})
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
					_, _ = c2.Write(make([]byte, 48))
					_ = c2.Close()
				}()
				_ = svc.NewConnection(context.Background(), c1, M.Metadata{})
				_ = c1.Close()

				b := buf.NewSize(64)
				b.Write(make([]byte, 48))
				_ = svc.NewPacket(context.Background(), nil, b, M.Metadata{})
				b.Release()
			}
		}()
	}

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestMultiServiceUpdateUsersErrorPreservesExistingUsers(t *testing.T) {
	svc, err := NewMultiService[int]("aes-128-gcm", 5, noopHandler{})
	if err != nil {
		t.Fatal(err)
	}
	goodKey := make([]byte, 16)
	if err := svc.UpdateUsers([]int{1}, [][]byte{goodKey}); err != nil {
		t.Fatal(err)
	}
	// Passing a wrong-length key for the second user must fail without wiping user 1.
	if err := svc.UpdateUsers([]int{1, 2}, [][]byte{goodKey, []byte("short")}); err == nil {
		t.Fatal("expected error for invalid key length")
	}
	if svc.logins[1].account == nil || svc.users.Empty() {
		t.Fatal("existing user 1 was wiped after failed UpdateUsers")
	}
}
