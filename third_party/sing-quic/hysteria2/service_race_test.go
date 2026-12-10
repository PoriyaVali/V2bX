package hysteria2

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/hysteria2/internal/protocol"
	"github.com/sagernet/sing/common/logger"
)

func TestHysteria2RejectsBBRWithoutAuthenticatingAndClosesOnRotation(t *testing.T) {
	svc, err := NewService[int](ServiceOptions{
		Context:               context.Background(),
		Logger:                logger.NOP(),
		ReceiveBPS:            1_000_000,
		IgnoreClientBandwidth: true,
		UDPDisabled:           true,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.UpdateUsers([]int{1}, []string{"secret-v1"})

	// 1. BBR request (rx=0) when IgnoreClientBandwidth=true must NOT authenticate the session.
	s1 := &serverSession[int]{
		Service:    svc,
		ctx:        context.Background(),
		connDone:   make(chan struct{}),
		udpConnMap: make(map[uint32]*udpPacketConn),
	}
	svc.sessions.Store(s1, struct{}{})

	reqBBR := httptest.NewRequest(http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
	reqBBR.Host = protocol.URLHost
	protocol.AuthRequestToHeader(reqBBR.Header, protocol.AuthRequest{Auth: "secret-v1", Rx: 0})
	rec := httptest.NewRecorder()
	s1.ServeHTTP(rec, reqBBR)
	if s1.authenticated.Load() {
		t.Fatal("session was marked authenticated after BBR rejection")
	}

	// 2. Valid auth authenticates the session.
	reqOK := httptest.NewRequest(http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
	reqOK.Host = protocol.URLHost
	protocol.AuthRequestToHeader(reqOK.Header, protocol.AuthRequest{Auth: "secret-v1", Rx: 500_000})
	recOK := httptest.NewRecorder()
	s1.ServeHTTP(recOK, reqOK)
	if !s1.authenticated.Load() {
		t.Fatal("session did not authenticate with valid request")
	}

	// 3. Rotating password for the SAME numeric user ID must close the old session.
	svc.UpdateUsers([]int{1}, []string{"secret-v2"})
	select {
	case <-s1.connDone:
	case <-time.After(time.Second):
		t.Fatal("session stayed open after user password rotation")
	}
}

func TestHysteria2ConcurrentUpdateUsersAndAuth(t *testing.T) {
	svc, err := NewService[int](ServiceOptions{
		Context:     context.Background(),
		Logger:      logger.NOP(),
		UDPDisabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.UpdateUsers([]int{1, 2}, []string{"a", "b"})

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
				svc.UpdateUsers([]int{1, 2}, []string{"a", "b"})
			} else {
				svc.UpdateUsers([]int{1}, []string{"a2"})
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
				s := &serverSession[int]{
					Service:    svc,
					ctx:        context.Background(),
					connDone:   make(chan struct{}),
					udpConnMap: make(map[uint32]*udpPacketConn),
				}
				svc.sessions.Store(s, struct{}{})
				req := httptest.NewRequest(http.MethodPost, "https://"+protocol.URLHost+protocol.URLPath, nil)
				req.Host = protocol.URLHost
				protocol.AuthRequestToHeader(req.Header, protocol.AuthRequest{Auth: "a", Rx: 100})
				s.ServeHTTP(httptest.NewRecorder(), req)
				_, _ = s.dispatchStream(0, nil, nil)
				s.closeWithError(errUserRemoved)
			}
		}()
	}

	time.Sleep(150 * time.Millisecond)
	close(stop)
	wg.Wait()
}
