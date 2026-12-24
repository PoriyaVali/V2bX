package mihomo

import (
	"net"
	"testing"
	"time"

	"github.com/PoriyaVali/V2bX/api/panel"
)

// TestRemovingAUserWhoTakesNothingFromAMultiplexedConnection removes a user in
// the middle of a download over h2mux, which mihomo's and sing-box's clients
// use, while the client takes nothing. Closing the stream waited for the client:
// a ShadowQUIC node, which goes on with its other users, for 30 seconds.
func TestRemovingAUserWhoTakesNothingFromAMultiplexedConnection(t *testing.T) {
	for _, protocol := range []string{"vless", "shadowquic", "sudoku"} {
		t.Run(protocol, func(t *testing.T) {
			c, info, _ := fixture(t, protocol, []panel.UserInfo{subscriber})
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			over := make(chan struct{})
			go func() {
				defer close(over)
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				for b := make([]byte, 64<<10); err == nil; {
					_, err = conn.Write(b)
				}
			}()
			p := client(t, info, subscriber, map[string]any{"smux": map[string]any{"enabled": true, "protocol": "h2mux", "max-connections": 1}})
			conn := dial(t, p, ln.Addr().String())
			if _, err = conn.Write([]byte("more than I can take")); err != nil {
				t.Fatal(err)
			}
			time.Sleep(500 * time.Millisecond) // which fills all buffers on the way
			removed := make(chan error, 1)
			go func() { removed <- c.DelUsers([]panel.UserInfo{subscriber}, t.Name(), info) }()
			select {
			case err = <-removed:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the node waits for the client")
			}
			select {
			case <-over:
			case <-time.After(5 * time.Second):
				t.Fatal("the download goes on")
			}
		})
	}
}
