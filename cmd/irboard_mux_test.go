package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	xcore "github.com/xtls/xray-core/core"
)

// muxedNodes are of each protocol an Xray client puts mux.cool into, over a
// connection of its own and over a transport.
var muxedNodes = []string{
	"vless/tcp-tls", "vless/ws-tls", "vmess/tcp", "vmess/ws", "vmess/grpc",
}

// TestIrboardServedNodesServeMuxedClients has an Xray client carry everything
// in one connection, as v2rayN and v2rayNG do with mux turned on: streams beside
// each other, one that is given up in the middle of a download, and datagrams.
// The download has to end at its source as well. The mihomo core went on taking it
// to the end, for nobody, and counted it to the user.
func TestIrboardServedNodesServeMuxedClients(t *testing.T) {
	raw, err := os.ReadFile("../api/panel/testdata/irboard/served.json")
	if err != nil {
		t.Fatal(err)
	}
	var served struct {
		Nodes map[string]servedNode `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &served); err != nil {
		t.Fatal(err)
	}
	cert, echo, udp := servedCertificate(t), servedEcho(t), servedUDPEchoes(t)
	for _, name := range muxedNodes {
		n, ok := served.Nodes[name]
		if !ok {
			t.Fatalf("served.json has no %s node", name)
		}
		info := servedNodeInfo(t, n)
		for _, core := range servedCores {
			if validateSetupCore(core, info) != nil {
				continue
			}
			t.Run(name+"/"+core, func(t *testing.T) {
				t.Parallel()
				port, err := startServedNode(t, n, core, cert)
				if notInThisBuild(err) {
					t.Skip(err)
				}
				if err != nil {
					t.Fatalf("the node did not start: %v", err)
				}
				client, err := xrayClient(n.Link, port, cert.sha256, func(outbound map[string]any) {
					outbound["mux"] = map[string]any{"enabled": true, "concurrency": 8, "xudpConcurrency": 8}
				})
				if errors.Is(err, errNotAnXrayLink) {
					t.Skip(err)
				}
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				muxedStreams(t, client, echo, udp)
			})
		}
	}
}

func muxedStreams(t *testing.T, client *xcore.Instance, echo string, udp [2]netip.AddrPort) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dial := func(target string) net.Conn {
		t.Helper()
		to := netip.MustParseAddrPort(target)
		conn, err := xcore.Dial(ctx, client, xnet.TCPDestination(xnet.IPAddress(to.Addr().AsSlice()), xnet.Port(to.Port())))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	target, over := flood(t)
	beside := dial(echo)
	if err := echoes(beside); err != nil {
		t.Fatal(err)
	}
	download := dial(target)
	if _, err := download.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(io.Discard, download, 4<<20); err != nil {
		t.Fatal(err)
	}
	_ = download.Close()
	select {
	case <-over:
	case <-time.After(5 * time.Second):
		t.Error("a download went on after its client had given it up")
	}
	if err := echoes(beside); err != nil {
		t.Error("the stream beside it: ", err)
	}
	if err := dialXray(client, echo); err != nil {
		t.Error("a stream after it: ", err)
	}
	if err := datagramXray(t, client, udp); err != nil {
		t.Error("datagrams: ", err)
	}
}
