# Sing TLS lifecycle repair

Local repair of exact pinned `github.com/PoriyaVali/sing-box`
`v1.13.21-v2bx.2`; package module path `github.com/sagernet/sing-box` is unchanged.
The JSON records module checksums and exact before/after source hashes. The
upstream license and all unchanged sources remain in the prepared module.

Actual VMess, VLESS, Trojan and AnyTLS handshakes reproduced data races between
`STDServerConfig.Server` and certificate pointer replacement. Independent file
callbacks could also update cached cert/key bytes concurrently. The repair
locks configuration reads, serializes reloads, reads both files together and
publishes only complete currently valid server certificates. An explicit domain
must remain covered; client-only EKUs are rejected. Bad candidates retain the
previous pair.

Relative paths are anchored before watching them. A local handshake check, at
most once per second, also handles missed notifications and external symlink
changes. Unchanged bytes are neither reparsed nor logged.

The earlier hypothesis that QUIC kept a stale config was disproved: its
`GetConfigForClient` callback follows the current config. Actual Hysteria1,
Hysteria2 and TUIC QUIC rotation passed on the original source. That hypothesis
is not a confirmed defect.

## PROXY-protocol reader and Shadowsocks 2022

The fork's PROXY-protocol reader (`common/listener/proxyproto.go`) sniffs every
connection from a loopback peer for a v2 header. It read ahead into a 52-byte
buffer and served the protocol above from that buffer first. Shadowsocks 2022
takes its whole request header, 59 or 75 bytes after the salt, from its first
read, and answers a split one with "bad header". So with `ProxyProtocol` on,
the node default, every Shadowsocks 2022 connection from loopback was refused:
a local tunnel's, which sends no header, and the relay's, whenever its header
and the client's first bytes arrived in one segment. Legacy AEAD ciphers,
VMess, VLESS, Trojan and the TLS-based protocols read their headers in full and
were unaffected.

The reader now reads ahead up to 4 KiB, which is whatever arrived first, as one
read of the socket would return it. Once the read-ahead is drained it reads the
connection directly and releases the buffer. `proxyproto_test.go` gains the
fork-level regression. V2bX's `core/sing/ss2022_proxy_protocol_test.go` runs
real Shadowsocks 2022 clients from loopback, with and without a header; both
failed before.

## Transports behind a relay

The header was read, and `TCPNotSentLowat` set, in the loop that accepts
connections for protocols on plain TCP. A V2Ray transport (WebSocket,
HTTPUpgrade, gRPC, HTTP) gets the bare listener of `ListenTCP` and accepts them
itself, so neither happened: a VLESS, VMess or Trojan node over one of them took
the relay's header for the beginning of a request and refused everybody who came
through the relay, and its connections kept the system's limit on unsent data.
`ListenTCP` now returns `common/listener/acceptor.go`, which does both for
whoever accepts from it. A header is read off a connection of the relay while
others are accepted, as in the loop. Tests: `acceptor_test.go`,
`notsent_linux_test.go`, and in V2bX `core/sing/http_transports_test.go` and
`grpc_e2e_test.go` with real clients behind a relay.

## Context of connections taken over from HTTP

`transport/v2rayhttp.DupContext` gives the WebSocket, HTTPUpgrade and HTTP
transports the context of each connection they take over from an HTTP request.
It started again from `context.Background()` and kept only the log ID, so every
value the inbound had set was lost on these transports, while TCP and gRPC
kept them. V2bX marks each listener's connections with the node generation
they belong to (`core/sing/retirement.go`), and since v1.10.0 the hook has
refused a connection without one. So every user of a VLESS, VMess or Trojan
node over WebSocket, HTTPUpgrade or HTTP was refused, and nothing reached the
log.

`DupContext` now returns `context.WithoutCancel(ctx)`: the request's values,
without the cancellation that comes when the handler returns.
`conn_context_test.go` is the fork-level regression.
`core/sing/http_transports_test.go` runs real clients through V2bX's sing core
over each transport; all of them failed before. The hook now logs a
connection it refuses for a missing generation.

## gRPC client reader

`transport/v2raygrpclite/conn.go`: a gRPC client connection gets its reader
when the response arrives, on another goroutine, and `read` tested the reader
for nil while that goroutine set it. That was a data race on every gRPC
connection a sing-box client made. `read` now waits on the connection's
`create` channel, which is set when the connection is made and closed by
`setup` (`conn_setup_test.go`).

## What follows an HTTPUpgrade request

`transport/v2rayhttpupgrade/server.go`: the server answered 101 and took the
connection over with `Hijack`, dropping the reader it returns. Go's HTTP server
reads the request through a buffer, and reads ahead while the handler runs, so
whatever the client sent right behind its request was in that reader. Xray's
client (v2rayN, v2rayNG) writes the proxy protocol's header right behind the
request and reads the 101 later; mihomo sends right after the 101, which can
still arrive before the hijack. Those bytes were lost: the tunnel began
mid-stream, VMess answered "bad request" and closed the connection. The server
now hands them to the handler first, as `v2rayhttp`'s server does
(`server_buffered_test.go`). `cmd/irboard_served_test.go` failed on it about
once in thirty runs under the race detector; over a real network, where the
request and the header arrive together, it is the common case.

## Closing a gRPC connection on the server

`transport/v2raygrpc/server.go` (the gRPC transport of builds with `with_grpc`,
which V2bX's are): a server-side connection's `Close` did nothing. A gRPC
stream ends when its handler returns, and the handler waited only for the
connection's own handler to finish. So closing a connection to end it, as V2bX
does when the panel removes a user, left the stream open and its reads waiting
for the client. The removed user kept the connection, and V2bX, which waits for
a closed connection's reads to end before it settles the user's traffic,
waited with it: the node applied no other change to its users until that
client went away. A user removed and added back in that time could not
connect. `Tun` now returns when the connection is closed
(`server_close_test.go`).

## Closing a WebSocket connection whose client takes nothing

`transport/v2raywebsocket`: `Close` wrote a close frame first. If the client had
stopped reading in the middle of a download, the frame waited behind the one
being written for up to 15 seconds, and with it whoever closed the connection:
V2bX, when the panel removes a user, and the node's next report and next look at
its users with it. A frame that is under way is now cut off together with the
connection, and otherwise the client has a second to take the close frame
(`close_test.go`).

## Another server for the gRPC transport

`transport/v2ray/transport.go` has a variable `GRPCServer`. V2bX sets it to serve
gRPC nodes with `common/grpctunnel` instead of google.golang.org/grpc
(`core/sing/grpc.go`). Unset, and with `ForceLite`, nothing changes.

## Packets that ended the process

The first packets of each UDP flow, and the first bytes of each connection, are
looked at to tell what they are: `core/sing` puts a sniff rule in front of every
route, and `core/mihomo` uses the same functions when the panel has a rule for a
protocol or domain. A QUIC client hello travels in a packet encrypted with keys
that follow from the connection ID, which its sender chooses. So whoever may
send a UDP packet through a node decides about every byte in there, and
`common/sniff/quic.go` and `common/ja3/parser.go` believed the lengths they
found:

- A CRYPTO frame that names more data than the packet has sliced past its end.
  So did a list of TLS versions or signature algorithms that is longer than the
  extension it is in. One such packet of one subscriber ended the process, and
  with it every node on it.
- The pieces of the client hello were put together by looking for the one that
  begins where the last one ended. An empty piece begins and ends at the same
  place: the search never got past it, and kept a core busy for good.
- A piece that was sent again, cut in another place, hid the name.

Lengths are checked now, and the pieces are sorted and joined, whatever overlaps.
`quic_malformed_test.go` has each of these packets, and a fuzz test.
`TestSing_CraftedQUICPacketsAreForwarded` in `core/sing` sends them through a
running node.

`route/route.go` holds packets back until the client hello in them is complete.
There was no end to that: a client that went on sending unfinished ones had
all of them kept, in 64 KB each. After eight packets the flow now goes on
without a name.

## What it costs to look at a connection

- `common/sniff/tls.go` had Go's TLS server read the client hello, and let it
  run on: it agreed on keys (X25519 and ML-KEM) with a client that was not
  there, and then found that it had no certificate. The handshake now ends once
  the hello is read. A connection that carries TLS costs a Shadowsocks node 580
  us of CPU instead of 780 to 855, and a VMess node 690 instead of 960 to 1025.
- `common/sniff/http.go` read up to 4 KB of whatever a client sent as the first
  line of a request, and put all of it in the error saying that it was not one.
  The error is kept in the connection's metadata for as long as it is open:
  4 KB for each connection that carries anything but TLS, HTTP or DNS. The first
  eight bytes now decide whether it can be a request.

`tls_test.go` covers both.

## Removing many users at once

`protocol/{trojan,vless,hysteria2}`: `DelUsers` walked over all connections of
the node once for each removed user. A node with 5,000 connections that loses
1,000 of its users went through 5 million entries, holding up its reports and
the change itself. `userlist.CloseConnections` walks over them once.

## Shadowsocks and VMess with many users

`protocol/shadowsocks/inbound_multi.go` used the fork's own copy of the AEAD
service and `protocol/vmess/inbound.go` upstream's sing-vmess. Both tried the key
of every user for each new connection: with 20,000 users 118 ms and 1.4 ms of
CPU, against 0.4 ms with one. They now import the repaired modules V2bX pins,
`github.com/sagernet/sing-shadowsocks/shadowaead` and
`github.com/wyx2685/sing-vmess` (`third_party/README.md`), which the Shadowsocks
2022 and the VLESS inbound were using already. The fork's
`common/shadowaead` has no other user left. It also ended the process when a
client named a chunk longer than the protocol allows.

## Several datagrams at a time

A gigabyte of QUIC costs a node ten times the CPU of a gigabyte over TCP. Each
datagram was a system call and a wakeup on the socket, a timer, and a record and
another system call towards the client. V2bX's `common/udprelay` takes all there
are at once. The fork has three places for it, and is as before where they are
not used:

- `route/conn.go`: `RelayPackets` carries a UDP flow between the client and the
  socket opened for it. A flow through another outbound is copied as before.
- `common/listener`: `NewDatagramSocket` reads and writes the socket that all
  users of a Shadowsocks inbound share. A datagram waits for its user in a buffer
  of its size; it used to hold 64 KB.
- `common/uot/router.go`: `Conn` says how the datagrams of a UDP-over-TCP
  connection are framed, so that they can be read and written together.

A flow of no protocol the sniffer knows had no timeout, unless the inbound set
one: it stayed, with its socket, for as long as the connection of a client that
had forgotten about it. It now ends after five minutes of silence.

Tests: `listener_udp_test.go`, and in V2bX `common/udprelay` and
`core/sing/udp_batch_test.go`.

## UDP sessions that nobody serves

A UDP session that a node refuses, for a rule of the panel or for its
destination, was never closed: the connection of the client is served by the one
that reads it, and that one had gone. Each kept a goroutine and what it refers
to until the client left (`route/route.go`). `route/conn.go` left the socket it
had opened for a session open when the client was gone before the answer that the
session was there. `TestSing_RefusedUDPLeavesNothingBehind` in `core/sing`.

## Packets a Shadowsocks node refuses

`protocol/shadowsocks` wrote a line to the log for every packet it refused. A
device whose user has been removed goes on sending, and anybody else can. Ten
lines in ten seconds are written now, and then how many more there were
(`refused_test.go`).

Use `scripts/prepare_tls_dependencies.py` to verify the complete pinned source
and apply the patch into an isolated directory. Test and release workflows
explicitly select the resulting alternate modfile. Standard `go.mod`/`go.sum`
retain upstream provenance; plain Go commands without the alternate modfile
do not select the repair. No published dependency or production change claimed.
