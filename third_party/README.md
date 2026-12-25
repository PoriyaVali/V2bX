# Pinned protocol sources

These local modules preserve the exact dependency versions selected by V2bX.
They carry repairs, and faster code where a node spends its time, without
requiring a dependency upgrade.

| Local module | Upstream version | Changed source |
| --- | --- | --- |
| `sing-anytls` | [`github.com/anytls/sing-anytls@v0.0.11`](https://github.com/anytls/sing-anytls/tree/v0.0.11) | `service.go`: publish an immutable authentication table atomically; acknowledge a new stream (SYNACK) when it opens rather than after the dial; close a stream whose destination cannot be read. `session/session.go`: a control frame's write deadline covers only its own write, and one stuck behind a write that has stopped moving closes the session; data larger than one frame is split, and only its first piece is copied. `session/stream.go`, `session/client.go`: why a stream closed is published atomically, and its hook is there before it can close |
| `sing-shadowsocks` | [`github.com/sagernet/sing-shadowsocks@v0.2.8`](https://github.com/SagerNet/sing-shadowsocks/tree/v0.2.8) | `shadowaead_2022/service_multi.go`: publish PSK, identity and cipher tables as one immutable generation; change one user without preparing the others again. `shadowaead/users.go`, `attempt.go` (new) and `service_multi.go`: find the user of a connection or packet among thousands. `shadowaead/aead.go`, `protocol.go`, `service.go` and `shadowaead_2022/protocol.go`, `service.go`: readers and writers hold a buffer only while there is data in it, refuse a chunk longer than the protocol allows, and pad with zeros. `internal/udpnat` (new), and `none.go`, `shadowaead/service.go`, `service_multi.go`, `shadowaead_2022/service.go`, `service_multi.go`, `relay.go`, which use it: UDP sessions that do not wait for each other |
| `sing-quic` | [`github.com/sagernet/sing-quic@v0.6.5`](https://github.com/SagerNet/sing-quic/tree/v0.6.5) | `tuic/service.go`: publish paired user/password tables atomically and admit one authentication stream per session; close the connection of a user who is removed. `hysteria/service.go`: replace the user table atomically; close the connection of a user who is removed. `hysteria2/service.go`: publish the user/password table atomically, track sessions and close connections on user removal or password rotation, and mark sessions authenticated atomically only after BBR admission checks. `hysteria2/internal/protocol/proxy.go`: send the padding that was made for a response. `internal/datagram` (new), and in all three `packet.go`, `service.go`, `service_packet.go`, `client.go`, `client_packet.go`, `hysteria/protocol.go`, `tuic/protocol.go`, `address.go`, `congestion.go`: datagrams in as few messages as the path allows, put together within bounds, several at a time; limits for what a client may open |
| `sing-vmess` | [`github.com/wyx2685/sing-vmess@v0.0.0-20250723121437-95d5ab59ff92`](https://github.com/wyx2685/sing-vmess/tree/95d5ab59ff92) | `vless/vision_utls.go`: Vision takes the metacubex/utls connections sing-box 1.13's REALITY server makes. `vless/vision.go`: the TLS connection's address is carried as a pointer, not a uintptr; a connection type without input buffers is refused. `vless/service.go` and `service.go`: publish paired user/flow/key tables atomically so concurrent updates cannot race or tear handshakes. `users.go` (new) and `service.go`: find the user of a VMess connection among thousands, and keep the derived keys of users who stay. `chunk_batch.go` (new) and `protocol.go`: the chunks of one write leave together; `chunk_length_stream.go`, `chunk_length_aead.go`: a write that fails gives its lock back; `service.go`, `client.go`: room for that. `mux.go`, `mux_stream.go` (new), `mux_handler.go` (new): the mux.cool server, written anew. `vless/vision.go`: a block header cut in two is put together; padding is zeros. `go.mod`, `go.sum`: require metacubex/utls |
| `metacubex-sing` | [`github.com/metacubex/sing@v0.5.8`](https://github.com/MetaCubeX/sing/tree/v0.5.8) | `common/canceler/packet_timeout.go`, `common/canceler/packet_wait.go`: a UDP session's activity time and timeout behind a lock, as upstream sing has them. `common/uot/conn.go`: a UDP-over-TCP connection to one destination carries only that one's packets |
| `metacubex-sing-vmess` | [`github.com/metacubex/sing-vmess@v0.2.5`](https://github.com/MetaCubeX/sing-vmess/tree/v0.2.5) | What `sing-vmess` has for the users of a VMess connection, its chunks and mux.cool, in the same files but for the module they import: `users.go`, `chunk_batch.go`, `mux.go`, `mux_stream.go` (all but `mux.go` new), `protocol.go`, `chunk_length_stream.go`, `chunk_length_aead.go`. `service.go`, `client.go` and `mux_handler.go` (new) fit them to mihomo's handlers. `service.go`: a UDP connection to one destination gets only that one's answers. `go.mod`: the version of the language |

Original licenses, module manifests and all other upstream files are retained.
`upstream-manifest.json` records every original file and both its upstream and
patched SHA256 for all 490 original files. The declared source files, and
sing-vmess's `go.mod` and `go.sum`, are the only changes to upstream files; the
added files, most of them regression tests, are recorded separately with their
hashes.
`go.mod` in the repository root selects these modules with relative replacements;
the upstream version requirements remain unchanged.

The Shadowsocks repair retains existing UDP NAT and session state. Authentication
and response encryption use the same table generation, and input keys are copied
before publication. AnyTLS readers use a single immutable password table. An
optional authenticated-session callback lets the patched sing-box inbound close
physical pooled sessions when their user is removed. TUIC readers obtain the
user and password from the same generation, and a compare-and-swap prevents two
authentication streams from closing the session's authentication signal twice.
None of these repairs holds a user-update lock during network I/O.

The sing-vmess module is the one the pinned sing-box fork's VLESS inbound uses.
Its Vision found the TLS connection under a VLESS stream only if it was a
crypto/tls or an xtls/reality one, while sing-box 1.13 serves REALITY with
metacubex/utls. Every user of a VLESS REALITY node with `xtls-rprx-vision` was
refused ("vision: not a valid supported TLS connection"), and those are the
nodes the setup wizard places on the sing core. Vision also turned a uintptr
back into pointers to the connection's buffers, which Go's pointer checks, on
under the race detector, end the process for. `vless/vision_utls_test.go` and
`vless/vision_test.go` are the regressions; `cmd/irboard_served_test.go` dials
real REALITY Vision nodes on every core.

metacubex/sing is the sing library mihomo is built on. sing-quic's Hysteria2
server times out each UDP session with its `canceler.TimeoutPacketConn`, which
notes activity when a packet is read and when one is written. mihomo's
listener reads a session on one goroutine while its tunnel, V2bX's Mihomo core
here, writes the replies on another, and both wrote the activity time with no
lock: a data race on every Hysteria2 node's UDP on the Mihomo core, found by
the race detector once `cmd/irboard_served_test.go` sent UDP. Upstream sing
(`github.com/sagernet/sing`) guards it with a lock; metacubex/sing has not
taken that change, v0.5.9 included. The copy takes upstream's version of the
two files; `common/canceler/packet_timeout_race_test.go` is the regression.

A connection of plain VMess UDP, and one of UDP over TCP that is made for one
destination, has no room to say whom a packet is from: its client takes all of
them for answers of that destination. The Mihomo core's sockets hear from
others as well, so both now carry only what is from there
(`common/uot/conn_test.go`, `metacubex-sing-vmess/answer_test.go`).

The AnyTLS weak-link repairs: a v2 client closes a reused session unless the
server acknowledges a new stream within three seconds, and the acknowledgement
used to wait for sniffing, DNS and the destination's dial, so slow sites and
lossy links killed healthy sessions (`core/sing/anytls_synack_test.go`). A
control frame's five-second deadline was set on the whole connection before
taking the write lock, cutting data writes still draining over a slow link and
then closing the session. Data writes still carry no deadline, so that a slow
link is never cut, and go out in pieces of at most 16 KiB (a client's padded
records whole up to that size), each noting progress; a control frame waiting
behind one that has handed nothing to the connection for 30 seconds - a peer
that stopped reading, or a dead path - closes the session instead of hanging
with it, however long a moving write takes. And a write over 65535 bytes went
out as one frame with a wrapped length (`sing-anytls/session/write_test.go`).

Real protocol regressions live in `core/sing/ss2022_audit_test.go` and
`core/sing/anytls_users_audit_test.go`. Recheck these tests and the provenance
manifest when changing these pinned sources. The separate stable-identity fix
in Xray's Shadowsocks 2022 inbound is pinned by the root replacement to
`github.com/PoriyaVali/Xray-core@v1.260909.1`; the physical AnyTLS/TUIC retirement
fixes are pinned to `github.com/PoriyaVali/sing-box@v1.13.21-v2bx.2`.

## Users of a Shadowsocks or VMess connection

Neither protocol says whose a connection is; the server has to try its users'
keys until one fits. Upstream tries them in the random order of a Go map, and
for Shadowsocks each try is an HKDF and a decryption. With 20,000 users on a
node, a new Shadowsocks connection took 118 ms of CPU and every UDP packet from
a new port as much, so that a few dozen clients kept a core busy; VMess took 1.4
ms. Anyone could cause the same with random bytes.

`shadowaead/users.go` tries whoever came from the same address before, then
those who were active in the last two minutes, then in the last hour, and then
everyone. Removed users stay in the list for a day, unless there are many of
them: their devices go on trying, and have to be told from strangers at the
cost of one key instead of all. `attempt.go` derives the subkey and checks the
first bytes without allocating, about four times as fast as before, which is
what a stranger costs. `sing-vmess/users.go` does the same for VMess with the
users of the last ten minutes. With 20,000 users a connection now takes the CPU
it takes with one, 0.3 to 0.45 ms with everything a connection needs.

Changing users got cheaper with it. A VMess node derived all keys again for each
change of its user list (56 ms and 470,000 allocations with 20,000 users, 1.8 ms
now), and Shadowsocks 2022 prepared all users again for each one that Xray added.

`shadowaead/aead.go` also had a way to end the whole process: a client with a
valid key that announced a chunk of 65535 bytes made the server slice past its
buffer. Such a length is refused now, before anything is read. And its readers
and writers kept 32 KB and more for each connection, for as long as it was open.

## Padding

Shadowsocks 2022, Vision and the Hysteria2 TCP response extended a pooled buffer
by the length of the padding and sent what happened to be in that memory: pieces
of other users' traffic, already decrypted. The content went to an authenticated
peer inside of the encryption, not to someone on the wire, but it was not theirs.
Padding is zeros now, or what the protocol made for it.

## VMess chunk by chunk

VMess seals a stream in chunks of 15,000 bytes. `sing-vmess` wrote each of them to
the connection by itself, after copying it: a download, which sing copies in
pieces of 64 KB, took five system calls, WebSocket frames or gRPC messages for
each piece. `chunk_batch.go` seals all chunks of a piece into one buffer and
writes that. A download over plain TCP went from 13 to 21 Gbit/s on the test
machine, with 0.66 s of CPU per GB instead of 1.08; over WebSocket it takes 0.68
instead of 0.87. The chunks on the wire are the same.

`StreamChunkWriter` and `AEADChunkWriter` kept their lock when a write failed, so
the next one to write to the broken connection waited forever.
`chunk_batch_test.go` covers both, for every cipher and option.

## mux.cool, and with it UDP

Xray's clients put several streams into one connection when mux is turned on. All
clients of VLESS and VMess, sing-box's and mihomo's too, send UDP that way
(XUDP), each flow in a connection of its own. The server for it has been written
anew for both cores that use these modules, `sing-vmess` for sing and
`metacubex-sing-vmess` for mihomo; `shared_test.go` there keeps the two the same.

What was wrong:

- When a client gave up a download, the mihomo core went on taking it to the end:
  the client threw it away, and the user paid for it.
- A stream that took the ID of an earlier one left that one behind for good, and
  every frame for a stream that was over started a goroutine to answer it.
- Two streams that answered first at the same moment could mix up the response of
  the protocol below, and pieces of one stream could overtake each other.
- A write of more than 65535 bytes was sent with the wrong length, or ended in a
  panic.
- Closing a stream waited for the client to read. A client that reads nothing held
  up whoever closed it, which may be the removal of its user.
- A stream had no read deadlines, so the sing core took its first bytes through
  one more goroutine and buffer, and moved a timer for each datagram.

Each datagram went to its reader in five steps through a pipe, and came off the
connection a few bytes at a time. Now a connection is read in pieces of up to
16 KB and the datagrams are handed on where they stand; a quiet flow holds 2 KB.
QUIC-like uploads of 400 Mbit/s take this much CPU per GB:

| | before | now |
| --- | --- | --- |
| VLESS over TLS, sing | 13.8-16.2 s | 8.6-8.9 s |
| VMess over WebSocket, sing | 15.4-18.2 s | 9.6-9.7 s |
| VLESS over TLS, mihomo | 16.4-16.9 s | 11.4-11.7 s |
| VMess over WebSocket, mihomo | 19.0-19.5 s | 12.3-13.5 s |

`mux_test.go` has a client that writes and reads frame by frame, for all of the
above, and a fuzz test. `cmd/irboard_mux_test.go` runs an Xray client with mux
against every core.

## UDP of Shadowsocks

All users of a Shadowsocks node send their datagrams to one socket, and one
goroutine reads it. It put each into the queue of its session, and waited if
there were 64 in it. The queue of a user at the speed limit is always full: as
long as that user went on sending, nobody else's UDP came through, and if the
session ended at the wrong moment, nobody's did until the node was restarted.
`core/sing/udp_batch_test.go` has a user do that, and
`TestSessionsEndAtAnyMoment` ends sessions while datagrams arrive.

`internal/udpnat` never waits. What a session has no room for, 512 datagrams or
512 KB, is lost, as on a link that is too slow. Two more things went wrong with
the sessions: one that ended took the one that had followed it out of the table
and closed it, and the answers of a Shadowsocks 2022 session went to the address
it began from, not to the one its client had moved to.

Answers are sealed and sent as many at a time as there are.

## Datagrams over QUIC

TUIC and both Hysterias carry a UDP datagram in one QUIC message, or in pieces if
it does not fit. Each had its own code to put the pieces together, and TUIC's
added up their lengths in 16 bits: a subscriber who sent two pieces of 40 KB made
the server write 80 KB to a buffer for 14. That ended the process, and with it
every node on it (`core/sing/tuic_datagrams_test.go`). What a client never
finished was kept for ten seconds, however much it was. `internal/datagram` does
it for all three. It has places for 64 unfinished datagrams of a connection, and
drops one that is longer than UDP allows. An address cut short, or longer than
the protocol allows, is refused.

A message was taken to have room for 1,200 bytes. A QUIC connection inside of the
tunnel sends datagrams of 1,250 and more, so each of them went in two. quic-go
finds out how large a packet the path takes, but a message that has no room in
one it throws away without a word. It tells the congestion control the size:
`Path` stands in between and learns it there. If the client has moved to another
address since, it is back to what every path takes.

A client could open 2^60 streams at a time, and the server had a goroutine and a
buffer for each. It is 4,096 now, as with V2bX's Hysteria2 core. TUIC reads no
stream of a client before it knows who that is.

QUIC-like traffic of 400 Mbit/s, in datagrams of 1,250 bytes, takes this much CPU
per GB on the sing core, with all of the above and `common/udprelay`:

| | down before | now | up before | now |
| --- | --- | --- | --- | --- |
| Shadowsocks aes-128-gcm | 10.2 s | 7.2 s | 8.0 s | 5.6 s |
| Shadowsocks 2022 aes-128-gcm | 8.4 s | 5.7 s | 6.6 s | 3.8 s |
| VLESS over TLS | 8.3 s | 5.5 s | 7.1 s | 4.3 s |
| VMess over WebSocket | 8.4 s | 5.4 s | 7.9 s | 5.6 s |
| Trojan | 7.4 s | 4.4 s | 7.3 s | 6.3 s |
| AnyTLS | 16.7 s | 5.9 s | 12.1 s | 8.6 s |
| Hysteria2 | 18.4 s | 11.8 s | 15.4 s | 11.3 s |
| TUIC | 19.4 s | 12.2 s | 15.5 s | 11.5 s |
