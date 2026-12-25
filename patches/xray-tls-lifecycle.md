# Xray TLS lifecycle patch

This is an uncommitted local patch against the exact dependency already pinned
by V2bX: `github.com/PoriyaVali/Xray-core v1.260909.1`, origin commit
`2d862f10203e86890ff035fc25516ca3193edb6f`. Its package module path remains
`github.com/xtls/xray-core`. The original source and MPL-2.0 LICENSE are retained
in the isolated prepared source; no third-party source license is replaced.
`xray-tls-lifecycle.json` records the module checksums and hashes of each changed
file. Apply the accompanying patch only after verifying those base hashes.

The ordinary TLS server path previously replaced a shared certificate pointer
without synchronization, permanently stopped reloading after a transient file
read failure, and published expired or unrelated certificate pairs. Local,
verified TLS handshakes reproduced the latter two failures against the pinned
source before modification. Existing V2bX decoy tests already document and skip
the pointer race under the race detector.

The patch changes ordinary serving certificates to immutable snapshots selected
through synchronized sources. File checks happen on new handshakes, at most
every five seconds (a shorter configured OCSP interval is also honored), and
retry after invalid or missing files. Complete pairs must be currently valid
and permit TLS server authentication. V2bX supplies its configured certificate
domain as the required identity, so renewal can discard obsolete extra SANs.
Generic callers without that explicit identity retain every DNS/IP identity
of the original pair. SNI matching uses SAN verification,
including the usual single-label wildcard rule. Unknown or absent SNI retains
the existing fallback policy unless `rejectUnknownSni` is enabled.

OCSP refreshes publish a new snapshot asynchronously and use a client with a
ten-second timeout. No certificate file watcher/ticker survives after its TLS
config is retired. One-time loading continues to avoid reloading or OCSP work.

V2bX separately validates enabled `file`, `http`, `dns`, and `self` modes before
starting an Xray inbound. This does not issue certificates from within Xray;
the shared certificate manager owns that work. Explicit `none` retains the
existing external TLS termination policy.

Local validation completed with Go 1.27.1, `GOEXPERIMENT=jsonv2`, and an alternate
modfile selecting the prepared fork without changing the normal pinned graph:

- `TestServingCertificate*` plus existing local `TestCertificateIssuing`,
  `TestExpiredCertificate`, and `TestInsecureCertificates`: race detector PASS.
- Actual verified TLS handshakes cover missing file recovery, mismatched and
  malformed pair retention, expiry rejection, SAN identity retention,
  different CN, wildcard boundaries, serial 1 -> 2, and concurrent rotations.
- V2bX `TestXray_TLSCertificateModesUseSameLivePaths`,
  `TestXray_RejectsInvalidTLSBeforeNodeStart`, and
  `TestXray_TLSLiveCertificateRotationWithoutRestart`: race detector PASS.
  These start real VMess, VLESS, and Trojan inbounds and verify their served
  certificates with a local CA.
- `git apply --check` against the pristine cached pinned module: PASS.

A full upstream TLS-package test was attempted and FAILED in the inherited
`TestECHDial`, which makes public DNS/Cloudflare requests and panicked on a
malformed ECHConfigList. It is not a passing offline package check; subsequent
commands explicitly select local tests. An initial direct-module compilation
requested an uncached transitive dependency; subsequent validation used the
parent's cached graph with `GOPROXY=off` and `GOSUMDB=off`.

Scope limits: public ACME issuance/renewal, public OCSP services, every Xray
transport, authority-issuance mode, and callers of the legacy exported
`BuildCertificates` snapshot helper were not validated by this patch. The
ordinary V2bX-generated encipherment TLS path uses the new source. Public
issuance tests and production deployment are not claimed. The normal pinned
dependency graph remains unchanged until the reproducible patch-preparation
workflow explicitly selects the prepared sources.

## Concurrency repairs

These ride on this patch as well.

`transport/internet/kcp/receiving.go`: `ReadMultiBuffer` and `Read` took and
kept a partly read segment (`leftOver`) outside the worker's lock, which
`Release` clears it under when a connection is torn down. Closing a node's
mKCP listener while a connection was being read was a data race, which the
race detector reported (`receiving_release_test.go` reproduces it). Both now
work under the lock.

`proxy/vless/inbound/inbound.go` and `proxy/vless/outbound/outbound.go`: Vision
kept the TLS connection's address in a uintptr and turned it back into
pointers to the connection's input buffers. Go does not allow that conversion,
and its pointer checks, on under the race detector, end the process at the
first Vision connection. The address is now carried as an `unsafe.Pointer`
and offset with `unsafe.Add`. V2bX's `cmd/irboard_served_test.go` runs VLESS
Vision over TLS and REALITY, and mKCP, under the race detector.

`transport/internet/grpc/encoding/hunkconn.go` and `multiconn.go`: closing a
gRPC connection called `CloseSend` while its writer could still be in `Send`,
which a gRPC client stream does not allow, and the race detector reported it.
Both are now serialized by a send lock; `Close` still cancels the stream first,
so a `Send` held up by flow control returns (`closesend_test.go`).

`proxy/proxy.go`: a Vision connection's reader and its writer each run
`XtlsFilterTls` on what passes and read what it has learned (how many packets
are left to look at, whether the stream is TLS, whether to switch to direct
copy), on their own goroutines and with no lock. That is a data race on every
Vision connection carrying TLS in both directions at once, which is nearly all
of them; the served-node tests met it as soon as they sent TLS through a
Vision node while reading. The state is now behind a lock, and the writer
takes one consistent view of it for each write
(`vision_filter_race_test.go`).

## Finding the user of a connection

A Shadowsocks or VMess connection does not say whose it is. The server tries
the keys of its users until one fits, and took them in no useful order, so a
connection cost more the more users a node had: with 20,000 of them 35 ms of
CPU for Shadowsocks (each key takes an HKDF) and 4.5 ms for VMess, against 0.4
ms with one. A removed user's device, which goes on trying, cost all the keys
every time.

- `proxy/shadowsocks/validator.go` finds users with `shadowaead.Users` of the
  pinned sing-shadowsocks (`third_party/README.md`): whoever came from the same
  address before is tried first, then those who were active lately, then the
  rest. `protocol.go` and `server.go` hand it the client's address. A UDP
  association keeps the decoder of its user instead of making one per packet,
  and adding or removing a user no longer looks at the others.
- `proxy/vmess/aead/authid.go` tries the users of the last ten minutes first,
  the latest in front, and decrypts without allocating. `validator.go` and
  `inbound/inbound.go` remove a user without a search.
- `proxy/shadowsocks_2022/inbound_multi.go` changes one user instead of
  preparing all of them again for each that is added or removed. V2bX adds a
  node's users one by one, so a node with 5,000 users was busy for 13 seconds
  at every start and one with 10,000 for 42, serving nobody meanwhile; it takes
  0.2 s with 20,000 now. A removal can no longer fail because of somebody
  else's key, which the test of transactional removals relied on;
  `TestMultiUserRemovalLooksAtOneUser` replaces it.

With 20,000 users a connection now takes what it takes with one. The tests are
`proxy/shadowsocks/users_test.go`, `proxy/vmess/aead/users_test.go`,
`TestValidatorUsersComeAndGo` and `TestMultiUserManyUsers`.

## Large answers over Shadowsocks UDP

`proxy/shadowsocks/protocol.go`: `EncodeUDPPacket` put the salt, the address, the
content and the tag of an answer into one 8 KB buffer, and an answer may fill 8
KB on its own. From 8150 bytes on (8180 with AES-128), the panic "extending out
of bound" ended the process, for every user of every node in it. Any user could
cause that with one large datagram to a server that answers in kind. The buffer
now has room for all four (`TestLargeUDPAnswers`).

## Shadowsocks 2022 connections that never ended

`common/singbridge/pipe.go` and `packet.go` present a link to the dispatcher as
a connection of sing's, and are what the Shadowsocks 2022 inbounds copy
through. Their `Close` did nothing and they had no `CloseWrite`, so nobody
closed the inbound's end of a link:

- The outbound never learned that a client was done. After a client had closed
  its connection, the connection to the destination, both sockets and the
  buffers stayed until nothing had moved for five minutes.
- V2bX counts a link as one of its user's connections until that end is closed.
  It never was, whoever ended the connection, so the count only went up: after
  `ConnLimit` connections (1024 unless the panel or the config says otherwise)
  in total, not at once, the user was refused until V2bX was restarted. The
  links stayed in memory with it.

Both now close what they were given, `PipeConnWrapper` one direction at a time,
as every other inbound does. The five-minute timer is stopped at the end of the
copy instead of holding everything it refers to until it fires. Both give sing's
copy a buffer once there is something to put in it, where a silent connection
held one of 64 KB: 1,000 of them take 57 MB instead of 89. A packet no longer
passes through a buffer of its own that nobody returned to the pool
(`natPacketConn` in `proxy/shadowsocks_2022/inbound.go` did the same), which
halves the CPU time of a datagram. `links_test.go` covers all of it, and in V2bX
`TestXray_Shadowsocks2022ConnectionsAreForgotten` does so through a node.

## Another server for the gRPC transport

`transport/internet/grpc/hub.go` has a variable `NewServer`. V2bX sets it to serve
gRPC nodes with `common/grpctunnel` instead of google.golang.org/grpc
(`core/xray/grpc.go`). A server that has `BelowREALITY` gets to wrap the
connections that REALITY runs on. Unset, the listener makes the same server as
before.

It also listens before `Listen` returns. It did so in a goroutine and wrote what
went wrong to the log, so a gRPC node whose port was taken counted as started
and served nobody (`TestAGRPCNodeNeedsItsPort` in V2bX).

## A stream of a mux.cool connection that is refused

V2bX's dispatcher refuses connections: those over a user's limit, and all of a
user who has been removed. `common/mux/server.go` took that for the end of the
whole mux.cool connection, so one stream too many ended every other one the user
had in there. Now the client gets the end of that stream, marked as an error.
`TestARefusedStreamLeavesTheOthersOfItsConnection` in `core/xray`.

## XHTTP

`transport/internet/splithttp`, for every node with this transport:

- **Uploads filled the node's memory.** In `packet-up` a client sends posts of up
  to 1 MB and goes on to the next as soon as one is on its way. The server read
  each of them whole, and only then waited for its turn. One upload to a server
  that was slower than its client held 250 MB. `upload_queue.go` now receives a
  post when it is the next, or while less than 2 MB wait for the destination,
  or after ten seconds, before a CDN gives up on the node. The posts are read
  into pooled buffers and handed on in one piece: they were allocated for each
  post, 2 GB for every GB uploaded, and passed on 8 KB at a time through a heap
  and a channel.
- **`stream-up` did not work over HTTP/1.1**, which is what nginx speaks to a node
  unless told otherwise, and many CDNs. Before net/http sends the header of an
  answer it takes 256 KB of the request, and waits for them. The handler now
  asks for both directions at the same time.
- **A listener that was closed left its connections open.** They went on being
  served by an inbound that no longer existed. Closing it now closes them.
- **Closing a connection waited for its client.** `httpServerConn.Close` needed a
  lock that a blocked write holds, so removing a user in the middle of a download
  waited until the client took something. The write is given up now.
- A session kept a goroutine for 30 seconds after it was over, and the padding of
  `stream-up` one for up to 80.
- Whoever tunes sockets can find the one below a connection (`NetConn`). V2bX's
  limit on unsent data never reached XHTTP nodes.

`hub.go` has a variable `NewServer`, like the gRPC transport. V2bX sets it to
serve HTTP/2 with `common/h2tunnel` (`core/xray/xhttp.go`): net/http's own holds
100 KB for each connection that does nothing, moves everything through three
goroutines and sends 8 KB at a time. Requests that come over HTTP/1.1 stay with
net/http. Unset, net/http serves them all.

The certificates of `splithttp_test.go` name their host as a SAN: this fork
does not serve others.

## UDP

A session with one destination was fine, and apps that use QUIC or play games have
sessions with many.

- **`proxy/freedom/packets.go`** hands a UDP session to whoever sets `OpenPackets`:
  `core/xray/packets.go` of V2bX. Freedom knew one name per session, the last that
  the client had used for an address, and gave that for whatever came from there;
  each new name was looked up while everything else waited, and an address that
  could not be reached ended the session. V2bX's answers bear the name that was
  asked for, look-ups run beside the session, and what cannot leave is lost
  alone. The final rules hold for each packet, both ways: they are asked through
  the session (`Blocked`). Sessions that freedom changes on their way (noises, a
  fixed destination, PROXY protocol, a dialer proxy, masks) stay with it, and so do
  all of them if the variable is unset.
- **`transport/internet/udp/hub.go`** gives the packets that have come together from
  one client to `Serve`'s receiver in one piece, and sends as many at a time.
  `NewDatagramSocket` is how; V2bX sets it to `common/udprelay` (recvmmsg, sendmmsg,
  GRO and GSO, and a receive buffer of 4 MB, since all users share the socket).
  Unset, it goes packet by packet. The channel between the reader and the inbound,
  which dropped packets when it was full, is gone.
- **`app/proxyman/inbound/worker.go`**: 512 KB of a client's packets may wait for
  their session, not 16. A fast client lost a third of what it uploaded. Closing
  the worker ends its sessions; each kept a goroutine, and what that held, for
  good. A session that ends no longer takes the next one of the same client with
  it (`removeConn`).
- **`common/singbridge/packet.go`** (`ServePacketConn`), **`proxy/shadowsocks`,
  `proxy/shadowsocks_2022`, `proxy/trojan`, `common/mux/writer.go`,
  `transport/internet/udp/dispatcher.go`** pass on the packets that they get
  together, in one write. Each packet took a TLS record and a system call.
- **Trojan**: a packet that left no room for its header in 8 KB ended the session.
- **Shadowsocks 2022**: the answers of a session go to the latest address of its
  client, as the protocol wants, not to the first.
- **Shadowsocks**: a sender that is none of the users leaves nothing behind. Each
  kept a goroutine and an entry for two minutes.
- **`common/log`** has `Enabled`: whether a message of a severity goes anywhere. Two
  messages were put together for every packet, to be thrown away
  (`common/errors.doLog`).

A gigabyte of datagrams of 1200 bytes, down and up, in seconds of CPU:

| | before | now |
|---|---|---|
| Shadowsocks AEAD | 27.7, 36.4 (57 % of it arrived) | 20.5, 14.6 |
| Shadowsocks 2022 | 19.8, 17.6 (85 % of it arrived) | 13.2, 11.4 |
| VLESS over TLS | 19.0, 15.7 | 13.0, 12.1 |
| Trojan over TLS | 21.3, 20.5 | 15.3, 12.1 |

The tests are `TestUDPPacketsAreWrittenTogether`, `TestDatagramsGoTogether` and
`TestEnabled` here, `TestPackets_*` and `TestPacketsOfAMuxAreWrittenTogether` in
`core/xray` of V2bX, and `cmd/irboard_served_test.go`.
