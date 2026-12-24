# What a client may send to a mihomo listener

Repair of the pinned `github.com/PoriyaVali/mihomo` fork, whose module path is
`github.com/metacubex/mihomo`. V2bX's mihomo core (`core/mihomo`) runs its
listeners. In each of these cases one crafted message ended the process, and
with it every node on it; for the first it took no user.

- **TUIC, a domain of 255 bytes.** Its length has one byte, and
  `transport/tuic/{v4,v5}/protocol.go` made room for one more than that, counted
  in that byte: for nothing, and wrote to it. The address is read before it is
  known who the client is.
- **Domains of 254 and 255 bytes, on Trojan, TUIC, Shadowsocks, Mieru, Sudoku,
  Snell, ShadowQUIC and SOCKS.** `adapter/inbound/util.go` cut the domain out of
  the address with an end that was counted in one byte as well. So did Snell's
  client in `transport/snell/snell.go`.
- **TUIC, a client that takes small datagrams only.** A client says how large a
  datagram it takes. An answer that does not fit is cut into pieces by what is
  left beside the header, which was nothing, or less
  (`transport/tuic/v5/frag.go`). Such an answer is lost now, and so is one that
  would take more than 255 pieces.

And what a client could make a node hold:

- The pieces of a TUIC datagram were kept until the last one had come, for each
  association, however many: 2 KB for a message of 20 bytes. There is now one
  table for a connection. It has 64 places, and a later datagram takes the place
  of one that never became whole. A session is made for whole datagrams only.
- A TUIC client that had not logged in had every message read and kept, and
  could open 4 billion streams, as could one of ShadowQUIC. A node now waits for
  the login before it takes streams, holds 64 messages at a time until then, and
  serves 4,096 streams of a connection at once. 64 KB for a datagram that comes in
  a stream are taken as it comes, not when it is announced.
- After the login, the datagrams of a client are handled in the order they come.
  Each had a goroutine of its own, and overtook others.
- ShadowQUIC says in a stream which address the ID of a datagram stands for, and
  the datagram can be there first. 32 waited for each ID, of 65,536 on every
  connection, and what came late for a closed association waited for good. Those
  of the last 64 such IDs wait now (`transport/shadowquic/state.go`).
- A closed UDP association of ShadowQUIC left a goroutine and its queue behind
  until the connection ended: 11 KB for each DNS query of a phone that stays
  connected all day (`transport/shadowquic/packet.go`).

Tests: `transport/shadowquic/state_test.go`, and in V2bX
`core/mihomo/crafted_datagrams_test.go`, which sends all of this to running nodes,
and `shadowquic_test.go`.
