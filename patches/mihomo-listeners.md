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

And what UDP lost on its way:

- **An association that is over.** Only the listener sees the client end one, and
  it told nobody. A packet now has the association's context (`UDPPacketContext`
  in `constant/adapters.go`), and with it the node ends what it keeps for that at
  once, where it used to wait for two quiet minutes. Hysteria 2 has no message for
  it. TUIC's ends with a Dissociate, the others' with their stream.
- A client that no longer read could keep its association for good: the end of it
  waited for the answer that was being written. The connection is closed first now
  (`listener/sing/sing.go`).
- **Trojan** ended an association at the first packet to a domain, which is what
  sing-box's and Xray's clients send, and at the first of more than 8 KB. It cut an
  answer of more than 8 KB into several. The client gets no part of one now: many
  clients end the association for a packet of that size
  (`transport/trojan/trojan.go`, `listener/trojan`).
- **Plain VLESS**, which Xray's clients use for the ports 53 and 443, wrote each
  answer in two pieces, and with it two TLS records and two system calls. And
  nothing in it says whom it is from, so it has to be from whom the client asked
  (`listener/sing_vless/service.go`; `third_party` has the same for plain VMess
  and for UDP over TCP with one destination).

And a listener that ends as it begins:

- **Hysteria 2** began in a goroutine of its own. Whoever closed the listener at
  that moment read what the goroutine was writing, and nobody heard of a failure
  (`listener/sing_hysteria2/server.go`). It has begun now when the node gets it.
  With a realm, which V2bX does not offer, it is as it was: that may wait for the
  network.

Tests: `transport/shadowquic/state_test.go`, `transport/trojan/packet_test.go`,
`listener/sing/sing_test.go`, `listener/sing_vless/service_test.go`, and in V2bX
`core/mihomo/crafted_datagrams_test.go`, which sends the messages above to running
nodes, `udp_test.go` and `shadowquic_test.go`, and `server_test.go`, which ends
every kind of node the moment it has begun.
