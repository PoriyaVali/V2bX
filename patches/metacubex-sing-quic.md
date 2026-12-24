# Hysteria 2 on the mihomo core

Repair of the pinned `github.com/metacubex/sing-quic`, whose Hysteria 2 server
mihomo's listener uses (`core/mihomo` in V2bX). The copy of
`github.com/sagernet/sing-quic` in `third_party`, which the sing core uses, has the
same repairs in another form.

- `hysteria2/packet.go`: a client says how large a datagram it takes, and an
  answer that does not fit is cut into fragments by what is left beside the
  header. With nothing left the loop that cuts never ended, or sliced with a
  length below zero and ended the process with every node on it. Such an answer
  is lost now, and so is one that would take more than the 255 fragments the
  protocol can count.
- Fragments made a session, whether or not the others ever came, and were kept
  for ten seconds each, however many. Those of all sessions of a connection now
  share a table of 64 places, in which a later datagram takes the place of one
  that never became whole, and a session is made for whole datagrams only
  (`hysteria2/service_packet.go`).
- `hysteria2/service.go`: a client could have 2^60 streams at a time; it is 4,096
  now. Two logins at the same time wrote the user of the connection without a
  lock, and started two readers for its datagrams.

`core/mihomo/crafted_datagrams_test.go` in V2bX.
