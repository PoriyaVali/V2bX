# Datagrams of the Hysteria 2 core

Repair of the pinned `github.com/apernet/hysteria/core/v2`, which serves V2bX's
native Hysteria 2 nodes (`core/hy2`).

- `internal/frag/frag.go`: a client says how large a datagram it takes. An answer
  that does not fit is sent in fragments, and their number has one byte. A
  client that left room for a few bytes made it more than 255: the count was cut
  to that byte, the fragments were written past the end of the list, and the
  process ended with every node on it. An answer that takes more is lost now, as
  one with no room at all was before.
- `server/udp.go`: a fragment made a session, with its goroutines, whether or not
  the others ever came, and each session kept what it had. The fragments of all
  sessions of a connection now share a table of 64 places, in which a later
  datagram takes the place of one that never became whole. A session is made for
  whole datagrams only. What was put together is no longer kept after that.

`core/hy2/crafted_datagrams_test.go` in V2bX does both to a running node.
