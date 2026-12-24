# Multiplexed connections of the sing core

Repair of the pinned `github.com/sagernet/sing-mux`, with which sing-box serves
the multiplexed connections of its clients (`MultiplexConfig` of a node on the
sing core). In `h2mux.go`:

- A stream that came while its connection ended was offered to an `Accept` that
  nobody called any more. It waited for good, with its goroutine and buffers.
- The connection is closed by who serves it and by who accepts its streams. When
  both did at the same time, both closed the same channel, which ends the
  process.
- `Close` of a stream waited for a write that was under way, and that waited for a
  client that does not read. So the stream of a user who had been removed stayed
  until the client was gone, and with it whoever had closed it. `Close` returns
  now, and the stream is reset.

Two data races of a client: a connection that ended as soon as it had begun was
closed before its session knew it (`h2mux.go`), and a stream looked at its reader
while the answer to its request set it (`h2mux_conn.go`; the metacubex copy has
that already).

Tests: `h2mux_test.go`.
