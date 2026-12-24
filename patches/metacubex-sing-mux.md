# Multiplexed connections of the mihomo core

Repair of the pinned `github.com/metacubex/sing-mux`, with which mihomo's
listeners serve clients that have `smux` in their configuration (`core/mihomo` in
V2bX). In `h2mux.go`:

- A stream that came while its connection ended was offered to an `Accept` that
  nobody called any more. It waited for good, with its goroutine and buffers.
- The connection is closed by who serves it and by who accepts its streams. When
  both did at the same time, both closed the same channel, which ends the
  process.
- `Close` of a stream waited for a write that was under way, and that waited for a
  client that does not read. So the stream of a user who had been removed stayed
  until the client was gone, and with it whoever had closed it. `Close` returns
  now, and the stream is reset.

And a data race of a client: a connection that ended as soon as it had begun was
closed before its session knew it.

Tests: `h2mux_test.go`, and in V2bX `core/mihomo/h2mux_test.go`, where a ShadowQUIC
node waited 30 seconds for such a user to go.
