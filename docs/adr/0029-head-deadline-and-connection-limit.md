# 0029. A deadline for a request head and a connection limit per listener

- Status: Proposed
- Date: 2026-12-17

## Context

Pingora 0.9.1 limits one read to 60 seconds
(`pingora-core/src/protocols/http/v1/server.rs`, the `read_timeout` of the
HTTP session), not the time until a whole request head is complete. A
client that sends one byte per second keeps its connection, and
`scripts/overload.py` showed 100 of them still connected after a minute. A
listener also has no limit on the number of open connections.

## Decision

The proxy wraps the downstream stream in a type of its own. `ServerApp`
hands `process_new` a `Box<dyn IO>`, so this needs no fork of Pingora and
no unsafe.

- The wrapper watches the reads of one request. The deadline starts with
  the first byte, not with the connection, so an idle keep-alive connection
  keeps the existing 60 second wait.
- Before the deadline, reads pass through unchanged, byte for byte. At the
  deadline the read fails with a timeout. When at least one byte of the head
  had come, the wrapper writes `408 Request Timeout` with `Connection: close`
  best effort and the connection closes. Without a byte it closes silently.
- The wrapper stays on a connection for its whole life. Pingora hands the
  returned stream back for the next request of a kept-alive connection, so
  `process_new` drives those requests in a loop, with one clock per request
  and one connection slot held from the first request to the close.
- The end of the head is signalled from `early_request_filter`, the earliest
  request filter, through a task local clock. A connection on which the proxy
  has already written something is never cut by the deadline, so an upgraded
  connection and a streamed response stay open even if that marker is late.
- `head-timeout` is per listener. The default is 10 seconds, the range 1 to
  60.
- `max-connections` is per listener, and zero means no limit, which is the
  default. A connection above it is closed at once and counted.
  `arkgate_downstream_connections` shows the connections that are served,
  `arkgate_downstream_refused_total` the refused ones and
  `arkgate_head_timeout_total` the late heads.

## Alternatives

- Read the head first and rewind it with `Stream::rewind`. Rejected: every
  byte of every request is read and copied twice, and a second search for
  the end of the head could disagree with Pingora's own parser.
- A watchdog that drops the connection at the deadline. Rejected: without
  seeing the first byte it cannot keep the idle wait, and dropping the
  future in the middle of a response is not a clean close.

## Consequences

- Cost on the normal path: one timer poll, one atomic test and one more
  dynamic dispatch per read, and one atomic increment and decrement per
  request. No copy, no thread and no timer per connection.
- The connection limit acts after the TLS handshake, because the listening
  Service completes the handshake before the application sees the stream.
  Refusing before it would need a fork of the accept loop.
- The answer to a late head is written from the read wrapper, because
  Pingora closes a broken downstream without an answer.
- Every keep-alive request gets its own deadline. A pipelined request behind
  the first head is not limited on its own.
- HTTP/2 is not handled, because the listener does not offer it today: no
  `enable_h2` and `h2c` is off. When it is turned on, this deadline needs
  another look: an HTTP/2 stream head is a frame, not text, streams are
  multiplexed, and Pingora may process a stream in a spawned task where the
  task local clock is not set.
- HTTP/2, WebSocket upgrades, long uploads and `Expect: 100-continue` are not
  changed: the head marker ends the deadline, and no byte is held back.
