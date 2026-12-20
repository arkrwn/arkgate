# 0050. Bounded inspection of WebSocket messages

- Status: Accepted
- Date: 2026-12-20

## Context

Arkgate currently inspects the HTTP handshake of an upgrade request. Once the
upstream returns `101 Switching Protocols`, Pingora forwards the upgraded byte
stream without a WebSocket-aware policy. This leaves the application protocol
outside the security boundary described by the route.

The current adapter recognizes the tunnel in
`crates/arkgate-proxy/src/service.rs:685` and deliberately does not use the
normal fetch path for it. The existing integration test in
`crates/arkgate-cli/tests/proxy.rs:717-833` proves that an upgraded connection
can carry bytes after the 101. Issue [#241](https://github.com/arkrwn/arkgate/issues/241)
records an additional Pingora 0.9.1 race on Linux. When an upstream answers
with 101 before the downstream loop has consumed the empty request-body end,
the duplex loop can terminate both sides. That race is independent of the
head deadline and has been observed on a loopback upstream.

Pingora 0.9.1 does expose the bytes to the proxy hooks. In
`pingora-proxy/src/proxy_h1.rs:1037-1069`, `request_body_filter` runs before
client bytes are sent upstream and the bytes are emitted as `HttpTask::UpgradedBody`
after `session.was_upgraded()`. In `pingora-proxy/src/proxy_h1.rs:984-1000`,
upstream bytes are passed to `response_body_filter` and remain an
`UpgradedBody`. The common adapter in `pingora-proxy/src/lib.rs:504-506` also
routes upgraded tasks to `upstream_response_body_filter`, and
`lib.rs:779-808` applies the downstream response filters to upgraded tasks.
These hooks provide byte access, but they do not parse RFC 6455 frames, hold a
whole message before forwarding it, or solve the #241 lifecycle race. A later
implementation must either make the upgraded Pingora path safe and bounded or
own the two post-101 byte loops after the handshake. It must not assume that a
successful hook call alone makes the tunnel safe.

The engine already has `enforce` and `shadow` modes and bounded HTTP body
inspection. Those limits and the CRS transaction model are HTTP-body limits,
so treating a WebSocket stream as one CRS body would lose message boundaries
and permit unbounded retention. A new policy target is required.

## Decision

### Scope and direction

This feature inspects RFC 6455 frames from the client to the upstream. It
unmasks client frames, validates the frame header, handles text and binary data,
continuation fragments, and control frames. A fragmented data message is
assembled for policy evaluation. Text messages are checked for valid UTF-8
before text detectors run.

The first stage does not inspect upstream-to-client data. This keeps the first
release's enforcement point unambiguous, avoids silently applying client input
rules to server-generated control traffic, and allows a separate decision on
response-message policy after the upgraded lifecycle is reliable. Upstream
bytes still pass through unchanged and the audit records that only the client
direction was inspected.

### Compression negotiation

For a route that enables message inspection, the handshake filter removes
`Sec-WebSocket-Extensions` before sending the request upstream and refuses a
response that negotiates `permessage-deflate` (RFC 7692). The client receives a
handshake without that extension. The first stage does not inflate compressed
messages. This avoids a decompression bomb and keeps the memory and CPU bounds
independent of attacker-controlled compression ratios. Supporting compression
requires a separate decision with an explicit expansion-ratio limit and tests.

### Policy and detection

A route opts in with an experimental `ws.message` policy block. The block has a
mode of `enforce` or `shadow`, a maximum frame payload, a maximum assembled
message, a maximum fragment count, a message deadline, a per-connection message
rate, and the action for a message that cannot be inspected within those
limits. The default is off, so a route without this block preserves current
upgrade behavior.

The policy evaluates text and binary message content with the bounded native
SQL injection and XSS detectors. Binary data is treated as bytes and is never
converted to a lossy string. CRS is not run on WebSocket messages in this
stage. CRS rules operate on HTTP transactions and their body limits do not
model RFC 6455 fragmentation, masking, or message boundaries. A future CRS
integration needs its own import and an ADR.

An enforce match blocks the message. A shadow match records the same reason and
continues the connection. A route can choose fail-closed when a message is too
large, too slow, malformed, or otherwise outside inspection. A route can opt
to pass such a message without inspection, but that choice is explicit and is
recorded in the audit event.

### Forwarding and blocking

The proxy holds a complete data message, including all continuation payloads,
until its final fragment arrives and policy evaluation completes. No byte of a
message that is blocked is sent upstream. Bytes from earlier accepted messages
and already-forwarded control frames may already exist on the tunnel. A
blocked message sends a WebSocket Close frame with status code `1008` to the
client and closes the upstream side. The proxy makes this decision before the
last message byte is forwarded. If a parser, detector, or lifecycle error
prevents a safe decision, an enforcing route fails closed and does not forward
held bytes.

Control frames are validated and may be forwarded promptly when they are
well-formed. They must be final, have payloads of at most 125 bytes, and use
ping, pong, or close opcodes. A close received from either side ends message
processing, and bytes after close are rejected rather than treated as a new
message.

### Resource bounds

Every client-controlled growth point has a documented bound. The initial
settings are the following starting values and are part of the route policy.
They may be lowered per route but cannot be raised above the process caps.

| Resource | Initial per-route or process cap |
| --- | --- |
| Frame payload | 64 KiB per frame |
| Reassembled message | 1 MiB per connection |
| Fragments in one message | 128 |
| Held message memory per connection | 1 MiB |
| Time from first fragment to final fragment | 10 seconds |
| Messages per connection | 100 per second, with excess treated as a policy failure |

The message rate is counted per connection in a fixed window. It does not use a map keyed by client identity.
| Total held message memory in one process | 256 MiB |

The process-wide cap is shared by all listeners and routes. Allocation uses
checked arithmetic and admission fails closed when the cap is unavailable.
Each read has a deadline. There is no unbounded map keyed by a client value.

The parser rejects frame lengths that overflow the configured bound, including
64-bit lengths that cannot be represented safely. It rejects RSV bits that do
not have a negotiated extension, unknown opcodes, unmasked client frames,
fragmented control frames, control payloads over 125 bytes, invalid UTF-8 in a
text message, slow fragments beyond the message deadline, and data after a
close. The parser is a single framing implementation shared by policy and
forwarding so that it cannot disagree with the upstream about frame boundaries.
It must have a fuzz target before implementation is accepted.

### Audit and metrics

A blocked message produces one redacted audit record. The record contains the
connection trace ID, route, direction, message type, bounded size counters,
fragment count, detector or protocol reason, enforcement mode, and whether a
1008 close was sent. It never contains message bytes or secrets. Accepted
messages are counted in metrics but do not generate per-message audit records.
Counters include inspected, shadow-matched, blocked, malformed, over-limit,
rate-limited, and close-after-error messages, with labels from a fixed list.

### Rollout

The feature is experimental under [docs/release.md](../release.md). It is
inactive unless a route explicitly enables `ws.message`, and it does not
change connections that do not use the setting. The initial release is
client-to-upstream inspection only. A route that enables it must use the safe
post-101 implementation. If the Pingora path cannot provide that lifecycle
without the #241 race, Arkgate will take ownership of the two upgraded socket
loops after the 101 and apply the same parser and limits there.

## Implementation plan

1. Build an RFC 6455 frame parser with checked lengths, masking, UTF-8 checks,
   fragmentation, control-frame validation, and a fuzz target. Add limit tests
   at each boundary and one byte or fragment above it.
2. Connect the parser to the upgraded request path. First prove the Pingora
   `UpgradedBody` hooks preserve ordering and backpressure under the #241 race.
   If they do not, hold the 101 until both sides are ready and then own the
   post-101 loops rather than forwarding an unsafe tunnel.
3. Add bounded message retention, process-wide admission, deadlines, rate
   limiting, and close-code 1008 failure handling. Verify that blocked message
   bytes never reach the upstream.
4. Add the `ws.message` policy schema, native SQLi and XSS detectors, enforce
   and shadow behavior, and one blocked-message audit event with fixed-label
   metrics.
5. Add local end-to-end tests for handshake negotiation, masking,
   fragmentation, control frames, malformed frames, limits, bypass attempts,
   close handling, and the Linux timing race. Add a two-direction test to
   document that only client-to-upstream is inspected in the first stage.
6. Document the experimental setting in `docs/release.md`, the route policy
   reference, and the operating boundaries after the tests and failure drills
   are green.

## Consequences

Message inspection becomes a real security boundary for opted-in WebSocket
routes, with explicit memory, time, and rate costs. Holding a message adds
latency and means a blocked message never partially reaches the application.
The first stage cannot detect malicious server-to-client messages and rejects
permessage-deflate on inspected routes. The Pingora 0.9.1 upgraded lifecycle
race remains an implementation gate. Until that gate is resolved, the feature
must stay disabled and the existing handshake-only behavior remains unchanged.
