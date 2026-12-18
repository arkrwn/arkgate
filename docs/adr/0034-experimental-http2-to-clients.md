# 0034. Experimental HTTP/2 to clients

- Status: Proposed
- Date: 2026-12-18

## Context

Issue 217 requires clients to negotiate HTTP/2, including gRPC clients, without
changing existing listeners. Enabling it also changes the resource and parsing
boundaries: streams share a connection, request heads are frames rather than
HTTP/1 text, and a client can open and reset streams rapidly.

Pingora 0.9.1 provides HTTP/2 through `HttpProxy`, ALPN through `TlsSettings`,
and bounded server options through `H2Options` and `HttpServerOptions`. PR #215
and ADR 0029 added an HTTP/1 request head deadline in 98dd9ab. This record
extends that wrapper to HTTP/2 streams.

## Decision

HTTP/2 is experimental and disabled by default. A TLS listener can opt in with
`http2=#true`. ALPN then offers `h2` and `http/1.1`. Cleartext listeners do not
offer h2c, and upstream protocol selection is unchanged.

Each opted-in listener sets these options, with the shown defaults and ranges:

| Property | Default | Range | Meaning |
| --- | --- | --- | --- |
| `http2-max-streams` | 100 | 1 to 1000 | Concurrent streams initiated by the client |
| `http2-max-resets` | 20 | 1 to 1000 | Remotely reset streams waiting in the accept queue of one connection |
| `http2-max-header-bytes` | 65536 | 1024 to 1048576 | Decoded header list size, including per-field overhead |
| `http2-idle-timeout` | 60 seconds | 1 to 3600 | Time with no active stream before the connection closes |

The reset property configures `max_pending_accept_reset_streams`. It bounds the
rapid-reset queue; it is not a lifetime quota for sequentially accepted streams.
Exceeding the queue causes connection-level `ENHANCE_YOUR_CALM`. The idle timeout
starts when no stream is active. It is not a request head deadline.

The existing `ProxyHttp` context is created per accepted stream. Decisions and
audit records therefore remain independent when requests share a connection.
Strict validation, routing and audit call the same `request_host` helper. Host
without `:authority` is accepted under RFC 9113 section 8.3.1. Both missing or
different values are rejected. The h2 crate rejects missing, duplicate and
misordered pseudo headers on the wire and drops `:scheme` when no authority
exists, so Arkgate validates the scheme when that value is representable.
Connection-specific fields are rejected, and `te` is accepted only as
`trailers`.

The merged `head.rs` also tracks each HTTP/2 request head independently. A
clock starts with the first byte of HEADERS and ends with END_HEADERS. Expiry
sends GOAWAY with `ENHANCE_YOUR_CALM` and closes the connection, and increments
`arkgate_head_timeout_total`. An incomplete head does not get a 408 response.
Sibling responses that already completed are unaffected. Streams still running
are cut because HTTP/2 permits no other frame during an incomplete header
block. New connections are not affected. No code is copied from the PR branch.

## Alternatives

- Only call `enable_h2`: rejected because it does not make Arkgate's limits,
  strict checks and stream deadline explicit or provable.
- Fork Pingora or build a second HTTP server: rejected because it duplicates
  the proxy and its security boundary.
- Treat the reset setting as a lifetime quota: rejected because the Pingora
  option bounds the pending-accept queue, and documentation must not claim more.

## Consequences

- Existing configurations keep their current HTTP/1.1 behavior.
- Operators can expose HTTP/2 only after reviewing the experimental limits and
  the connection closure caused by an incomplete head.
- HTTPS requests still fall back to HTTP/1.1 when the client does not offer h2.
- [The bounded benchmark](../benchmark-http2-f2a9e04.md) and its raw
  JSON record the environment and limitations. No throughput or latency claim
  is made without that report.

## Verification

Real TLS loopback tests cover default-off and opt-in ALPN, HTTP/1.1 fallback,
concurrent streams, rapid resets, header size, idle close, malformed pseudo
headers, forbidden connection fields, Host-only requests, and independent
decisions and audit records on one connection. Head deadline tests cover a
new clock per stream, an accepted sibling, a fragmented head, GOAWAY with
`ENHANCE_YOUR_CALM`, one additional timeout metric, and a healthy new
connection. Configuration tests cover all three formats and every range. Helm
rendering and Compose process files are checked with HTTP/2 off by default.
