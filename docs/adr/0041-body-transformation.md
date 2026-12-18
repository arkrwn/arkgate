# 0041. Declarative JSON transformation of a response

- Status: Proposed
- Date: 2026-12-18

## Context

The gateway is meant to replace a separate API gateway, and the second item
of #175 is the transformation of bodies. A client often needs a smaller or
renamed view of an upstream answer, while the internal fields stay inside.
#175 allows only declarative operations, with no scripts in the request
path, and requires a limit on everything a client can make grow.

This record covers the first, small step. It does not cover aggregation,
which gets its own record.

## Decision

### Scope

- Only JSON bodies, with `Content-Type: application/json` or a type that
  ends in `+json`.
- Only **response** bodies. The upstream keeps receiving the client request
  unchanged, so the WAF request inspection, JWT and routing already cover
  everything the upstream processes. A response transformation is a
  presentation concern and can hide internal fields from the client. A
  request transformation changes what the upstream acts on and needs its own
  record.
- Only a route on a `gateway` or `waf+gateway` listener. A `waf` listener
  warns when it ignores the block.
- Off by default and marked experimental.

### Operations

There are three declarative operations, applied in the order written:

| Operation | Meaning |
|---|---|
| `remove "<pointer>"` | Deletes the value at the JSON pointer. A missing pointer does nothing. |
| `rename "<pointer>" to="<name>"` | Moves the value to a member of the same parent with the new name. It fails if the target already exists. |
| `keep "<pointer>" ...` | Removes every object member that is not on the path to a listed pointer or under one. Array elements keep their index. |

Pointers follow RFC 6901 and are at most 512 bytes. There are no wildcards in
this step. Arrays are addressed by index. A later record can add wildcards.

KDL:

```kdl
route "api" {
    match path-prefix="/api"
    upstream "app"
    on-engine-error "fail-closed"
    transform-response {
        max-bytes 262144
        json {
            remove "/data/internal_id"
            rename "/data/user_name" to="name"
            keep "/data/items/0/id" "/data/items/0/name"
        }
    }
}
```

The same block is a serde model for JSON and TOML.

### Order against the WAF

1. The request WAF and any rate limit decide on the request as sent.
2. The upstream answers.
3. The CRS response rules, when the route inspects responses, see the
   **original** upstream body and decide.
4. Only after an allowing decision is the body transformed.

A request that the WAF blocks or diverts never reaches an upstream, so it has
no response to transform. A response that the CRS response rules block is
replaced by the local error answer and is never transformed. The audit record
keeps the original status and headers and the transformation outcome. It never
stores a body.

### Limits

| Limit | Value | Where |
|---|---|---|
| Upstream body | `max-bytes` per route, default 262144, hard cap 1 MiB | Compile |
| Decompressed body | Same `max-bytes` | Runtime |
| JSON depth | 32 | Runtime |
| Operations per route | 16 | Compile |
| Pointer | 512 bytes | Compile |
| Member name of a rename target | 128 bytes, a valid JSON member name | Compile |

Above a limit the response is **refused** with `502`, not passed through.
Reason: the operator enabled the block to hide or reshape fields, and a
silent pass-through would send exactly what the block was meant to remove.
The audit record names the reason.

### Buffering, streaming and headers

The body must be complete before it can be parsed, so this feature gives up
streaming on that route:

- Memory per connection is up to `max-bytes` for the buffered body plus the
  parsed tree, and the number of concurrent such connections is bounded by
  the existing connection and inspection limits.
- Time to first byte moves to the end of the upstream body, and the full
  transformation adds parse and write time.
- `Content-Length` is recomputed from the transformed body.
- `Transfer-Encoding` is removed, because the answer has a known length.
- `Content-Encoding` other than identity is decoded first, within the same
  byte bound. If the proxy has no decoder for it, the answer is refused with
  `502`. The answer is sent as identity with `Content-Encoding` removed.
- `ETag`, `Content-MD5`, `Digest` and other body validators are removed,
  because the body changed. `Last-Modified` is kept, and the answer is not
  marked cacheable by this feature.
- The upstream request is sent with the client's `Accept-Encoding`, so a
  compressed upstream answer is a normal case, not an error.

### Parse failure

Fixed fail-closed: a JSON parse error, a non-JSON type, or an operation that
fails (a rename onto an existing member, a pointer that cannot be walked)
answers `502` with a reason in the audit record. There is no per route
fail-open switch in this step. A malformed upstream answer is an error, and
passing it through after promising a transformation is worse than a clear
failure.

### The fetch path

When a route inspects response bodies, the proxy already fetches the upstream
itself and holds the body. The transformation runs on that held body after
the response rules allow it, before it is released to the client. It uses the
same code as the streaming path, so both paths have the same limits and the
same failure behavior.

### Implementation plan, each pull request under 400 lines

1. Configuration and compile: the serde model, KDL parse and write, IR, and
   the validation of pointers, operations and limits, with round trip tests
   in all three formats.
2. Transformation: a pure module that applies the operations to a
   `serde_json::Value`, with unit tests for remove, rename, keep, arrays,
   missing pointers, depth, size and errors.
3. Proxy integration: buffer the response up to the limit, run the
   transformation after the CRS decision on both paths, fix the headers, and
   add the listener tests.

### Tests that must exist

- KDL, JSON and TOML round trips of the block.
- Compile rejects: an empty block, more than 16 operations, a pointer over 512
  bytes that does not start with `/`, an invalid rename target, a keep list
  that is empty, and `max-bytes` of zero or above 1 MiB.
- Unit: nested remove, rename, keep with arrays, a missing pointer, a rename
  onto an existing member, a body over the limit, depth over 32, and invalid
  JSON.
- Listener: the client receives the transformed body and the corrected
  headers, the CRS response rules see the original body (a blocked answer is
  not transformed), a blocked or diverted request gets no transformation, the
  fetch path transforms, an over-limit answer becomes 502, and a gzip answer
  is decoded and sent as identity.

### Alternatives rejected

- **Request transformation first:** it changes what the upstream acts on and
  makes a WAF bypass argument possible. The response side is the smaller and
  safer first step.
- **Scripting (Lua, JavaScript):** refused by the rules of #175.
- **Streaming transformation:** a JSON tree cannot be rewritten safely before
  it is complete, and partial output would break the length and validators.
- **Pass through above a limit or on a parse error:** it defeats the purpose
  of the block and can leak the fields it was meant to hide.
- **Wildcards in pointers:** more parser and matching surface. Arrays by
  index are enough for the first step.
- **A per route fail-open switch:** it invites a silent leak. It can be added
  later with a clear name if operators need it.

### Dependencies

No new external crate. `serde_json` is already used by the policy and proxy.
Gzip decoding reuses the `flate2` crate that the workspace already pins, if
the captain agrees to add it to `arkgate-proxy`. Otherwise this step refuses
compressed upstream answers with 502.

## Consequences

Clients can receive a stable, smaller JSON shape without a change in the
upstream. Operators lose streaming and pay buffering on the route, and they
must not use this as an authorization control: a hidden field was still
fetched and inspected, and the upstream still received the request. The
feature stays experimental until the checks of #175 are met.

No performance claim is made. A benchmark of a policy without the block
belongs to the implementation record, measured as ADR 0028 was.
