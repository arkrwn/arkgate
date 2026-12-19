# 0041. Declarative JSON transformation of a response

- Status: Accepted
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

Pointers follow RFC 6901 and are at most 512 bytes. A segment `*` means
every element of an array. It never means every member of an object. Arrays
are otherwise addressed by index.

- One pointer visits at most 1000 array elements, and one operation visits at
  most 10000 nodes. Above that the answer is refused with `502`.
- When the value at a `*` position is not an array, the pointer matches
  nothing. `remove` and `keep` then do nothing, and `rename` renames nothing.
  This is not an error: a heterogeneous answer is common.
- `keep` with a `*` keeps every element that is under the listed pointers and
  still removes the other object members.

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
| JSON depth | 32 | Runtime |
| Operations per route | 16 | Compile |
| Pointer | 512 bytes | Compile |
| `*` elements per pointer | 1000 | Runtime |
| Nodes per operation | 10000 | Runtime |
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
- On a route with this block the upstream request carries
  `Accept-Encoding: identity`. If the upstream answers with a
  `Content-Encoding` other than identity, the answer is refused with `502`.
  Nothing is decompressed in this step, so a decompression bomb is not
  possible. The client's own `Accept-Encoding` is not sent upstream.
- `ETag`, `Content-MD5`, `Digest` and other body validators are removed,
  because the body changed. `Last-Modified` is kept, and the answer is not
  marked cacheable by this feature.

### Parse failure

Fixed fail-closed: a JSON parse error, a non-JSON type, or an operation that
fails (a rename onto an existing member, a pointer that cannot be walked)
answers `502` with a reason in the audit record. There is no per route
fail-open switch in this step. A malformed upstream answer is an error, and
passing it through after promising a transformation is worse than a clear
failure.

### Responses without a body, statuses and Range

- `HEAD`, `1xx`, `204` and `304` pass untouched, because they have no body
  to transform.
- Every status with a JSON body is transformed, including 4xx and 5xx. An
  error answer can carry internal names, stack traces or identifiers, and it
  is the answer most worth hiding.
- A body that is not JSON is refused with `502`. Consequence: an HTML error
  page from the upstream becomes a `502`. The operator chose this block for
  a JSON API, and a silent pass-through would leak the page.
- If the client sends `Range`, the proxy removes it before the upstream
  request. A `206` answer is refused with `502`, because a partial body
  cannot be transformed as one JSON document.

### Numbers, duplicate keys and key order

`serde_json::Value` without `arbitrary_precision` does not keep every number
token: an integer above `u64`, a long decimal and a large exponent change
value. Enabling that feature for the workspace would change every crate that
uses serde_json through feature unification, so this step does not do it.
Instead the raw body is scanned before parsing and the answer is refused with
`502` when a number cannot be kept exactly:

- Integers outside the `i64` and `u64` range.
- Decimal or exponent tokens whose **value** cannot be kept. Compare the
  exact decimal value of the token with the exact decimal value of the
  shortest round trip form of the parsed `f64`, after trailing zeros are
  removed and the exponent is normalized. A different spelling with the same
  value is accepted, and that is a visible change: `10.50` becomes `10.5`,
  `1.0E3` becomes `1000.0`, and `-0.0` keeps its sign. Refused examples:
  `0.1000000000000000000001`, `9007199254740993.0`, `1e400` and `1e-400`.
  Accepted examples: `0`, `-1`, `1.5`, `0.1`, `10.50` and `1.0E3`.

  This is neither a text comparison nor an `f64` comparison of the token
  with itself. Both sides are read as decimal numbers with arbitrary
  precision from their digit strings, which is a small helper and not a new
  crate.

A duplicate member name is refused with `502`, because two parsers can read
it differently and serde_json silently keeps the last one. Key order is not
kept: serde_json's map sorts members, so the transformed answer has sorted
keys. JSON objects have no order, and this is documented as the visible
change.

### The fetch path

When a route inspects response bodies, the proxy already fetches the upstream
itself and holds the body. The transformation runs on that held body after
the response rules allow it, before it is released to the client. It uses the
same code as the streaming path, so both paths have the same limits and the
same failure behavior.

### Audit

`AuditRecord` (the contract type in `arkgate-proxy`) gets one new field:

```text
transform: Option<String>
```

Values: `None` when the route has no block, `applied`, `skipped` (HEAD, 1xx,
204, 304), and one of `refused:too-large`, `refused:parse`,
`refused:encoding`, `refused:number`, `refused:duplicate-key`,
`refused:range`, `refused:pointer` or `refused:depth`.

The field never holds a body excerpt, a JSON pointer or a header value. The
implementation PR must add the column to the table in ADR 0039 and update
`crates/arkgate-cli/tests/clickhouse.rs`, which compares the audit fields
with that table.

### The client error answer

A refusal answers `502` with a fixed body such as
`{"error":"response transformation refused"}`. It never contains a piece of
the upstream body, a JSON pointer from the policy, a header value or a parser
message. The reason goes to the audit record only.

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
- Unit: nested remove, rename, keep with arrays, `*` over an array of objects and over a non-array, a missing pointer, a rename onto an existing member, a body over the limit, depth over 32, invalid JSON, a big integer, a long decimal, and a duplicate key.
- Unit, numbers: `10.50` is accepted and written as `10.5`, `1.0E3` is accepted and written as `1000.0`, `-0.0` is accepted and keeps its sign, and the refused examples above stay refused.
- Listener: the client receives the transformed body and the corrected
  headers, the CRS response rules see the original body (a blocked answer is
  not transformed), a blocked or diverted request gets no transformation, the
  fetch path transforms, an over-limit answer becomes 502, and HEAD, 204 and
  304 pass untouched.
- Listener, compression: the upstream sees `Accept-Encoding: identity`, and
  an upstream answer with `Content-Encoding: gzip` becomes 502.
- Listener, shape: a `Range` request reaches the upstream without Range, a
  206 becomes 502, a non-JSON body becomes 502, and the 502 body contains
  neither an upstream fragment nor a policy pointer.

### Alternatives rejected

- **Request transformation first:** it changes what the upstream acts on and
  makes a WAF bypass argument possible. The response side is the smaller and
  safer first step.
- **Scripting (Lua, JavaScript):** refused by the rules of #175.
- **Streaming transformation:** a JSON tree cannot be rewritten safely before
  it is complete, and partial output would break the length and validators.
- **Pass through above a limit or on a parse error:** it defeats the purpose
  of the block and can leak the fields it was meant to hide.
- **A wildcard over object members:** a `*` that also walks objects would hide fields by position and break the pointer model. Only array elements are matched.
- **A per route fail-open switch:** it invites a silent leak. It can be added
  later with a clear name if operators need it.

### Dependencies

No new external crate. `serde_json` is already used by the policy and proxy,
and this step adds no compression handling and no serde_json feature.

## Consequences

Clients can receive a stable, smaller JSON shape without a change in the
upstream. Operators lose streaming and pay buffering on the route, and they
must not use this as an authorization control: a hidden field was still
fetched and inspected, and the upstream still received the request. The
feature stays experimental until the checks of #175 are met.

No performance claim is made. A benchmark of a policy without the block
belongs to the implementation record, measured as ADR 0028 was.

Two visible consequences are accepted on purpose: an upstream HTML error page
on an enabled route reaches the client as `502`, and object members come back
sorted by name.
