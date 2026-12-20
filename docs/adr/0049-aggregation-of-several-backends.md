# 0049. Aggregation of several backends into one answer

- Status: Accepted
- Date: 2026-12-20

## Context

[Issue 175](https://github.com/arkrwn/arkgate/issues/175) lists the
aggregation of several backends as the third gateway feature, and section
14.3 of [DESIGN.md](../../DESIGN.md) sets its frame: one endpoint calls
several backends in parallel, each with a timeout, and combines their JSON
into one answer. The partial policy is chosen per endpoint. The client
request is inspected by the WAF once before the fan-out, the sub-requests
are built by Arkgate from a template and never forwarded raw, and the number
of backends and the size of the combined answer are bounded.

The gateway features already in the tree show the way: a
[rewrite](0040-route-rewrite.md), a
[transformation](0041-body-transformation.md) with
[0043](0043-refused-transformation-on-a-running-request.md), and a
[cache](0045-response-cache.md) with
[0048](0048-the-cache-takes-requests-with-known-headers.md), which shows how
far a proxy must go when it cannot know what an upstream reads.

Aggregation is the first feature that makes the proxy the origin of the
answer and the first that sends more than one upstream request for one
client request. That gives it its own ways to fail:

- One client request becomes up to N upstream requests, so without a bound
  on N a trickle of clients can multiply the load on every backend.
- The proxy holds N answers, their JSON trees and the combined body at
  once, all of it memory that a backend or a client can try to grow.
- A backend address named freely by a policy would be a server-side request
  forgery from the configuration file. The only safe source is the list of
  upstreams that the host already declares and checks.
- An answer that mixes several services can leak one into another: a
  credential sent to every backend, a cookie of one returned to the client,
  an error text shown under another key.
- JSON from an untrusted backend brings the known parser attacks: depth
  bombs, huge numbers, duplicate keys and bodies that disagree with their
  length.

## Decision

### Scope

- Only a route on a `gateway` or `waf+gateway` listener, as with the other
  gateway features.
- Off by default, marked experimental under
  [release.md](../release.md), and only the `GET` method without a body.
- Only JSON answers of the backends (`application/json` or a type ending in
  `+json`), and the result is one JSON object. An answer of another kind is
  a failure of that backend, never a value.

### Configuration

```kdl
route "dashboard" {
    match path="/dashboard"
    upstream "users"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "2s"
        backend-timeout "1500ms"
        max-bytes 262144
        max-total-bytes 524288
        on-failure "partial"
        backend "users" path="/api/users" key="users"
        backend "orders" path="/api/orders?owner=me" key="orders" {
            forward-header "Authorization"
        }
        backend "profile" path="/api/profile" key="profile"
    }
}
```

The same block is a serde model for JSON and TOML, as with the other
blocks. Fields:

- `timeout` is required: the whole fan-out, from the first byte sent to the
  last answer read, in a string such as `"2s"` or `"1500ms"`.
- `backend-timeout` is optional and defaults to `timeout`: the limit of one
  backend exchange, connection, head and body together. It is at most
  `timeout`.
- `max-bytes` is the largest body of one backend. It defaults to 262144.
- `max-total-bytes` is the largest combined body. It defaults to 262144.
- `on-failure` is `"all"` (the default) or `"partial"`.
- `backend` appears 2 to 8 times. Its first argument names an upstream that
  the process file or the signed snapshot declares. `path` is the request
  target of that sub-request and `key` is the member name of its answer in
  the combined object.
- `forward-header` inside a backend names a client header that this backend
  gets, up to 8. No other backend gets it.

The route keeps its `upstream`, and it must name the first backend, so that
no setting silently does nothing. The `Route` type of the IR keeps
`upstream` as it is: this record changes no contract.

### Order

1. The strict HTTP checks of the request, then identity, then the WAF
   request rules and the route rules, once, on the client request as sent,
   then the rate limits. This is the order of every request and the order of
   the cache. A blocked or diverted request never reaches a backend.
2. Only then the aggregation takes part. The method and the body are
   checked (below).
3. The sub-requests go out together, one per backend, and each answer is
   read, checked and parsed under its own limits.
4. The answers are combined into one object.
5. The CRS response rules run on the combined body when the route inspects
   responses, as they run on a transformed answer today. They run once, on
   the combined body, not once for each backend answer. They see one body,
   the one the client would get, and a blocked combined answer becomes the
   local error of [ADR 0015](0015-refused-responses-get-a-status.md).
6. The `transform-response` block, if any, runs on the combined body after
   the rules allowed it.
7. The client gets the final answer.

The WAF inspects the client request once. The sub-requests are not inspected
again, because Arkgate writes them from the policy and the client controls
none of their bytes. Their answers are inspected once, combined, by step 5.

### Which requests take part

- A method other than `GET` is refused with `405`, `Allow: GET` and a fixed
  JSON body. `HEAD` is refused too in this version.
- A `GET` with a body is refused with `400` and a fixed JSON body. A body is
  seen by `Transfer-Encoding`, by a `Content-Length` other than `0`, or by a
  body that was read, which over HTTP/2 needs neither header.
- `Range` and conditional headers such as `If-None-Match` are not sent to a
  backend and do not change the answer: the client gets the full `200`
  aggregate, as a server that ignores them may.
- The client's path and query are not sent anywhere. They selected the
  route and that is all. Each backend gets its configured target.
- A request with `Authorization` or `Cookie` takes part, unlike in the
  cache: the answer is made for this client and is not stored. The
  credential reaches a backend only when that backend names it in
  `forward-header`.

### The sub-requests

Arkgate builds each one from the policy, not from the client request:

- Method `GET`, version HTTP/1.1, no body, target `path` of the backend.
- Address: the declared upstream's address, resolved as every upstream is,
  with the network check of [ADR 0037](0037-proxy-settings-in-the-snapshot.md)
  when it comes from a snapshot. A backend entry holds a name and a path,
  never an address, a URL, a scheme or a port.
- `Host`: the host that the proxy accepted from the client, as a normal
  upstream request carries it.
- Headers forwarded always: `Accept`, `Accept-Language`, `User-Agent`,
  and `X-Arkgate-Client-Ip` with the address that the proxy trusts after
  identity resolution. No `X-Forwarded-For`, `Forwarded`, `X-Real-Ip` or
  other address header of the client is forwarded, because the proxy has
  already written the one it trusts.
- `Accept-Encoding: identity` is written by the proxy. Hop-by-hop headers
  are removed.
- `X-Arkgate-Trace`: the same ID for every backend and for the client
  answer. Unlike the cache, aggregation stores nothing, so an upstream that
  writes the ID into its answer cannot have it served to another client.
  The client's value of the header is never trusted; the proxy writes its
  own.
- `forward-header` adds the client's value of a named header for that
  backend only. A name is refused if it is hop-by-hop, `Host`,
  `Content-Length`, `Transfer-Encoding`, the trace header, the client
  address header, or one of the headers that the proxy writes itself. A
  value is at most 8 KiB. `Authorization` and `Cookie` may be named, and
  the documentation says what that means: the named backend receives the
  client's credential.
- No `Range`, no conditional header, no `Cookie`, no `Authorization` and no
  other client header unless named.
- Redirects are never followed. A `3xx` is a failure of that backend and its
  `Location` is never read as an address.
- No retry in this version.

### Limits

| Limit | Value | Where |
| --- | --- | --- |
| Backends per route | 2 to 8 | Compile |
| Target path | 1 to 8192 bytes, one leading `/`, no `#`, no control or space character | Compile |
| Key | 1 to 128 bytes, a JSON member name, not starting with `_arkgate` | Compile |
| Forwarded headers per backend | 8 | Compile |
| Total timeout | 10 ms to 30 s | Compile |
| Backend timeout | 10 ms to the total timeout | Compile |
| Body per backend | `max-bytes`, 1 to 1048576 | Compile and runtime |
| Combined body | `max-total-bytes`, 1 to 1048576 | Compile and runtime |
| JSON depth | 32 | Runtime |
| Interim answers per backend | 16 | Runtime |

Memory for one aggregate request is at most the sum of the backend bodies
(up to 8 times `max-bytes`), their parsed trees, and the combined body (up to
`max-total-bytes`). The per listener connection limit bounds how many such
requests are in flight. Above a limit the aggregate fails as described
below, never truncated.

### Combining

A backend succeeds only when all of this holds:

- Status `200`.
- One `Content-Type` of `application/json` or ending in `+json`.
- A known end: one numeric `Content-Length`, or chunks as the last transfer
  encoding.
- No `Content-Encoding` other than identity.
- The body is within `max-bytes`.
- The body passes the raw checks of
  [ADR 0041](0041-body-transformation.md): depth at most 32, no duplicate
  member name, no number that cannot be kept exactly, by the same code, so
  the two features cannot drift.

The combined object has one member per successful backend, named by its
`key`, with the parsed value of its answer. Keys are unique: a duplicate is
refused at compile time. `_arkgate` is reserved for the proxy and a key
starting with it is refused. Members are written in sorted order by the
JSON library, as in ADR 0041, and the `_arkgate` marker is written after
them. A backend cannot shadow or overwrite it: its key may not start with
`_arkgate`, and what its own answer holds stays under its own key.

The combined body is serialized and then measured against
`max-total-bytes`. Over it, the whole aggregate fails, in both failure modes:
a truncated aggregate would be an answer that looks whole.

### Failure of one backend

Each backend can fail by a refused connection, a timeout, a non-`200`, a
non-JSON type, an incomplete body, an encoding, an oversize body, or a JSON
check above. A backend that fails contributes nothing.

- `on-failure "all"`: any failure fails the aggregate. The client gets
  `504` with `{"error":"aggregation timed out"}` when the cause was the
  total or backend timeout, and `502` with `{"error":"aggregation failed"}`
  for every other cause.
- `on-failure "partial"`: the successful answers are combined and the answer
  is `200`. It carries the reserved member
  `"_arkgate": {"partial": ["<key>", ...]}` with the keys that failed, sorted,
  and the header `X-Arkgate-Aggregate: partial`. When no backend succeeded,
  the answer is the error of the `"all"` mode instead, because there is
  nothing to return.
- The total timeout ends the fan-out. Backends still running count as
  failed, and the answer follows the mode.
- The error bodies are fixed. They never contain a backend's status, body,
  address, name or error text, and neither does the marker.

### Headers of the answer

The aggregate answer is written by Arkgate:

- Status `200`, `Content-Type: application/json`, `Content-Length` of the
  combined body, the trace header, and `Cache-Control: no-store`.
- `X-Arkgate-Aggregate`: `complete` when every backend answered, `partial`
  when the answer is the partial one above, so that a monitor that does not
  read the body sees it.
- No header of any backend is copied. `Set-Cookie` is dropped, not passed on.
  Reason: the aggregate is one answer for several origins, the client would
  store such a cookie under the aggregate's address and send it to every
  backend and to the proxy on the next request. `Location`, `ETag`,
  `Last-Modified`, `Vary`, `Age` and the cache headers of a backend are
  dropped for the same reason: they describe one backend's answer, not this
  one.
- `Cache-Control: no-store` keeps every cache between the client and the
  proxy from keeping an answer that may be for one client.
- A `cors` block on the route decorates the answer as it decorates any
  answer. The sub-requests do not carry the client's `Origin` unless a
  backend names it.

### With the other gateway features

- **Cache:** a route with both `aggregate-response` and `cache-response`
  is refused at compile time. The combined answer is not stored in this
  version: its key would have to name the backend set, a partial answer must
  never be stored, and the cache rules about `Vary` and credentials were
  written for one upstream. A later record can add it.
- **Transformation:** allowed, and it runs on the combined body after the
  response rules (order above). Both `max-bytes` limits apply to the body
  they read.
- **Rewrite:** a route with both `aggregate-response` and `rewrite` is
  refused at compile time. The sub-requests are not the client request, so
  a rewrite of its path, host or headers has no single meaning here. A
  backend names the headers it gets, and a header that the operator wants
  to change can be written by the backend entry.
- **CORS:** allowed, and it decorates the aggregate answer as usual.
- **Rate limit:** allowed, and it counts the client request once, before
  the fan-out.

### Audit and metrics

`AuditRecord` gets one field:

```text
aggregate: Option<String>
```

Values: `None` when the route has no block, `applied`, `partial`, and
`failed:timeout`, `failed:backend`, `failed:size`, `failed:parse`,
`failed:depth`, `failed:duplicate-key`, `failed:number`, `failed:method`,
`failed:body`. It never holds a backend name, a path, a header value or a
body excerpt.

The implementation PR adds the column to the table of
[ADR 0039](0039-optional-clickhouse-analytics.md) and updates
`crates/arkgate-cli/tests/clickhouse.rs`.

Two counters, with fixed labels only, so that a backend name or a path
cannot multiply the series:

- `arkgate_aggregate_total{result="applied"|"partial"|"failed"}`
- `arkgate_aggregate_backends_total{result="ok"|"error"|"timeout"}`

### Attacks considered

- **SSRF through configuration:** a backend is an upstream name, and
  upstream addresses come from the operator's file or the signed snapshot,
  checked against the allowed networks and the proxy's own addresses. A
  path cannot name a host, and redirects are not followed.
- **Amplification:** at most 8 backend requests per client request, no
  retries, and the rate limit runs once per client request before the
  fan-out, so a limit of L per second is up to 8 times L upstream requests.
- **JSON bomb:** body limits per backend and combined, depth 32 checked
  before parsing, exact numbers, duplicate keys refused, and a time limit.
- **Duplicate keys:** refused inside one answer by the raw check, refused
  across backends at compile time by the unique key rule, and `_arkgate`
  cannot be shadowed.
- **A backend that answers non-JSON:** a failure of that backend. Its body
  is never wrapped as a string and never reaches the client.
- **Leakage between backends:** a backend gets only the headers listed for
  it, one answer goes under one key, no backend header is copied, and no
  error text of a backend is shown.
- **A slow, silent or endless backend:** the backend timeout, the total
  timeout and the byte limit.
- **Header injection from a backend answer:** backend headers are not
  copied at all, and the keys are validated member names.

## Alternatives rejected

- **Merging the backend objects into one object:** it makes collisions and
  precedence a rule that an attacker can explore. One key per backend keeps
  every value where it came from.
- **Forwarding the client request to every backend:** it spreads
  credentials to services that never asked for them and lets a client reach
  paths that the operator did not configure.
- **Calling the backends one after another:** the total time would be the
  sum and one slow backend would hold all.
- **Streaming the combined answer:** the object is not whole until every
  part is, and neither the failure nor the size is known before that.
- **Storing the aggregate in the response cache now:** the key and the
  partial answer need their own rules, and a wrong stored aggregate is
  worse than a miss.
- **Following redirects of a backend:** an SSRF gadget, for no gain on an
  internal service.
- **Passing on `Set-Cookie`:** a cookie of one backend under the
  aggregate's address would be sent to all of them and stored for one
  client.
- **Showing the error text of a backend:** it can name internal hosts,
  stack traces or data.

## Consequences

- An operator lists every client header that a backend needs with
  `forward-header`. Nothing is forwarded by surprise.
- An answer never streams: time to first byte is the time of the slowest
  backend, up to the total timeout.
- A backend that sets a cookie has no effect on the client through this
  route. The documentation says so.
- The aggregate cannot be cached and cannot be combined with a rewrite in
  this version, and one client request can be up to 8 upstream requests, so
  rate limits must be set with that in mind.
- The feature stays experimental until the checks of #175 are met: end to
  end tests, limits, a drill for its failures, a soak run and a benchmark
  for policies without it.
- No performance claim is made. A benchmark of a policy without the block
  belongs to the implementation, measured as ADR 0028 was.

## Implementation plan, each pull request under 400 lines

1. **Policy model and compile** (`feat(policy): the aggregate-response
   block`): serde model, KDL parse and write, JSON and TOML, IR types, and
   every compile rule above. The proxy refuses at load a policy with the
   block until the execution lands. Tests: round trips in all three
   formats, and one reject per rule.
2. **Execution** (`feat(proxy): fetch the aggregate backends`): the pure
   `aggregate.rs` that checks one answer and combines the successful ones,
   and the fan-out in `service.rs` with the sub-request headers, both
   timeouts and the happy path. Tests: unit for combining and the shared
   trace ID; a listener test with three local backends for the answer and
   the headers each backend saw.
3. **Limits and failures** (`feat(proxy): bound and refuse the aggregate`):
   the method and body refusals, both failure modes, the marker, the fixed
   error bodies and the size checks. Tests: a failing backend and a
   timeout in both modes, no success, an oversize backend, an oversize
   combined body, non-JSON, depth, a duplicate key, an inexact number, an
   incomplete body, a redirect, `405` and `400`.
4. **Audit and metrics** (`feat(observability): the aggregate audit field
   and metrics`): the field, both counters, the ADR 0039 table and the
   ClickHouse test. Tests: each value, the labels and the table comparison.
5. **End to end tests** (`test(proxy): attack the aggregate`): local
   fixtures for a credential that reaches only the backend that names it, a
   `Set-Cookie` that never reaches the client, a key that never holds the
   value of another backend, a WAF block that leaves every backend with
   zero requests, a redirect to a local "metadata" server that gets no
   request, a JSON bomb, and a huge body cut at `max-bytes`.
6. **Documentation** (`docs: the aggregate response`): `config-kdl.md`,
   `release.md`, the README feature row, an example policy, and the security
   notes for `forward-header`.

A drill for the failures of the feature follows before it leaves the
experimental state, as #175 requires. It is not part of the six.
