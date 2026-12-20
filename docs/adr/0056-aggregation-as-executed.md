# 0056. Aggregation as the execution decided it

- Status: Accepted
- Date: 2026-12-20

This record amends
[ADR 0049](0049-aggregation-of-several-backends.md). Where the two differ,
this one holds.

## Context

ADR 0049 was written before the fan-out existed. Its execution is
[pull request 331](https://github.com/arkrwn/arkgate/pull/331). Two
independent adversarial reviews of that code changed the design in twelve
places. An accepted record is not edited, so the differences are written
here, each with its reason.

The numbers below were measured in those reviews on one machine and stand
in the commits and in [config-kdl.md](../config-kdl.md). They explain the
decisions. They are not a benchmark and no performance claim rests on them.

## Decision

### 1. A backend body stays text

- A backend body is checked in one streaming pass and inserted into the
  combined body as the bytes that came. No JSON tree is built.
- Reason: a tree of small objects is many times its text. 8 MiB of held
  answers, one request with 8 backends, grew the process by 734 MiB as
  trees and by about 20 MiB as text.
- Numbers pass through as text: `1.50` stays `1.50`. So the rule of ADR
  0049, "no number that cannot be kept exactly", is replaced. A number
  needs the strict grammar of JSON and a size within the range of a double.
  `1e400` is refused, because a common parser refuses the whole body for
  it. A long decimal is taken.
- A `\u` escape is exactly four hex digits, read by hand. `\u+041` was
  taken before. The same code reads escapes for a transformation of
  [ADR 0041](0041-body-transformation.md), which is stricter by this too.
- Cost of the check: 1 to 2 ms for a megabyte of floats, where the exact
  reading took 50 to 209 ms. Its transient heap is at most 3.0 times the
  body of one backend, for a body of very many short member names, and it
  was 10.3 times before names stopped being copied. It is outside the
  budget below.

### 2. A byte budget for the process

- `aggregate-memory` in the process file is the budget of all fan-outs of
  one process, shared by its listeners: 1 to 4096 MiB, default 64.
- A request reserves `max-bytes` for each backend plus `max-total-bytes`,
  rounded up to a kibibyte, before any backend is asked.
- A request that cannot reserve gets `503` with `Retry-After: 1` and asks
  no backend. There is no queue and no share for a client or a route.
- A route that reserves more than the whole budget refuses the start, and a
  new policy version with one is refused while the old one stays. The
  process log names the route and both numbers.
- The reservation is given back before the first byte of the answer is
  written. The write has a deadline: the `timeout` of the route, counted
  from the moment the answer is ready, for the head and the body. After it
  the connection is closed.
- Reason: ADR 0049 said that the connection limit of the listener bounds
  the requests in flight. That was wrong. The limit is optional and it
  counts connections, not HTTP/2 streams. A client that did not read its
  answer also held memory without end: seven idle connections pinned the
  default budget.

### 3. A client that leaves ends its fan-out

- While the backends are asked, the fan-out is raced against the client
  side of the session (`read_body_or_idle` of Pingora 0.9.1). The fan-out
  is polled first.
- Over HTTP/1.1 it sees the end of the connection, the end of its sending
  half alone, and a byte after the request. Over HTTP/2 it sees the reset
  or the end of the stream. It works on every platform.
- The backend requests are dropped, the reservation is given back, nothing
  is written and the client connection is not used again.
- Consequence: a client that half-closes after its request and still
  reads, which HTTP/1.1 allows, loses its answer. So does a client that
  pipelines a second request.
- The audit value and the metric result are both `abandoned`. The record
  then has no `aggregate_failed`.
- Reason: a reset stream kept its backends and its reservation until the
  timeout of the route.

### 4. No transformation and no response inspection on the route

- A route with `aggregate-response` and `transform-response`, or with CRS
  response inspection, is refused at compile.
- ADR 0049 said both run on the combined body. The first execution accepted
  them and ran neither, because the proxy writes this answer itself and the
  response path of an upstream answer is never entered. A field that a
  transformation should have removed reached the client.
- Refusing is the safe state until they exist. To run them, the proxy
  would call both on the combined body before the write and inside the
  reservation, count the tree of a transformation against the budget, which
  brings back the cost of point 1, apply its exact number rule again, and
  answer a blocked body with the error of
  [ADR 0015](0015-refused-responses-get-a-status.md). That is a later
  record.

### 5. Audit and metric values

The audit record has two fields, not one. `aggregate` is one of:

| Value | Meaning | Status |
| --- | --- | --- |
| `complete` | Every backend answered. ADR 0049 called it `applied` | 200 |
| `partial` | Some failed under `on-failure "partial"` | 200 |
| `abandoned` | The client left during the fan-out | none |
| `failed:method` | Not a `GET` | 405 |
| `failed:body` | A `GET` with a body | 400 |
| `failed:header` | A forwarded header over its limit | 400 |
| `failed:memory` | The budget had no room | 503 |
| `failed:timeout` | No answer to give, and a timeout was among the failures | 504 |
| `failed:backend` | No answer to give for another cause | 502 |
| `failed:size` | The combined body is over `max-total-bytes` | 502 |

`aggregate_failed` is the number of backends that failed, and `0` for a
request that was refused before the fan-out.

The values `failed:parse`, `failed:depth`, `failed:duplicate-key` and
`failed:number` of ADR 0049 are not written. Every cause of one backend is
folded into `failed:backend`, or into `partial`. Reason: with eight
backends there is no single cause, and the record never names a backend.

`arkgate_aggregate_total` has five results. `refused` is a request that was
answered before any backend was contacted: `405`, `400`, the `503` of the
budget, and a `502` for a backend that cannot be resolved. `failed` is a
`502` or `504` after backends were contacted. `applied` and `partial` are
the answers with `200`, and `abandoned` is as above. The metric keeps
`applied` where the audit says `complete`.
`arkgate_aggregate_backends_total` keeps `ok`, `error` and `timeout`, and
counts nothing for a refused or abandoned request. The new gauge
`arkgate_aggregate_reserved_bytes` is what fan-outs hold of the budget now.

### 6. The marker is written first

`_arkgate` is the first member of a partial answer, before every backend
key, not after them. Reason: in byte order a key that starts with an upper
case letter or a digit sorts before it, and a reader should find the marker
without reading on. It cannot be forged: the proxy writes it outside the
sorted keys, a key may not start with `_arkgate` in any case of the
letters, and a body with a duplicate member name is refused.

### 7. Forwarded headers

- All lines of one forwarded header together are at most 8192 bytes. A
  longer one refuses the whole request with `400` before anything is
  reserved or asked. Reason: an answer made without what the client sent
  would look like an answer to its request.
- Compile refuses these names: `Host`, `Content-Length`,
  `Transfer-Encoding`, `Connection`, `Keep-Alive`, `TE`, `Trailer`,
  `Upgrade`, `Expect`, every name that starts with `Proxy-`, every pseudo
  header, `Accept`, `Accept-Encoding`, `Accept-Language`, `User-Agent`,
  the trace header and the client address headers, and each of them
  spelled with an underscore.
- Reason: a sub-request has no body and one end, and the proxy chose both.
  A second copy of a header that the proxy writes would stand beside it.

### 8. Depth

The combined body has at most 32 levels, the outer object counted as the
first. So a backend body may nest 31 levels, by a limit that belongs to
aggregation alone. A transformation keeps its own, which is two higher.
Reason: with the shared limit of ADR 0049 a body at the limit went one
level too deep under its key.

### 9. Error and partial answers

Every answer of the route has `Cache-Control: no-store` and the headers of
the `cors` block of the route: the `200` answers, and each fixed error
(`400`, `405`, `502`, `503`, `504`). ADR 0049 named them for the `200`
only. Reason: an error is about one moment and maybe one client, and a
page of an allowed origin has to be able to read the status.

### 10. The total timeout is not a second limit

All backends start together, and compile keeps `backend-timeout` at or
below `timeout`. So the backend timeout always cuts first and the total
timeout never differs from it. `backend-timeout` is in effect the only
limit of the fan-out. The code still takes the earlier of the two, for the
day that a backend can start late, and no test can tell them apart.

One request can last longer than `timeout`: the check of the bodies comes
after the fan-out, and the write has a `timeout` of its own.

### 11. Interim answers

A backend may send up to 16 interim answers such as `103` before its
answer. The seventeenth is a failure. `101` counts as final, so it is a
failure too.

### 12. A `gateway` listener

On a `gateway` listener no WAF rule and no rate limit runs before the
fan-out. Nothing but the byte budget limits fan-outs there. ADR 0049
counted on the rate limit, which only a `waf+gateway` listener has.

## Known limits

- No soak run, no benchmark and no drill yet. The feature stays
  experimental.
- The numbers of point 1 come from an ignored test that prints and from
  the reviews. No CI job repeats them.
- The HTTP/1.1 test of a client that does not read depends on socket
  buffers. On macOS the body fits into them in about every second run and
  the test then shows nothing. The HTTP/2 test is the one that asserts it.
- The memory test reads the resident size of the process with `ps` and
  asserts a peak under 128 MiB for 8 MiB of answers.
- The check of the declared length against the body, and the check that an
  answer was read whole before its connection is pooled, cannot fail with
  Pingora 0.9.1. No test tells them from their absence. They stay.
- The write deadline exists because the write timeout of Pingora 0.9.1
  does not cover the head of an HTTP/1.1 answer. The fixed answers that are
  written before a reservation have no deadline of their own.
- The budget has no fairness. With slow backends and a budget of 1 MiB, 876
  of 1,000 requests got `503` in a review. One slow route starves the
  others.
- The transient heap of the check is not in the budget, and a client is
  seen to leave only while the backends are asked.

## What stays as ADR 0049 says

The scope, the configuration block and its limits, the order before the
fan-out, the requests that take part, how a sub-request is built, the
conditions of a backend answer other than the number rule, both failure
modes and their fixed bodies, the dropped backend headers, the refusal of
`cache-response` and `rewrite`, no retry, no redirect, and the rejected
alternatives.

## Consequences

- An operator sizes `aggregate-memory` for the fan-outs that may run at
  once, keeps `timeout` short and puts a rate limit in front of the route.
- A client of an aggregate route keeps its connection open and sends
  nothing until the answer.
- A route cannot both aggregate and transform, or aggregate and have its
  answer inspected, until a later record.
