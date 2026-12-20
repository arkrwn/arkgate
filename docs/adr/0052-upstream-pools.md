# 0052. An upstream can be a pool of endpoints

- Status: Accepted
- Date: 2026-12-20

## Context

An upstream is one name with one address today. The process file declares it
(`crates/arkgate-proxy/src/config.rs:144`), the signed snapshot can replace
the address ([ADR 0037](0037-proxy-settings-in-the-snapshot.md)), and
`peer_with` (`config.rs:419`) hands one `SocketAddr` to `upstream_peer`
(`crates/arkgate-proxy/src/service.rs:926`) and to the held path `fetch`
(`service.rs:158`). A failed connect is a `502` from `fail_to_proxy`
(`service.rs:933`). Section 14 of [DESIGN.md](../../DESIGN.md) lists load
balancing, health checks, retries and a circuit breaker as part of the first
version, and its failure table expects a failover to a healthy peer. None of
that is in the tree.

What exists and stays:

- Retries: Arkgate overrides neither `fail_to_connect` nor
  `error_while_proxy`. Pingora 0.9.1 therefore retries only an idempotent
  request whose reused connection was dead and whose body is still held
  (`pingora-proxy/src/proxy_trait.rs:587-603`), up to `max_retries`, which is
  16 by default (`pingora-core/src/server/configuration/mod.rs:35`). A failed
  connect is not retried. The held path `fetch` has no retry at all, also not
  for a dead pooled connection.
- Overload: `max-connections` and `head-timeout` per listener
  ([ADR 0029](0029-head-deadline-and-connection-limit.md)), the admission
  limit and the bounded inspection queue (`crates/arkgate-proxy/src/pool.rs`),
  and `503` with `Retry-After` on `INSPECT_OVERLOAD`
  (`crates/arkgate-proxy/src/enforce.rs:118`). Nothing limits the upstream
  side.
- Addresses: an address of a snapshot must be inside `upstream_networks` and
  may not be the proxy itself (`config.rs:430`). An address of the process
  file is not checked against the networks, since somebody on the host typed
  it. No two upstreams share an address (`config.rs:351`), so that a honeypot
  is never the application.
- Transport: cleartext HTTP/1.1 with a connect limit of 3 seconds and a read
  limit of 30 seconds (`service.rs:42`).

The owner asks for discovery through DNS and Kubernetes, active health
checks, circuit breakers and outlier detection, bounded retries, stronger
backpressure, and weighted splitting for a canary. Each of them is also a
way to hurt: a discovered address is chosen by somebody who is not the
operator, a retry repeats a request and adds load to an upstream that is
already failing, a probe is traffic that nobody asked for, and a split is a
decision that a client may want to make for itself.

## Decision

Everything below is experimental under [release.md](../release.md) and off
until a process file or a snapshot uses the new blocks. An upstream in the
form of today takes the code path of today. It gets no selection, no limit,
no probe, no new metric series and no new audit field.

### 1. Model

There are three kinds of upstream in one namespace of names:

- A **single** upstream, `upstream name="app" address="10.0.0.5:8080"`,
  unchanged in syntax, in behavior and in its serialized form.
- A **pool**, `upstream name="app" { ... }`, with 1 to 32 endpoints from one
  source: a list of `endpoint` lines or one `dns` line, never both.
- A **split**, `split name="app" { ... }`, which names 2 to 4 pools or single
  upstreams with weights. A split cannot name a split.

A route keeps naming one upstream. The `Route` type of the IR does not
change, so no policy hash changes and no contract changes. A honeypot stays a
single upstream, because a diverted request must reach exactly the decoy.

Where each part is declared:

| Part | Process file | Snapshot settings |
| --- | --- | --- |
| Pool with static endpoints, weights, tuning blocks | yes | yes |
| Split and its weights | yes | yes |
| `dns` source | yes | no |
| `upstream_network`, `split-key` | yes | no |

The snapshot gets two optional lists, `pools` and `splits`, in `Settings`
(`crates/arkgate-state/src/lib.rs:47`). They are left out of the serialized
form when empty, so the hash of every snapshot of today is the same. The
signed first line stays the one for settings. A proxy of an older release
refuses the unknown fields and keeps its last good snapshot, as ADR 0037
describes. The file stays the floor: a pool or split of the snapshot replaces
the upstream with the same name or adds a name, and it cannot remove one.
Every address of a snapshot pool passes `check_upstreams`, which is extended,
not copied.

A name is asked from a resolver only when the host says so. A `dns` source in
the snapshot would let an account of the web UI make every proxy ask for a
name of its choice, which is a new channel out of the network. It can be
decided again when there is a need.

### 2. Discovery

**DNS.** A `dns` line names one host name and one port. A thread of its own,
`upstream-dns`, in the manner of the `policy-reload` thread, asks the system
resolver through `std::net::ToSocketAddrs` for each such pool in turn.

- Records: the A and AAAA answers of the system resolver. No SRV, the port
  comes from the configuration.
- Timing: `refresh` seconds between two questions, 5 to 300, default 30, with
  10 percent of jitter. The system resolver does not show a TTL, so there is
  no TTL floor or ceiling to apply. The refresh time is both. This is a
  deliberate limit of the first stages, see "Not in the first stages".
- Size: the answer is sorted and cut to `max` addresses, 1 to 32, default 16.
  A cut is counted.
- Failure, an empty answer, or an answer with no allowed address: the pool
  keeps its last good set for `keep` seconds, 0 to 3600, default 600. After
  that it has no endpoint and its requests get `503`. A stale set is not kept
  for ever, because an address that a cluster gave away can belong to another
  service the next minute.
- A proxy starts without waiting for the resolver. Until the first answer the
  pool has no endpoint.

**Kubernetes.** The first stages use the DNS name of a headless Service. The
cluster publishes only ready pods there, so readiness comes with the answer.
A watch of EndpointSlice is not built now. It would need an HTTPS client for
the API of the cluster, the token of the service account in the process, a
parser for a stream of events from another system, and either the crates
`kube` and `k8s-openapi` with their trees or a client of our own. It would
also give the proxy a credential for the cluster, which it does not have
today. What DNS costs: a change shows after up to `refresh` seconds, there
are no weights and no zones, and a terminating pod is seen only by the health
checks. A watch gets its own record when these costs are measured.

**Every discovered address is checked** before it enters a pool, on every
answer, by one function shared with the snapshot check:

- It must be inside `upstream_networks`. A process file with a `dns` line and
  no `upstream_network` is refused at start.
- An IPv4 address written as IPv6 is read as IPv4 first.
- Loopback and link-local addresses, which include the metadata address
  `169.254.169.254`, pass only when an allowed network lies wholly inside
  that range. A wide network such as `0.0.0.0/0` or `10.0.0.0/8` never
  allows them by accident.
- Never allowed: the unspecified address, multicast, broadcast, an address
  and port that this proxy listens on, and an address that another upstream
  has, a honeypot included.

A refused address is dropped and counted, and the log names the pool once for
a series. The rest of the answer is used.

**Rebinding.** The proxy connects to the addresses that it checked, never to
the name. The set that was checked is the set that is used until the next
answer, which is checked again. There is no second lookup between check and
use.

### 3. Selection and splitting

**Inside a pool: power of two choices.** Two endpoints are drawn at random by
weight from those that may be used, and the one with fewer requests in
progress per weight gets the request. Round robin does not notice a slow
endpoint. A scan for the least busy one costs time with the size of the pool
and sends every thread to the same endpoint. The count of requests in
progress is needed for the limits anyway. The random numbers come from a
small generator per thread that is seeded from OpenSSL. They decide load, not
access, and no client value enters them. A weight is 1 to 100, default 1.

**Between pools: a keyed hash, sticky, without a table.** For a split the
proxy computes HMAC-SHA256, from the `openssl` crate that is already a direct
dependency, over the name of the split, its `epoch` and the key of the
request. The first 8 bytes modulo the sum of the weights choose the target,
with the targets in the order of the file. Nothing is stored per client, so
nothing grows.

- `key="client"`, the default, is the client address as the trust settings
  resolved it, the same value as `client` in the audit record. An IPv6
  address counts with its first 64 bits.
- `key="subject"` is the subject of a JWT that the route verified. A request
  without one falls back to the client address.
- No header, cookie, query or path enters the hash, and there is no header
  that overrides the side. An operator who wants to test the canary alone
  gives it a route of its own.
- The HMAC key comes from the file that `split-key` names, mode 600, at
  least 32 bytes. Proxies with the same file agree on every assignment.
  Without the setting the key is random at each start, and an assignment
  holds for one process only. The key keeps a client from computing in
  advance which address or subject lands on which side.
- Raising the weight of the canary moves clients into it and moves none out.
  A new `epoch` deals everybody again.
- A request whose target has no usable endpoint goes to the first target,
  which is the stable one by convention. Traffic never falls from the first
  target to another one, so a small canary is never handed all requests.
- **Rollback** is weight 0 through a proposal and an approval, or a step back
  in the history of the admin role, or the same edit in the file. It counts
  from the next request. Requests on the way finish where they are.

### 4. Active health checks

A pool with a `health` line is probed by one background service of Pingora
(`pingora_core::services::background`), which stops with the server.

- The probe is `GET <path>` over a new connection, with the `Host` that the
  line names and a fixed `User-Agent`. It has no body and carries nothing of
  any client: no header, no cookie, no trace ID. The answer head is read and
  the connection is closed. The body is not read and a redirect is not
  followed.
- Healthy is a status from 200 to 299 inside `timeout`, which covers connect
  and head together. Default 2 seconds, never more than `interval`.
- `interval` is 1 to 300 seconds, default 10. Each wait is drawn from 80 to
  120 percent of it, and the first probe of an endpoint comes after a random
  part of one interval, so that proxies and endpoints do not fall in step.
- `fail=3` failures in a row take an endpoint out. `pass=2` successes in a
  row bring it back. An endpoint starts usable, as every address is today,
  and its first probe decides quickly.
- At most 64 probes run at one time in a process. A probe without a place is
  skipped and counted.
- When no endpoint of a pool is healthy the request is refused with `503` and
  the reason `UPSTREAM_UNAVAILABLE`. This is the row of the failure table in
  DESIGN.md. `on-no-healthy "use-all"` is the documented way to choose
  otherwise: it then uses every endpoint that the passive detection allows.

### 5. Outlier detection and circuit breaker

Both count only what a client cannot cause at will by default: a failed
connect, a connect timeout, and a connection that closed before any byte of
an answer on a new connection. A status and a read timeout can be provoked by
a request, so a client could take endpoints out with them. They count only
when the operator names them: `timeouts=#true` and `outlier-status` with any
of 502, 503 and 504. No other status can be named.

**Per endpoint (`outlier`).** `failures=5` in a row eject it for `eject=30`
seconds times the number of ejections in a row, at most `max-eject=300`
seconds. At most `max-share=50` percent of a pool is ejected this way, rounded
down, so a pool of one is never emptied by it. After its time an endpoint is
half open: one request at a time may try it. A success closes it, a failure
ejects it again for longer. An address that discovery removes and brings back
inside its ejection time is still ejected. The pool remembers at most 32 such
addresses.

**Per pool (`breaker`).** In a window of `window=10` seconds, with at least
`min-requests=20` attempts and `failures=50` percent of them failed, the pool
opens for `open=5` seconds, doubling up to `max-open=60`. While open, requests
get `503` with `UPSTREAM_BREAKER_OPEN` and `Retry-After`, and the upstream
gets nothing. Then one request at a time is let through until one succeeds.
This is what stops the traffic that the share cap above would still send to
a pool that is dead as a whole.

### 6. Retries

Without a `retry` line a pool retries exactly what Pingora retries today.
With one:

- `attempts` is the number of tries of one request, 2 by default, at most 3.
  The server setting `max_retries` is set to match and no longer left at 16.
- **Budget.** Each pool has a token bucket. A first attempt adds `budget`
  hundredths of a token, 1 to 50, default 10. A retry takes one token. The
  bucket holds at most 10 and starts full. Retries are therefore at most 10
  percent of the requests of a pool plus a burst of 10, whatever fails.
  There is no part that refills with time.
- A retry goes to another endpoint. With no other usable endpoint there is no
  retry. There is no wait between attempts, and no retry starts later than
  `within=5` seconds after the first attempt began.
- **Nothing was sent** (failed connect, connect timeout): any method may be
  retried, as long as the body that was read is still held whole. The hold
  is the existing replay buffer of the body inspection. Arkgate does not
  buffer more for a retry. A body that is still arriving from the client was
  not read and can go to the next endpoint.
- **Something was sent and no byte of an answer came:** only `GET`, `HEAD`
  and `OPTIONS`, and only when the connection closed. `retry-method` can add
  `PUT` and `DELETE`. `POST` and `PATCH` cannot be named. A read timeout is
  retried only with `timeouts=#true`, since a retry after a timeout doubles
  the load on an upstream that is slow.
- **Statuses** are retried only when `retry-status` names them, from 502, 503
  and 504, for the methods above. The failed answer is dropped unread.
- **Never:** after one byte of an answer reached the client, for a request to
  another protocol, or when the replay buffer was cut.
- **The WAF** inspects the request once, before the first attempt. Identity,
  rules, rate limits and the cache lookup do not run again. Each attempt sends
  the same head, with the same rewrite applied to a fresh copy, and the same
  body bytes. The audit has one record with the number of attempts.
- **The held path** (`fetch`, used by response rules, transformation and
  cache) gets the same attempt loop from one shared function. It always has
  the whole request, so the rules above apply as they are. Only the answer
  of the last attempt can be stored by the cache, under the rules of
  [ADR 0045](0045-response-cache.md).
- **Aggregation** (ADR 0049, not yet on `main`): each sub-request selects an
  endpoint of its pool and obeys its limits. It is retried only when nothing
  was sent, inside `backend-timeout`, from the same budget. One client
  request is then at most 8 backends times 2 attempts.

Retryable statuses in the streaming path depend on Pingora dropping an
upstream head before it is forwarded. That is proven by a test in the pull
request or the setting applies to the held path only, and the documentation
says which.

### 7. Backpressure

**No queue.** A queue holds client connections and memory, hides overload
behind latency, and needs a deadline of its own. The inspection pool already
shows the project's line: refuse at once and say so.

- `limit endpoint-requests=N` is the most requests in progress on one
  endpoint, 1 to 65536, default 1024. Upstreams speak HTTP/1.1, so this is
  also the most connections in use to it. A tunnel of another protocol holds
  its place as long as it lives.
- `limit requests=N` is the same for the pool as a whole. The default is no
  limit beyond the sum of its endpoints.
- An endpoint at its limit is not drawn. When none is free the request gets
  `503`, `Retry-After: 1` and the reason `UPSTREAM_OVERLOAD`, and the client
  connection stays open when the request was read to its end, as with
  `INSPECT_OVERLOAD`.
- Order: listener `max-connections`, admission, strict checks, identity,
  WAF, rate limits, cache lookup, then the pool. A blocked request never
  takes a place in a pool, and a request that the WAF refuses gets its own
  status, not a `503`.

Idle connections stay bounded by the connection pool of Pingora and the idle
time of 60 seconds.

### 8. Configuration

```kdl
upstream_network "10.20.0.0/16"
split-key "split.key"

upstream name="app-stable" {
    dns "app.prod.svc.cluster.local." port=8080 refresh=30 keep=600 max=16
    health path="/healthz" host="app.internal" interval=10 timeout=2 fail=3 pass=2
    outlier failures=5 eject=30 max-eject=300 max-share=50 timeouts=#false
    outlier-status 502 503 504
    breaker window=10 min-requests=20 failures=50 open=5 max-open=60
    retry attempts=2 budget=10 within=5 timeouts=#false
    retry-method "PUT"
    retry-status 503
    limit requests=2048 endpoint-requests=256
    on-no-healthy "refuse"
}

upstream name="app-canary" {
    endpoint "10.20.7.10:8080" weight=2
    endpoint "10.20.7.11:8080"
    health path="/healthz" host="app.internal"
    limit endpoint-requests=64
}

split name="app" key="client" epoch=1 {
    to "app-stable" weight=95
    to "app-canary" weight=5
}
```

A route says `upstream "app"`. JSON and TOML use the same model through
serde, and the snapshot uses it as JSON. Each block inside a pool is
optional and appears once. A pool with only endpoints gets selection and the
default limit and nothing else.

Refused when the file or the snapshot is read:

- A pool with no source, with both sources, with more than 32 endpoints, or
  with a repeated block or a repeated endpoint
- A `dns` line without `upstream_network`, with an address in place of a
  name, with a name that is not a host name of at most 253 bytes, or in a
  snapshot
- A static endpoint that is unspecified, has port 0, is the proxy itself or
  is the address of another upstream, and in a snapshot one outside the
  networks
- A honeypot as a pool, or a honeypot, a split or an unknown name as a target
- A split with fewer than 2 or more than 4 targets, a repeated target, a
  weight above 10000, or no positive weight
- A `key` other than `client` and `subject`
- A `split-key` file that is missing, shorter than 32 bytes or readable by
  others
- A `health` path that does not start with `/`, is longer than 256 bytes or
  has a control character, and a `host` that is not a valid field value
- `retry-method` with a method other than `PUT` and `DELETE`, a status in
  `retry-status` or `outlier-status` other than 502, 503 and 504
- A value outside its range, and a name that is used twice among upstreams
  and splits of one kind

| Limit | Value |
| --- | --- |
| Pools in one process, file and snapshot together | 64 |
| Splits in one process | 32 |
| Endpoints in one pool | 32 |
| Endpoints in one process | 512 |
| Pools with a `dns` source | 16 |
| Targets of one split | 4 |
| Probes in progress | 64 |
| Attempts of one request | 3 |
| Remembered ejections of one pool | 32 |

All state is a fixed record per pool or per endpoint. No structure is keyed
by a client value.

### 9. Audit and metrics

New audit fields, all left out when they do not apply, so a record of a
single upstream is byte for byte the one of today:

- `upstream`: the name of the pool that served the request
- `split`: the name of the split when one chose the pool
- `endpoint`: the first 8 hexadecimal characters of SHA-256 over the pool
  name and the address. It tells endpoints apart and is stable across
  discovery. It is not a secret: who reads the audit can test a guessed
  address against it
- `attempts`: present when there was more than one
- `breaker`: `open` or `half-open` when that decided the request

New reasons: `UPSTREAM_OVERLOAD`, `UPSTREAM_UNAVAILABLE`,
`UPSTREAM_BREAKER_OPEN`. `PROXY_ERROR` stays for a request that failed at the
upstream.

Metrics. The only labels are the name of a pool or split, which the operator
wrote and which is bounded by the table above, and values from fixed lists.
There is no label with an address. The log names an address when its state
changes.

| Metric | Labels |
| --- | --- |
| `arkgate_upstream_endpoints` | `upstream`, `state`: usable, unhealthy, ejected, half_open |
| `arkgate_upstream_in_flight` | `upstream` |
| `arkgate_upstream_attempts_total` | `upstream`, `result`: ok, connect, timeout, closed, status |
| `arkgate_upstream_refused_total` | `upstream`, `reason`: overload, unavailable, breaker |
| `arkgate_upstream_retries_total` | `upstream`, `result`: sent, no_budget, no_endpoint, not_safe, too_late |
| `arkgate_upstream_health_checks_total` | `upstream`, `result`: pass, status, connect, timeout, skipped |
| `arkgate_upstream_ejections_total` | `upstream`, `cause`: health, outlier, capped |
| `arkgate_upstream_breaker_open` | `upstream` |
| `arkgate_upstream_discovery_total` | `upstream`, `result`: ok, error, empty, refused_address, cut |
| `arkgate_upstream_discovery_age_seconds` | `upstream` |
| `arkgate_split_total` | `split`, `target`, `result`: assigned, fallback |

### 10. What is reused and what is written

From Pingora, as today: `HttpPeer`, the connector and its connection pool,
the retry loop that calls `upstream_peer` again, the hooks `fail_to_connect`,
`error_while_proxy` and `connected_to_upstream`, and the background service
for the probes.

Not `pingora-load-balancing`. It is in `Cargo.lock` as an optional part of
`pingora` and is not built. Turning on the feature `lb` would build it with
`pingora-ketama`, `derivative`, `fnv` and `futures`. In 0.9.1 it has no
discovery through DNS (`src/discovery.rs:46`), its health checks have no
jitter and no ejection time, its selection is round robin, random or an
unkeyed hash, and it knows nothing of requests in progress, outliers,
breakers, budgets or limits. What it would save is the small part. The state
that this record needs per endpoint would have to live beside it, in two
places that must agree.

**No new direct dependency.** DNS uses the standard library, HMAC and random
numbers use `openssl`, hashes use `sha2`. The code is a module
`crates/arkgate-proxy/src/upstream/`. Its decisions are functions over plain
state with the clock and the random numbers passed in, so that tests can
drive them.

## Threats and answers

| Threat | Answer |
| --- | --- |
| A DNS answer points at a metadata, loopback, link-local or foreign address | The check of section 2 on every answer. A wide network does not allow the special ranges |
| Rebinding between check and use | The proxy connects to checked addresses, never to a name |
| A compromised resolver or cluster DNS | It can choose among addresses inside the allowed networks on the configured port, at most 32, change them every `refresh`, or empty the pool after `keep`. It cannot reach the proxy itself, a honeypot, or an address outside the networks. Keep the networks narrow |
| Flapping answers to clear ejections | Ejections are remembered by address |
| A retry replays a request that is not idempotent | Section 6: after a byte was sent only safe methods, `PUT` and `DELETE` by choice, `POST` never |
| Retry storm on a failing upstream | Budget per pool, at most 3 attempts, no retry on timeout by default, breaker |
| Probes as an amplifier | Only to checked addresses, a small fixed request, no body read, no redirect, interval of at least 1 second, 64 at a time. Each proxy probes, so the load is proxies times endpoints per interval |
| A client steers itself into or out of the canary | Keyed hash over a value the client does not choose freely, no header, no cookie. A client with many addresses can still try them one by one. A canary is not an access boundary |
| A client ejects endpoints or opens the breaker | Statuses and read timeouts do not count unless named, and the share of ejected endpoints is capped |
| State that grows | Fixed records per pool and endpoint, caps in section 8 |
| A snapshot moves traffic | As in ADR 0037: inside the networks of the host, with a proposal and an approval. A snapshot cannot name a host name |
| Health path or host as injection | Checked as a request target and a field value when read |

## Not in the first stages

- A watch of Kubernetes EndpointSlice, and SRV records
- A resolver of our own, and with it the TTL of an answer with a floor and a
  ceiling. It needs a DNS crate as a new direct dependency
- A `dns` source in a snapshot
- A queue in front of a pool
- Assignment per request, a header that chooses the side, an idempotency key
- TLS and HTTP/2 to an upstream, which the transport of today does not have
- Zones, priorities, slow start, consistent hashing inside a pool
- Pools for a honeypot
- Pages of the web UI for pools and splits

## Points settled with this record

- The `endpoint` field of the audit record is a keyed hash, cut to 8 hex
  digits. The key is the `split-key` when there is one and a random key of the
  process otherwise. A reader of the audit trail cannot test a guessed
  address against it.
- The check of special address ranges is one function. The webhook check of
  the admin role and the upstream check use it, so the two lists cannot drift
  apart.
- Two static endpoints never share an address, also across pools. A stable
  and a canary pool are different servers.
- The settings of a snapshot keep their signed first line. A proxy that does
  not know `pools` or `splits` refuses the snapshot and keeps its last good
  one, which is the existing rule for an unknown field.
- A single upstream gets the retry of the held path for a dead pooled
  connection too, in the pull request that adds it for pools. That closes a
  gap that exists today and changes no setting.
- The number of connection retries that Pingora allows by default is lowered
  for everybody in a pull request of its own, with a test, before the retry
  block exists. It is a hardening and is listed in the changelog as a change.
- TLS to an upstream is the subject of another record. A pool takes the same
  `tls` settings as a single upstream once both exist.

## Rollback

Each part is a block. Without the block the part does not run. Without any
pool or split a process file and a snapshot are read, hashed and served as
before, and tests hold that. A canary goes back with weight 0. A bad snapshot
goes back through the history of the admin role, and a proxy that refuses a
snapshot keeps its last good one, policy and settings together. A release
can drop the feature while it is experimental. A file that still uses the
blocks is then refused at start with a message that names them.

## Implementation plan

Each pull request stays near 400 changed lines, is off without its block, and
has documentation for its part in `docs/config-kdl.md`. Property tests are
loops over a seeded generator in the test module, since the workspace has no
`proptest`. End to end tests use local mock upstreams in
`crates/arkgate-cli/tests/` that refuse, hang, close or answer a chosen
status.

1. **Model and parsing.** Pool and split in the process file for KDL, JSON
   and TOML, with every refusal of section 8 and the shared address check.
   No behavior. Tests: each refusal, each limit at the limit and one above,
   and a file of today that parses and serializes to the same bytes.
2. **Pool and selection.** The module `upstream`, power of two choices,
   requests in progress, wired into `upstream_peer` and `fetch` through one
   resolve function that still returns the address of a single upstream.
   Audit fields `upstream` and `endpoint`, the gauges. Tests: seeded spread
   by weight, never an endpoint that may not be used, end to end with two
   mocks, unchanged audit bytes for a single upstream.
3. **Limits and shedding.** `limit`, `503` with `Retry-After`, the kept
   connection. Tests: at the limit and one above with a mock that hangs, a
   place that is freed on every way out, a tunnel that holds its place.
4. **Outlier detection.** The state machine with ejection, backoff, share
   cap, half open and remembered addresses, fed from `fail_to_connect` and
   `error_while_proxy`. Tests: seeded sequences against the invariants (the
   cap holds, one trial at a time, time only moves forward), end to end with
   a mock that refuses connections and comes back.
5. **Pool breaker.** Window, open, half open, the fast `503`. Tests: the
   thresholds at and around their values, no upstream traffic while open, a
   client that provokes statuses cannot open it by default.
6. **Active health checks.** The probe service, jitter, the cap of 64,
   `on-no-healthy`. Tests: the probe bytes carry nothing of a client, seeded
   jitter stays in its range, flapping mock, all unhealthy gives `503` and
   `use-all` does not, the cap skips and counts.
7. **Retries in the streaming path.** Budget, attempts, the rules of section
   6 for connect failures and closed connections, `max_retries` set, the
   audit field `attempts`. Tests: seeded budget never exceeds its share plus
   burst, `POST` is sent once when a byte went out, a cut replay buffer stops
   the retry, the mock sees identical bytes on both attempts.
8. **Retries in the held path and statuses.** The shared attempt loop in
   `fetch`, a dead pooled connection there, `retry-status`, the proof for
   the streaming path. Tests: a failed attempt is never stored by the cache,
   the WAF and the rate limit count once, a status retry drops the first
   answer whole.
9. **DNS discovery.** The thread, the check on every answer, `keep`, the
   metrics. The resolver is a small interface, so tests hand in answers.
   Tests: metadata, loopback, mapped IPv4, own listener and honeypot
   addresses are dropped, a wide network does not allow them, an answer of
   33 is cut, failure keeps the set and then empties it, a changed answer is
   checked again.
10. **Split.** The keyed hash, `split-key`, fallback to the first target,
    audit field `split`, the counter. Tests: the same input gives the same
    side with the same key and another with another key, seeded shares match
    the weights, no header changes the side, a raised weight moves nobody
    out, weight 0 gets nothing, the key file with loose mode is refused.
11. **Snapshot settings.** `pools` and `splits` in `Settings`, the extended
    `check_upstreams`, refusal as a whole. Tests: the hash of a snapshot
    without them is the one of today, an old form still verifies, an address
    outside the networks and a `dns` source refuse the snapshot and the last
    good one stays.
12. **Admin role.** Proposals and the API take pools and splits, with `422`
    for what no proxy could use, and the audit entry names old and new
    weights. Tests: without the permission, without a session, hostile
    sizes.
13. **Drill and documents.** A drill in `scripts/drill.py` and
    `docs/drills.md`: an endpoint dies, a pool dies and the breaker opens, a
    resolver answers with a metadata address, a canary is rolled back.
    Then the rows in `release.md` and the table of DESIGN.md, by the captain.

Stages 1 to 3 give a static pool with limits. Stages 4 to 8 add failure
handling one part at a time. Stage 9 adds discovery, 10 the canary, 11 and
12 the way through the admin role.

## Consequences

- An upstream can have several endpoints, lose some and keep serving. The
  failure table of DESIGN.md becomes true for pools.
- A proxy with pools holds state that the proxy of today does not have.
  It is per process. Two proxies can see the health of an endpoint
  differently, and each has its own budget and breaker.
- New answers exist that come from the proxy and not from the upstream:
  `503` for overload, for no usable endpoint and for an open breaker.
- Discovery is as fresh as `refresh`, and as trustworthy as the resolver
  inside the networks that the host allows.
- A canary is deterministic across proxies only with a shared `split-key`.
- Kubernetes is served through DNS until a watch is decided.
- The default counting is narrow, so an upstream that answers `500` to
  everything is not ejected unless the operator names statuses.
