# 0051. Behavior analysis across requests

- Status: Accepted
- Date: 2026-12-20

## Context

Arkgate judges one request at a time. The rules, the CRS anomaly score, the
shadow mode, the `divert` action and the audit record all look at a single
request. The rate limits are the only part that remembers anything, and
they remember one number per key.

Some attacks are visible only over many requests. One wrong password is a
typing error. Forty wrong passwords for forty names from one address are
credential stuffing. Section 12 of [DESIGN.md](../../DESIGN.md) names this
layer and its first rules: every signal has a reason code, a score decays,
an action from a score always has an expiry, and a new detector starts in
shadow. Section 13 sets the frame for an optional scorer. This record
decides how the layer is built.

A layer that remembers clients is itself a target. Its memory can be
filled, its keys can be chosen by the client, and its verdicts can be
turned against somebody else. Most of this decision is about those three
points.

What the code can see today limits what can be promised:

- The shared counters are not in `arkgate-state`. That crate holds signed
  snapshots. The counters are in `crates/arkgate-proxy/src/limits.rs` and
  the exchange with Redis is in `crates/arkgate-proxy/src/sync.rs`. A
  request handler never talks to the store.
- JWT verification reads `exp` and `nbf` and gives back nothing
  (`auth.rs`). No subject reaches the rest of the proxy.
- A client certificate is known as one bit, `verified`. No digest or name
  of the certificate is kept.
- There is no API key, no session and no device in the model. A rate limit
  can key on a header or on a JSON body value, and it treats both as
  values that the client chose.
- The proxy sees a user name only on a route with a `body` policy, the way
  `key "json" "/username"` of a rate limit does. It never reads a response
  body.
- Webhooks are sent by the admin role. A proxy never sends one and never
  waits for one ([ADR 0036](0036-webhooks.md)).
- There is no challenge. The actions are `allow`, `block`, `respond` and
  `divert`.

## Decision

A policy can carry one `behavior` block. Without it nothing here runs, the
compiled policy serializes as before and its hash does not change. The
feature is experimental under [release.md](../release.md).

### 1. Where it lives

A new crate `arkgate-behavior` holds the logic. The proxy wires it in.

- `arkgate-behavior` is pure. It has no Pingora, no Redis, no file access,
  no thread and no clock of its own. The caller passes the time. It holds
  the sketches, the windows, the cell table, the signals, the scores, the
  levels and the replay driver. It depends on `arkgate-engine` for the
  types of the compiled policy and on `sha2`. Both are in the workspace.
  **No new direct dependency is added.**
- The types of the compiled block live in `arkgate-engine/src/ir.rs`,
  because that file is what the policy hash is computed over. The source
  model goes into `arkgate-config`, the checks into `arkgate-policy`.
- `arkgate-proxy` owns the table, calls it from the request path, and
  extends the existing `StateStore` trait and the two existing store
  threads in `sync.rs`. There is no second connection handling and no
  second outage detection.
- `arkgate-state` is not touched. A snapshot is signed by the admin role
  and a proxy cannot sign. Learned data is not policy and does not belong
  in it.

The reasons for a crate of its own: the engine is stateless per request
and must stay so, the proxy crate is already the largest, and a pure crate
with an injected clock can be replayed and fuzzed without a network.

### 2. Entities and dimensions

An **entity** is something that gets a cell of state. A **dimension** is a
property of a request that a counter inside a cell is indexed by or counts
distinct values of. Only a short fixed list of things can be an entity.
This is the rule that keeps the number of keys bounded.

| Entity | Value | Trusted because | Strongest action |
| --- | --- | --- | --- |
| `ip` | The resolved client address. IPv6 is cut to `/64` | `identity.rs` takes it from a verified ingress only | Any |
| `prefix` | `/24` for IPv4, `/48` for IPv6 | Same | `limit` |
| `subject` | The `sub` claim of a token that passed JWT verification | Signature, issuer and audience were checked | Any |
| `cert` | SHA-256 of the client certificate, on a listener with a client CA whose peer is not a trusted ingress | The handshake verified it | Any |
| `asn` | The number from the operator's database | It is a lookup, not a claim | None, evidence only |
| `country` | The code from the operator's database | Same | None, evidence only |
| `route` | The route ID of the policy | It comes from the policy | None, it is a target |

Dimensions that are never an entity: host, method, user-agent family,
content-type class, response class, API key, session, device and account
name.

- Host is the host of the matched route, not the `Host` header. Method is
  one of 8 classes, content type one of 8, response class one of 6,
  user-agent family one of 12 (`browser`, `mobile-app`, `library`,
  `cli-tool`, `crawler`, `monitor`, `scanner`, `headless`, `empty`,
  `other` and two spare). The families come from a fixed table of
  substrings in the code. Each of these is an index into a small array.
- API key and session are values of a header or a cookie that the policy
  names. Account is a JSON pointer into a body that the route already
  buffers. Arkgate cannot verify any of the three, so a client can invent
  as many as it likes. They are hashed and counted as distinct values
  inside the cell of the entity that sent them, and inside the sketch of
  the route. They never get a cell.
- Device is not available. Section 8 of DESIGN.md already says that a TLS
  fingerprint is not visible behind an ingress. A hash of a few headers is
  not a device. It is left out, see section 18.

A composite key is always `(entity kind, entity value)`. There is no
product of entity and route. Counters that depend on the kind of route are
indexed by the **role** of the route, and a route has one of five roles:
`login`, `object`, `sensitive`, `api` (the default) and `static`.

Every key and every counted value is hashed with
`SHA-256(key || tag || length-prefixed fields)` and cut to 16 bytes. The
key is 32 random bytes. A process draws it at start, or reads it from
`behavior-key-file` in the process file, which must have mode 600. A
shared store needs the file, since all replicas must build the same keys.
The cut hides the rest of the digest, so a longer input cannot be forged
from it. The key keeps a client from choosing values that collide in a
sketch.

### 3. Data model

All structures have a fixed size. Nothing in a cell is allocated per
request.

| Structure | Layout | Bytes | Used for |
| --- | --- | --- | --- |
| Window | 6 tumbling buckets of `u16`, saturating, and the index of the newest as `u32` | 16 | Every count over time. The sliding value is the sum of the 6 buckets |
| Distinct set | Two generations of a 128 bit map and one index. Linear counting with a table of 129 entries | 36 | Distinct paths, accounts, query values per entity. Exact enough up to about 250, then it reports "saturated" |
| Small distinct set | Two generations of a 64 bit map | 20 | Distinct prefixes, ASNs and countries per subject, distinct query shapes |
| HyperLogLog | 64 registers of `u8`, two generations, integer estimator with a table of 64 entries | 132 | Distinct source addresses per route, where thousands are normal |
| Count-min | 4 rows of 1024 `u16`, two generations | 16 KiB | Failures per account hash per `login` route |
| Top-k | 16 entries by the space-saving rule, each with a hash, a count and a 64 bit map of sources | 512 | The accounts with the most failures on a `login` route |
| ID tracker | Route index `u16`, last number `u64`, run length `u8`, steps as a 4 bucket window | 20 | Sequential object IDs. Two trackers per cell |
| Score | `u16` from 0 to 1000 | 2 | Five per cell |
| Level | Level `u8`, strikes `u8`, `until` and `entered` as `u32` | 10 | One per score |

Linear counting is chosen over HyperLogLog inside a cell because the
thresholds are small, and HyperLogLog with few registers is poor at small
numbers.

An **entity cell** is at most 576 bytes, checked by a constant assertion.
It holds the key, 12 windows, 3 distinct sets, 4 small distinct sets, 2 ID
trackers, 5 scores with their levels, one byte per signal for its last
firing, and the time of the last touch. With the entry of the table it is
budgeted at 640 bytes.

A **route cell** is 34 KiB and exists only for a route with a `behavior`
node. It holds 6 windows per response class, the HyperLogLog, the baseline
and, for a `login` route, the count-min and the top-k. At most 64 routes
can carry the node. That is 2.2 MiB.

**The table.** One table for `ip`, `prefix`, `subject` and `cert`, in 64
shards, each a mutex over two lists as the limiter has one today.

- `behavior-cells` in the process file sets the cap. The default is 65,536
  cells, which is 40 MiB. The range is 1,024 to 1,048,576.
- `asn` has a table of 4,096 cells. `country` is an array of 256.
- A new key enters the **probation** list, a quarter of each shard. It
  moves to the **protected** list after 8 observations. A flood of keys
  that are seen once turns over the probation list and nothing else.
- A cell with a level above zero is **pinned** until its expiry. At most a
  quarter of a shard can be pinned. Above that, the pinned cell with the
  nearest expiry gives way, and a counter says so.
- At the cap the least recently touched cell of the same list leaves.
  A request never waits and never fails because the table is full.
- A cell that was not touched for twice the longest window is dropped when
  its shard is next visited.

### 4. Time

- The table uses one monotonic clock per process, the one of the limiter,
  in ticks of 100 ms as `u32`. A wall clock never decides anything in a
  replica. A step of the system time has no effect.
- The shared store uses its own time. Every script calls `TIME` and
  derives the bucket and the expiry from it, as the scripts of the limiter
  do. A replica sends counts and gets back counts and remaining
  milliseconds, which it lays onto its own clock. The clocks of two
  replicas are never compared, so any skew between them is tolerated.
- What is not tolerated is delay. A count reaches the other replicas after
  up to 200 ms plus the round trip, a new level after up to 50 ms plus the
  round trip.
- The audit record keeps its wall clock timestamp. It is not an input.

### 5. Inputs

The proxy fills one `Observation` per request. It is built from what the
request path already computed. It is not read back from the audit record,
since that drops the path when `log_details` is off.

| Input | Source |
| --- | --- |
| Address, prefix, ingress | `identity::resolve` |
| Country, ASN | The lookup that `inspect` already makes |
| Route, role, host | The matched route |
| Method class, content-type class, user-agent family | Request head |
| Path hash, query shape hash, query value hash | The normalized path and the decoded query of `strict::validate` |
| Object ID | A number at a place the route names: a path segment or a query parameter |
| Account hash, API key hash, session hash | A JSON pointer, a header, a cookie that the route names |
| Subject | New: `Keys::verify` returns the `sub` claim, at most 256 bytes |
| Certificate | New: the digest from the TLS state of the session |
| WAF outcome | `Decision`: action, reasons, matched IDs, CRS score |
| Status | The status that `logging` already reads |
| Latency | Time from the end of inspection to the response head |

Derived inputs:

- **Auth failure**: a status from `failure-status` (default `401 403`) on
  a route with the role `login`, or the local answer `JWT_INVALID` on any
  route. **Auth success**: a status below 400 on a `login` route. An
  application that answers a wrong password with `200` is invisible to
  this layer.
- **Near miss**: the request was not blocked, and either the CRS score is
  at least `near-miss-score` (default 1), or a rule in shadow mode
  matched. A rate limit in shadow mode does not count. At most the first
  16 matched IDs are looked at.
- **Honeypot hit**: the decision is `divert`, or a matched rule is listed
  in `decoy-rules`.

### 6. Signals

A signal is a fixed test over counters of one cell. It **fires** when the
test holds at an observation. `n` is the number of samples in the window.
The numbers are defaults that the policy can change within ranges.

| Signal | Cell | Fires when | Window | Min samples |
| --- | --- | --- | --- | --- |
| `auth-failure-burst` | `ip`, `subject` | Failures at least 10, and failures at least 4 times the successes | 5 m | 10 |
| `credential-stuffing` | `ip` | Failures at least 10, and distinct accounts among them at least 5 | 10 m | 10 |
| `low-and-slow` | `route` (`login`) | Failures at least 200, distinct sources at least 50, failures per source at most 5, and the failure share at least twice the baseline, or at least half when cold | 1 h | 200 |
| `enumeration` | `ip`, `subject` | Answers `404` or `405` at least 20, and distinct paths at least 15 | 5 m | 20 |
| `sequential-id` | `ip`, `subject` | On an `object` route: at least 8 steps to the next or the previous number, and those are at least three quarters of the requests with an ID | 5 m | 8 |
| `mutation` | `ip`, `subject` | Distinct query values at least 30 over at most 3 distinct query shapes, and a quarter of those requests was a near miss or got a `4xx` or `5xx` | 5 m | 30 |
| `method-content-type` | `ip` | At least 3 requests with a pair of method and content type that is on the fixed odd list, or whose share in the baseline of the route is under 1 in 256 | 10 m | 3 |
| `status-anomaly` | `ip`, `subject` | The share of `4xx` and `5xx` is at least half and at least 4 times the baseline of the route | 5 m | 20 |
| `latency-anomaly` | `ip`, `subject` | At least 10 requests, and half of them, took 4 times the 95th percentile of the route. Needs a warm baseline | 10 m | 10 |
| `identity-change` | `subject`, `cert` | Seen from at least 3 countries, or 5 ASNs, or 8 prefixes | 1 h | 3 |
| `near-miss` | `ip`, `subject` | At least 5 near misses | 10 m | 5 |
| `honeypot` | `ip`, `subject` | At least 1 honeypot hit | 1 h | 1 |
| `route-abuse` | `ip`, `subject` | Requests on `sensitive` routes at least the `limit` of the signal | 1 m | The limit |

The fixed odd list: a body content type on `GET`, `HEAD` or `DELETE`, no
content type on `POST`, `PUT` or `PATCH` with a body, and any method
outside the 7 named classes.

Rules for all signals:

- **Cold start.** A cell fires nothing below its minimum samples. A signal
  that compares with a baseline uses its static threshold while the
  baseline is cold, and `latency-anomaly` does not fire at all.
- **Cooldown.** A signal contributes once per bucket of its window, which
  is a sixth of the window. Between two firings the counters keep counting.
- **Without accounts.** On a `login` route without `account`,
  `credential-stuffing` cannot fire, and the compiler says so as a
  warning. `auth-failure-burst` still works.
- **A target is never punished.** `low-and-slow` fires on a route. While
  it holds, each source that itself records a failure on that route gets
  the contribution, at confidence 50. The route, the accounts in the
  top-k and sources without a failure get nothing.
- **Detection is one response late.** A level is read on the request path
  and written when a response is done. Requests that are already under way
  are not stopped. The rate limits cover that case.

### 7. Scores

Each cell has five scores from 0 to 1000: `abuse`, `bot`, `auth`, `recon`
and `anomaly`. Each signal feeds fixed scores:

| Signal | Scores |
| --- | --- |
| `auth-failure-burst`, `identity-change` | `auth` |
| `credential-stuffing` | `auth`, `bot` |
| `low-and-slow` | `auth`, `abuse` |
| `enumeration`, `honeypot` | `recon`, `bot` |
| `sequential-id`, `near-miss` | `recon`, `abuse` |
| `mutation` | `recon` |
| `method-content-type` | `anomaly`, `bot` |
| `status-anomaly` | `anomaly` |
| `latency-anomaly` | `anomaly`, `abuse` |
| `route-abuse` | `abuse` |

The policy sets a `weight` from 0 to 100 per signal. It cannot change the
table.

- **Confidence** is 50 when `n` is under twice the minimum, 75 under four
  times, and 100 from there. It drops one step, to no less than 25, when
  the signal used a static threshold in place of a cold baseline, and one
  step for an address in `shared-networks`.
- **Contribution** is `weight * confidence / 100`, in integers.
- **Decay.** Before anything is added, the score is decayed for the time
  since its last change: one right shift per whole half-life, and a
  multiplication with one of 16 constants for the rest. The half-life is
  set per score, from 1 minute to 24 hours.
- **Sum.** `score = min(1000, decayed + contribution)`. Scores are not
  mixed. Nothing is a float.

A score is explained by the signals that added to it. The audit record
names them with their numbers, see section 12.

### 8. Levels, hysteresis and expiry

Each score has up to 4 stages in the policy. A stage has `enter`, `leave`,
`hold`, `max-hold` and an action.

- A cell enters a stage when its score reaches `enter` at an observation.
- It stays until the score, decayed to now, is at most `leave` **and**
  `hold` has passed. `leave` must be at most half of `enter`.
- After `max-hold` it steps down one stage whatever the score is, and the
  score is cut to `leave`. The default is 1 hour and the most is 24 hours.
  **No stage is without an end.**
- A step down goes one stage at a time.
- **Probation.** Entering the same stage again within `probation` (default
  1 hour) doubles `hold`, up to 8 times and never above `max-hold`. The
  strikes are forgotten after one probation without a new entry.
- **One event is not enough.** For a stage with an action stronger than
  `detect`, the compiler requires `enter` to be at least twice the largest
  weight that feeds the score. With the cooldown of section 6 this needs
  firings in at least two buckets.

Guards against harming somebody else:

- `prefix` cells take `limit` at most. `asn`, `country` and `route` cells
  take no action. The compiler refuses anything else.
- An address in `shared-networks`, a list of networks such as a carrier
  NAT, takes `limit` at most.
- A request with a verified subject whose `subject` cell is at level zero
  takes `limit` at most from the state of its `ip` cell. A person behind
  an address that misbehaves keeps working when signed in. Failures of a
  request that carries a token count against that subject.
- A `subject` cell changes only through requests that carry a valid token
  for it. An account name from a body never drives a cell.

### 9. Actions

| Action | What happens | Built on |
| --- | --- | --- |
| `shadow` (the mode of the block or of a stage) | The stage is computed and recorded with what it would have done. The request goes on | `Mode::Shadow` and `shadow_reasons` |
| `detect` | The stage is recorded. There is nothing to enforce | The audit record and a metric |
| `limit` | The entity gets a rate limit of its own, with `429` and `Retry-After` | `Governor::check` with a `RateLimit` that the compiler builds for the stage |
| `divert` | The request goes to a decoy without credentials | `Action::Divert`. As today it needs an upstream marked `honeypot` and a request without a body. Otherwise it becomes a block with `DIVERT_FALLBACK_BLOCK` |
| `block` | Requests are refused while the stage holds. `hold` defaults to zero, so it follows the score | `Action::Block` |
| `quarantine` | Requests are refused until `hold` has passed, whatever the score does. The level goes to the shared store | `Action::Block` with an expiry in the cell |
| `notify` | Nothing in the proxy | See below |
| `challenge` | Refused by the compiler | See below |

- **Delay.** "Delayed" is mapped to `limit`. Holding a request open in the
  proxy is not offered. Each waiting request keeps a connection and a
  task, so a client that earns a delay could use it to exhaust the proxy.
- **Notify.** The proxy writes the reason code into the audit record. The
  history of the admin role already reads these records, and an alert of
  [ADR 0038](0038-alerts-on-request-counts.md) on that reason code reaches
  every webhook of the kind `alert`. That works without new code. A kind
  `behavior` of its own, with one message per reason and route per minute
  and without any address, is a later stage in `hooks.rs`. The message
  never carries a client or a subject.
- **Challenge.** Nothing in the proxy can issue or check a proof that a
  client passed a challenge. That needs a signed token, a place to verify
  it and a decision about cookies. It gets a record of its own. Until then
  the name is reserved, and `respond` with a named body is what exists.

A refusal from this layer looks like any other block: the status of the
stage, an empty body, no header of its own. `quarantine` sends no
`Retry-After`.

### 10. Policy syntax

```kdl
schema-version 1

cidr-list "carrier-nat" "198.51.100.0/24"

behavior {
    mode "shadow"
    on-store-error "local"
    on-error "allow"
    shared-networks list="carrier-nat"
    decoy-rules "decoy-env"
    near-miss-score 3

    signal "auth-failure-burst" window="5m" min-samples=10 weight=60
    signal "credential-stuffing" window="10m" min-samples=10 distinct=5 weight=80
    signal "enumeration" window="5m" min-samples=20 distinct=15 weight=50

    score "auth" half-life="10m" {
        stage enter=150 leave=50 {
            action "detect" reason="BHV_AUTH_SEEN"
        }
        stage enter=400 leave=150 hold="5m" {
            action "limit" limit=5 per="1m" reason="BHV_AUTH_LIMIT"
        }
        stage enter=700 leave=300 hold="15m" max-hold="1h" {
            action "quarantine" status=403 reason="BHV_AUTH_QUARANTINE"
        }
    }
}

route "auth-login" {
    match host="api.example.com" method="POST" path="/v1/auth/login"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 8192
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    behavior role="login" {
        account json="/username" lowercase=#true
        failure-status 401 403
    }
}
```

- JSON and TOML use the field names of the model directly, in kebab case,
  as for every other part of the policy. `behavior` is an object,
  `signals` and `scores` are arrays of objects, and unknown fields are an
  error.
- In the compiled policy the block is `behavior` on the policy and on the
  route, both optional and left out when absent. A policy without them
  serializes byte for byte as today, so its hash, its signed snapshot and
  an older proxy are not affected.
- A signal that is not named is off. A score without a stage is computed
  and recorded only.
- Bounds: 13 signals, 5 scores, 4 stages per score, 64 routes with a
  `behavior` node, windows from 1 second to 24 hours, 16 decoy rules, 8
  failure statuses. The compiler refuses `account` on a route without a
  `body` policy, a `decoy-rules` entry that names no rule, and the stage
  rules of section 8.
- `mode "shadow"` is the default. A stage can be set to `mode "enforce"`
  one by one.
- A `test` block can give a list of observations with times and expect
  signals and levels, so a policy is tested before it is published.

Process file: `behavior-cells`, `behavior-key-file`, and the existing
`store` and `replicas`.

### 11. Order in the request path

```text
strict validation -> identity -> JWT -> WAF engine -> rate limits
  -> behavior check -> enforce (block, respond, divert, allow) -> cache -> upstream
  ... response ...
logging: status and latency known -> behavior observe -> audit record
```

- **Check** runs after the rate limits and before `enforce::apply`. It
  reads at most 3 cells: `ip`, `prefix`, and `subject` or `cert`. It takes
  the strongest stage and writes it into the `Decision`. It writes no
  counter.
- A request that the WAF, the JWT check or a rate limit already stopped is
  not checked. This layer never turns a block into something weaker, and
  no exception applies to it.
- The cache comes after the check, as [ADR 0045](0045-response-cache.md)
  wants for everything that can refuse.
- **Observe** runs in `logging`, for every request that got as far as the
  identity, also one that was blocked, answered from the cache or diverted.
  It updates at most 6 cells: `ip`, `prefix`, `subject` or `cert`, `asn`,
  `country` and `route`. It runs the signals of the touched cells. The
  work per request is constant: at most 8 hashes and 9 shard locks, no
  loop over anything that a client can make longer.
- Nothing on the response path can change the response. The body is never
  read.
- It runs on listeners in the mode `waf` and `waf+gateway`.

### 12. Audit record

`AuditRecord` gets one optional field `behavior`. It is left out when the
policy has no block, and when a request neither fired a signal nor met a
stage.

```json
{
  "behavior": {
    "mode": "shadow",
    "entity": "ip",
    "scores": {"auth": 412, "bot": 80},
    "stage": {"score": "auth", "level": 2, "action": "limit",
              "reason": "BHV_AUTH_LIMIT", "until_s": 287},
    "signals": [
      {"id": "credential-stuffing", "contribution": 80, "confidence": 100,
       "window_s": 600, "baseline": 0,
       "evidence": {"failures": 41, "successes": 0, "accounts": 23},
       "reason": "BHV_CRED_STUFFING"}
    ]
  }
}
```

- `entity` is the kind. The address is already in `client`. For a
  `subject` or a `cert` the field `key` holds the first 8 bytes of the
  keyed hash as hex. The claim, the certificate, an account name, an API
  key and a session are never written, not even hashed one by one.
- `evidence` holds up to 6 numbers under names from a fixed list in the
  code. `baseline` is the version of the baseline that was used, 0 when
  cold. `window_s` is the window of the signal.
- At most 4 signals, the ones with the largest contribution, and a count
  `more` for the rest. Scores of zero are left out.
- The field is at most 1,024 bytes when serialized. A test builds the
  largest one.
- The reason code of a stage also goes into `reasons` or
  `shadow_reasons`, so the existing metric, Analytics and alerts see it
  without a change.

### 13. Baseline

One baseline per route with a `behavior` node. It is part of the route
cell.

- Content: the share of `4xx` and `5xx` in parts per thousand, a latency
  histogram of 16 buckets by powers of two, 64 counters for the pairs of
  method and content type, and a version as `u32`.
- **Learning.** Observations of one `learn-window` (default 1 hour) go
  into a candidate. At its end, if it has at least `min-samples` (default
  1,000), the baseline becomes three parts old and one part candidate, and
  the version goes up by one. Otherwise nothing changes.
- **Cold start.** Version 0 means cold. Section 6 says what a signal does
  then.
- **Against poisoning.** An observation that fired a signal, or that
  comes from a cell above level zero, does not go into the candidate. A
  value moves by a factor of 2 per window at most.
- **Storage.** In the memory of the replica. It is not in the snapshot
  and not in the policy. Each replica learns its own, so the audit record
  carries the version and the numbers that were compared.
- **Reset.** A restart, or a new policy in which the `behavior` node or
  the `match` of that route changed. A reset goes back to version 0.

### 14. Stores

**Local.** The table of section 3 is the store. It is used alone when the
process file names no `store`, in every test, and as the fallback. The
request path reads and writes only this.

**Shared.** The Redis-compatible store that the limiter uses, over the
same two threads. Valkey works, since only `EVAL`, `TIME`, `HINCRBY`,
`PEXPIRE`, `SETBIT`, `GET`, `ZADD GT`, `ZRANGE` and `ZREMRANGEBYSCORE`
are used. As today it is one node on an isolated network, not a cluster.

- **Round trips per request: none.**
- **Counts.** Every 200 ms the sync thread drains the counts that changed,
  at most 1,024 cells per round in batches of 128, one `EVAL` per batch.
  The script takes the time from `TIME`, adds each count with `HINCRBY` to
  `arkgate:bhv:1:c:<key>:<bucket>`, sets `PEXPIRE` to twice the window,
  and returns the sums of the current and the last bucket. The replica
  keeps the part that others added as a surplus beside its own counts. A
  script is atomic. Cells that did not fit wait for the next round.
- **Distinct sets.** Bits that are new since the last round go out with
  `SETBIT`, at most 16 per cell and round, and the map comes back.
- **Levels.** A new `quarantine` or `block` stage goes to the sorted set
  `arkgate:bhv:1:level` with its expiry as the score, by `ZADD GT`, through
  the bounded queue of the priority thread. The set is cut to 16,384
  members. Every 50 ms the thread reads the members that have not expired.
  A level from the store can shorten nothing and lasts no longer than
  `max-hold`.
- **Expiry.** Every key has a time to live. Nothing is deleted by hand.
- **Replay.** A batch that failed is not sent again. The counts are lost,
  as for the limiter. A count can be missed and is never taken twice.
- **Exhaustion.** The number of keys is at most replicas times cells
  times two buckets. A store that refuses writes counts as an outage.

Baselines, the count-min and the top-k are not shared in the stages below.

### 15. Outage and errors

`on-store-error` of the block decides what a replica does while the store
is away. There are three values:

| Value | Meaning | Leans |
| --- | --- | --- |
| `local` (default) | Local counts, with thresholds divided by the last known number of replicas, as the limiter does | Closed: more sensitive |
| `local-full` | Local counts with the full thresholds on each replica | Open: less sensitive |
| `detect` | Every stage acts as `detect` until the store is back | Open |

There is no value that blocks all requests. A level that a replica
already holds runs to its expiry in every case. `arkgate_store_up` shows
the outage.

`on-error` decides what happens when the layer itself fails, by a panic
that is caught or a poisoned lock. `allow` (default) lets the request go
on and counts the failure. `route` follows `on-engine-error` of the route.

### 16. Metrics

All labels come from fixed lists in the code, or from the policy.

| Metric | Labels |
| --- | --- |
| `arkgate_behavior_signals_total` | `signal` (13), `mode` (2) |
| `arkgate_behavior_stages_total` | `score` (5), `action` (5), `mode` (2) |
| `arkgate_behavior_cells` | `kind` (7) |
| `arkgate_behavior_evictions_total` | `kind` (7), `cause` (`capacity`, `idle`, `pinned`) |
| `arkgate_behavior_errors_total` | `cause` (`panic`, `lock`, `queue`) |
| `arkgate_behavior_baselines` | `state` (`cold`, `warm`) |
| `arkgate_behavior_sync_pending` | none |
| `arkgate_behavior_seconds` | none, a histogram of check plus observe |
| `arkgate_behavior_scorer_total` | `result` (`sent`, `dropped`, `late`, `error`, `agree`, `disagree`) |

No entity, no address and no account is ever a label.

### 17. The optional scorer

A trait `Judge` in `arkgate-behavior`, the name that section 13 of
DESIGN.md uses:

```rust
pub trait Judge: Send {
    fn judge(&mut self, features: &Features) -> Option<Opinion>;
}
```

- It runs on a thread of its own, behind a queue of 256 entries that the
  observer fills with `try_send`. A full queue drops the entry and counts
  it. An opinion that arrives after 1 second is dropped.
- `Features` holds derived numbers only: counts, classes, the route ID,
  which signals fired, and the keyed hash of the entity. No header, no
  path, no claim.
- `Opinion` is a label, a score from 0 to 1000 and a confidence. It is
  kept in the cell and written into the next audit record of that entity
  as `scorer`.
- **It is never asked on the request path and it changes no score, no
  level and no action.** Letting it raise a score is a later decision
  with a record of its own.
- The repository ships a test double and no model. Nothing depends on a
  model or a provider.

### 18. Not in the first stages

- A challenge, and holding a request open as a delay.
- A device dimension.
- A cell for an API key, a session or an account.
- Sharing baselines, the count-min or the top-k between replicas.
- Keeping any state over a restart.
- An admin API or a page that lists flagged entities, and a way to clear
  one by hand. Until then a flagged entity is seen in the audit records
  and leaves by its expiry.
- A scorer that can change anything.
- Reading a response body, for example to see a failed sign-in that was
  answered with `200`.
- A Redis cluster, TLS or credentials for the store. These are limits of
  the store connection of today.

### 19. Threats

| Threat | Answer |
| --- | --- |
| A client makes the table grow | Fixed cap, fixed cell size, probation list, IPv6 by `/64`. Section 3 |
| A client invents keys: names, API keys, sessions, paths | They are never cells. They are bits in a map of fixed size in the cell of the sender |
| A client pushes flagged cells out to forget its own | Pinned cells stay until expiry, up to a quarter of a shard |
| A client picks values that collide in a sketch | Keyed hash with a key the client does not know |
| Shared address: office, campus, carrier | `prefix` takes `limit` at most, `shared-networks`, and the cap for a verified subject. Section 8 |
| A spoofed identity header | The address comes from `identity::resolve` only. Headers are never an entity |
| An attacker drives a victim's account over a threshold | An account has no cell and takes no action. A `subject` cell needs the victim's valid token |
| An attacker drives a victim's address | Needs requests from that address, which the ingress check prevents |
| Finding out who is flagged | A client can see only its own state. Refusals look like any block, no label and no API names an entity, and `key` in the audit record is a cut keyed hash |
| A stolen token used from elsewhere | `identity-change` |
| Replay of a request | It counts against the sender. Counts to the store are sent once |
| Clock skew or a clock step | Monotonic time in the replica, store time in the store. Section 4 |
| The store fills up or goes away | A time to live on every key, a cap on the level set, and `on-store-error` |
| Slowly teaching the baseline that an attack is normal | Flagged observations are left out, and a value moves by a factor of 2 per window at most. A patient attacker can still move it. Static thresholds stay as a floor |
| One loud event bans a client for good | Two buckets are needed, every stage has `max-hold`, scores decay |
| The layer is slow or fails | Constant work, no store on the request path, `on-error` |
| Private data in the audit record | Only kinds, counts and a cut keyed hash. Section 12 |

### 20. Rollback

Remove the `behavior` block and publish. The table is dropped with the
snapshot that had it, every level ends at once, the policy hash is the one
from before, and the keys in the store run out by their time to live
within twice the longest window. Setting `mode "shadow"` on the block
takes away every effect and keeps the records.

## Implementation plan

Each pull request is one task, stays under about 400 changed lines, and
is green in CI before the next one starts. "Property test" means a loop
over inputs from a seeded SplitMix64 generator in the test code, since the
workspace has no property testing crate and gets none. A replay fixture is
a file of observations with times, one JSON object per line, and a file of
the expected signals, scores and levels.

### Stage 1: local store, shadow only

Useful alone: an operator sees stuffing, failure bursts and scanning in
the audit records and in Analytics. Nothing is enforced.

1. **Crate and windows.** `arkgate-behavior` with the clock in ticks, the
   window, the score with decay and its 16 constants. Unit tests at each
   bound. Property tests: a window never exceeds what was added, decay
   never raises a score, a jump in time of any size does not panic.
2. **Distinct set and keyed hash.** The linear counting set and the hash.
   Property tests: the estimate is within the stated error up to 250 and
   says "saturated" above. Fuzz target `behavior_sketch`.
3. **Model and compiler.** The `behavior` block and the route node in
   `arkgate-config`, `ir.rs` and `compile.rs`, for 3 signals and the
   actions `detect` and shadow. Tests: the same block in KDL, JSON and
   TOML gives one hash, each bound at the limit and one above, and the
   hashes of all policies in `tests/corpus` are unchanged. Entries in the
   fuzz targets `kdl_from_str` and `format_roundtrip`.
4. **Table.** The sharded table with probation, protected and pinned
   lists, the cap and the idle rule. Tests at the cap and one above.
   Property test: no sequence of keys makes it hold more than the cap.
   Fuzz target `behavior_table`.
5. **Three signals and levels.** `auth-failure-burst`,
   `credential-stuffing` and `enumeration`, confidence, contribution, the
   stage rules. The replay driver. Fixtures: an office behind one address
   with typing errors (nothing fires), stuffing, a scanner, one loud
   event (no stage).
6. **Synthetic traffic.** Seeded generators for the benign office, the
   stuffing run, password spraying and the scanner. A test writes each
   fixture again and compares it with the file.
7. **Proxy wiring.** The `Observation`, observe in `logging`, check before
   `enforce::apply`, shadow only. The parsed body is shared with the
   limiter and not parsed twice. Process setting `behavior-cells`. Tests:
   a policy without the block makes no call, and a panic in the layer
   follows `on-error`.
8. **Audit field and metrics.** The optional `behavior` field, its size
   bound, the metrics. Tests: a record without the field is byte for byte
   as before, the largest field is within 1,024 bytes, and the history of
   the admin role reads a record with the field.
9. **End to end and documents.** A test in `arkgate-cli/tests` that plays
   the stuffing fixture against a running proxy with windows of seconds
   and reads the audit log. A section in `docs/config-kdl.md`, a drill in
   `docs/drills.md` for a full table, and the alert recipe for notify.

### Stage 2: enforcement on the local store

10. **Subject.** `Keys::verify` returns the subject. The `subject` cell and
    the cap for a verified subject. Tests with a forged, an expired and a
    valid token. Entry in the fuzz target `route_token`.
11. **Limit.** The action `limit` through `Governor::check`. Fixture: a
    stage that enters, holds and leaves.
12. **Block and quarantine.** With `hold`, `max-hold` and probation.
    Property test: every level has an expiry of at most `max-hold`.
    Fixtures: hysteresis at `enter` and `leave`, and the doubling.
13. **Divert.** With the fallback of today. End to end with a decoy.
14. **Shared networks and prefix.** `shared-networks`, the `prefix` cell,
    the compiler rules. Fixture: 200 people behind one address with one
    attacker among them.

### Stage 3: shared store

15. **Store trait and counts.** Extend `StateStore` and the sync thread.
    Tests against a real `redis-server` as in `tests/store.rs`: two
    replicas see one sum, and a batch that failed is not sent twice.
16. **Levels and outage.** The sorted set, `behavior-key-file` and the
    three values of `on-store-error`. Test: the store stops and each value
    does what the table says. A drill.
17. **Distinct sets in the store.** With the cap per round.

### Stage 4: more signals

18. **Near miss and honeypot.** `near-miss`, `honeypot`, `decoy-rules`.
19. **Objects.** The ID tracker, `sequential-id`, `mutation`. Fuzz entry
    for the ID parser. Generator: a walker over IDs, and an admin who
    lists pages (nothing fires above `detect` by default).
20. **Route cell and baseline.** Learning, versions, reset, the guards
    against poisoning. Property test: a baseline moves by a factor of 2
    per window at most.
21. **Anomalies.** `status-anomaly`, `latency-anomaly`,
    `method-content-type`, `route-abuse`. Fixtures for cold and warm.
22. **Low and slow.** HyperLogLog, count-min and top-k, `low-and-slow`.
    Fuzz entries in `behavior_sketch`. Generator: 500 sources with 3
    failures each.
23. **Identity change and certificate.** `identity-change` and the `cert`
    entity.

### Stage 5: around it

24. **Webhook kind `behavior`** in the admin role.
25. **The `Judge` trait**, its queue and a test double.
26. **Policy tests.** Observations in a `test` block, and
    `arkgate behavior replay` in the CLI.

The feature stops being experimental when it meets
[release.md](../release.md): end to end tests, the limits above, drills
for the full table and the lost store, and a soak run.

## Consequences

- A policy without the block behaves and hashes as before. An older proxy
  refuses a snapshot with the block and keeps the one it has, so the
  proxies are updated before such a policy is published.
- A proxy needs up to 40 MiB more by default, and up to 640 MiB at the
  largest setting. `docs/sizing.md` gets a line.
- Detection is late by one response, and across replicas by the sync
  interval. This layer does not replace a rate limit.
- A replica that starts knows nothing. It gets the levels from the store
  within 50 ms and learns its baselines again.
- Several things that were asked for are narrower than their names:
  API key, session and account are counted and never keyed, device is
  absent, delay is a rate limit, challenge is missing, and notify goes
  through the admin role.
- A failed sign-in that the application answers with `200` is not seen.
- Up to 8 hashes and 9 short locks more per request. The cost has to be
  measured before any claim is made about it.
- `Keys::verify` and the `StateStore` trait change. The second is marked
  as a contract.
