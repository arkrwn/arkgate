# 0058. Behavior analysis stage 1 as executed

- Status: Accepted
- Date: 2026-12-21

This record amends [ADR 0051](0051-behavior-analysis.md). Where the two
differ about stage 1, this one holds. The later stages stay as planned.

## Context

ADR 0051 was written before any of its code. Stage 1 is on `main` through
pull requests 315, 330, 336, 341, 343 and 344. The code and its reviews
are narrower than the plan in some places and decided points that the plan
left open. An accepted record is not edited, so the differences are here.

The numbers under "Known limits" were measured in review on one laptop
and stand in [config-kdl.md](../config-kdl.md#behavior-analysis). They
explain the limits. They are not a benchmark and no claim rests on them.

## Decision

### 1. Memory

- A cell is 216 bytes and a slot, the cell with its place in a shard, is
  232 bytes. Both are pinned by an assertion or a test. The 576 and 640
  bytes of section 3 remain as ceilings for the later signals.
- A table allocates per cell the slot, 2 bytes of index and half a byte of
  the pinned list: 15,376,896 bytes (14.7 MiB) at the default of 65,536
  cells and 245,899,776 bytes (234.5 MiB) at 1,048,576. These replace the
  40 MiB and 640 MiB of ADR 0051. There is no route cell and no table for
  `asn` or `country`.
- The table is allocated when a policy with the block becomes active and
  never by a request. A reload whose compiled block differs in anything,
  a reason code included, builds a new empty table before the old one is
  dropped: about 29 MiB or 469 MiB for a moment, and every score and stage
  is gone. A change of a route's `behavior` node alone keeps the cells.

### 2. What is observed

- Only a request on a route with a `behavior` node, on a listener in the
  mode `waf` or `waf+gateway`. Section 11 plans every request that has an
  identity.
- Not seen: a request that matches no route, so a scan of paths that no
  route has, a request on a route without the node, and a request that is
  refused before a route is matched, as malformed or without an identity.
- A request that the proxy refused later counts with the status it got. A
  block with a status of `failure-status` on a `login` route is a failed
  sign-in.

### 3. The entity and the key

- The one entity is `ip`. An IPv4 address counts whole and an IPv6 address
  as its `/64`. The mapped form `::ffff:a.b.c.d` counts as its IPv4
  address. No other form that carries an IPv4 address is read, so the
  clients of a NAT64 prefix and the IPv4-compatible `::a.b.c.d` share the
  cell of their `/64`.
- The key of the hash is 32 bytes drawn at the start of the process. There
  is no `behavior-key-file`, and the key is written nowhere.

### 4. Sign-ins

- On a `login` route with an `account` node, a request is an attempt only
  when its account was read from the body that the engine parsed for the
  `body` section. The layer parses nothing. Without the node every request
  on the route is an attempt, and `credential-stuffing` cannot fire. The
  compiler gives no warning for that, against section 6.
- The compiler refuses a `login` node on a route without a `method`, so a
  view of the page is no sign-in.
- A missing field, a value that is no string, an empty name or one above
  256 bytes gives no account. The request is then neither success nor
  failure and is counted in `arkgate_behavior_errors_total` with the cause
  `account`. A request without a parsed body is not counted there.
- A token that the proxy refused is a failure on any observed route.

### 5. Shadow only

- Nothing is checked before a request is enforced. The one call runs in
  `logging`, after the answer, and writes the reason code of each stage of
  the client into `shadow_reasons`.
- The compiler refuses `mode "enforce"`. The only action is `detect`.
- `on-error "route"` has no effect: a panic or a poisoned lock is counted
  and the request goes on. `on-store-error` is accepted and unused, since
  no store is involved. A lock that a panic poisoned keeps its shard, one
  sixty-fourth of the clients, uncounted until the process restarts.

### 6. Audit field and metrics

- The field has `mode`, `entity`, `scores`, `stage` with `score`, `level`,
  `action` and `reason`, and `signals` with `id`, `contribution`,
  `confidence`, `window_s` and `evidence.samples`. Absent against section
  12: `until_s`, `baseline`, `more`, `key`, a reason per signal and every
  other name in `evidence`. `stage` is the highest stage only. A test pins
  the bound of 1,024 bytes.
- The field has no ClickHouse column. The history reads a record with it.
- The metrics are `arkgate_behavior_signals_total`, `_stages_total`,
  `_cells`, `_evictions_total`, `_errors_total` and `_seconds`. `kind` is
  always `ip`, `mode` always `shadow`, `action` always `detect`. The causes
  of an error are `panic`, `lock`, `account` and `refused`. `queue` does
  not exist. `_seconds` times the observation alone. Absent against
  section 16: `_baselines`, `_sync_pending` and `_scorer_total`.

### 7. The replay driver

A fixture is a text of `key=value` words, one observation per line, and a
text of verdicts in the same style, not one JSON object per line. The
crate depends on `arkgate-engine` and `sha2` only, and JSON lines would
have made a JSON crate a direct dependency of it.

### 8. Boundaries that ADR 0051 left open

- A signal is tested only at an observation that adds a sample to it: a
  failed sign-in, or a `404` or `405` for `enumeration`.
- A generation of a distinct set spans one window, so a set holds the
  values of one to two windows. A set too full to count meets its test.
- The cooldown is one flag per signal. A sample in a later bucket of the
  window clears it before it is counted.
- A stage has no `hold`, no `max-hold` and no probation in the policy. It
  ends one hour after its last change: one stage down, with the score cut
  to `leave`. A stage moves only at an observation of its client.
- Each stage of a score has a higher `enter` and a higher `leave` than the
  stage before it. Otherwise a client could hold a stage at a score at
  which it has left the stage below.

### 9. Known limits

- **Rotation of addresses is not seen.** Every count belongs to one IPv4
  address or one `/64`.
- **A flood of new addresses keeps new clients from accumulating.** A new
  client stays in a quarter of the table until its eighth request. In
  review, with ten failed sign-ins of one client and new addresses between
  them, every client was still seen at 13,107 new addresses between two of
  its requests at 65,536 cells, and none at 16,384. At 1,024 cells all
  were seen at 32, 34 of 40 at 64, and none at 204.
- **An office reads as credential stuffing.** The signal does not look at
  successes. Ten typing errors of five people behind one address within
  10 minutes meet its test. A fixture pins this false positive.
- **A client with a stale password reads as an attack.** One wrong
  password every 20 seconds fires `auth-failure-burst` in every bucket,
  and the `auth` score climbs through every stage.

### 10. What remains, and which stage answers what

- Of stage 1: the check before enforcement, `on-error "route"`, one parse
  of the body shared with the limiter, the seeded generators of task 6, an
  end to end test that plays the fixtures, the drill for a full table, the
  alert recipe and the line in `docs/sizing.md`.
- Rotation inside a network: the `prefix` entity of task 14. Across
  networks: `low-and-slow` of task 22.
- The office: `shared-networks` of task 14 and the `subject` cell of task
  10 bound what a stage may do to it. The test itself stays as it is.
- The flood of new addresses and the stale password have no answer in a
  later stage of ADR 0051. Each needs a decision before a stage enforces.

## Consequences

- An operator sizes a proxy with 15 MiB for the default table and twice
  that during a reload that changes the block.
- Whoever may publish a policy can end every stage and empty every count
  by changing the block.
- A record with a stage says what a later version would have acted on.
  The limits of section 9 are read before any stage is allowed to enforce.
- Rollback: remove the block and publish. The table is dropped, every
  stage ends, and nothing else changes. The policy hash is the one from
  before.
