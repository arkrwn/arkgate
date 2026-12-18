# 0039. Optional ClickHouse storage for analytics

- Status: Accepted
- Date: 2026-12-18

## Context

ADR 0031 keeps a sampled, weighted history in files. It is sufficient for a
small installation and remains the default. A fleet can outgrow the sample,
but requiring a database for every installation would add cost and another
failure mode.

Issue 221 asks for optional storage without putting a network service on the
request path. The proxies already expose recent audit events and counters. The
admin role reads them every five seconds and assigns their weights in
`fleet.rs`. ClickHouse receives that same weighted sample, not every audit
record.

## Decision

ClickHouse is optional. Omitting `clickhouse` from the admin process file keeps
the file history and every current behavior unchanged. No Redis, Valkey, Kafka,
or other service is required.

When `clickhouse` is configured, the admin role sends weighted audit events in
batches through the ClickHouse HTTP interface, not the native protocol. A
background thread owned by the admin role reads the same fresh events as the
file history and inserts them with `JSONEachRow`. The proxy never waits for
ClickHouse, and the admin request path never waits for an insert.

The source remains the latest weighted events pulled from each proxy every five
seconds. ClickHouse does not apply the file history's 10,000-events-per-hour
cap or its thinning after 25 hours, so old values can remain visible longer.
It does not make the sample complete. Proxies sending every event is not
implemented.

The first implementation reuses the blocking OpenSSL HTTP client and bounded
response reader in `arkgate-admin`, so no new direct dependency is needed.
Analytics responses get an explicit byte limit rather than an unbounded read.
Insert acknowledgements can be empty, so the reader must accept an empty 2xx
response instead of requiring JSON.

### Queue and failure behavior

The background queue holds at most 10,000 events or 64 MiB, whichever is
reached first. A slow or full ClickHouse causes retries with exponential
backoff capped at 30 seconds. When the queue is full, the oldest events are
dropped, and the overview of the admin API counts them in
`clickhouse_dropped_total`. A restart can lose events that were only in memory.
The count covers the time the process runs and is not a lifetime total. There is no unbounded disk spool
in the first version.

Analytics reads ClickHouse when it is available. If it is down, slow, or full,
the admin role answers from the file history instead and labels the answer with
`storage: "files"` and `degraded: true`. The answer can therefore be incomplete,
but the admin role stays available and the degradation is visible. Recovery
moves reads back to ClickHouse. Dropped events are never represented as complete
data.

### Configuration and credentials

The process file names only the endpoint and non-secret settings:

```kdl
clickhouse url="https://clickhouse.example:8443" user="analytics" password-file="clickhouse.password" ca="clickhouse-ca.pem"
```

`password-file` is read as a credential, never printed, and must have mode 600
on Unix. The password is not allowed in the process file, URL, logs, metrics,
or test fixtures. HTTPS with the named CA is required outside loopback.
Cleartext HTTP is accepted only on loopback for synthetic tests. The ClickHouse
user has only INSERT and SELECT on the analytics table. It cannot read the
password file or administer the cluster.

### Table and retention

The operator applies this migration before enabling the integration. The admin
role needs only INSERT and SELECT, not DDL.

```sql
CREATE TABLE arkgate_requests (
    timestamp DateTime64(3),
    request_id UInt64,
    replica LowCardinality(String),
    method LowCardinality(String),
    protocol LowCardinality(String),
    host Nullable(String),
    path Nullable(String),
    user_agent Nullable(String),
    referer Nullable(String),
    origin Nullable(String),
    headers Map(String, String),
    country LowCardinality(Nullable(String)),
    asn Nullable(UInt32),
    route LowCardinality(Nullable(String)),
    peer String,
    ingress Nullable(String),
    client String,
    identity_discarded Bool,
    policy String,
    mode LowCardinality(String),
    decision LowCardinality(String),
    reasons Array(String),
    shadow_reasons Array(String),
    matched Array(String),
    score Nullable(UInt32),
    engine_us UInt64,
    total_us UInt64,
    status UInt16,
    weight Float64,
    ingested_at DateTime64(3) DEFAULT now()
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (timestamp, replica, request_id)
TTL timestamp + INTERVAL 31 DAY
SETTINGS non_replicated_deduplication_window = 100;
```

The columns follow the audit record of the proxy. A field that a request does
not have is null, and no value is made up for it, since an empty text and a
zero mean something else in Analytics.

The TTL interval is generated from `history-days`, 31 by default and 366 at
most. Changing `history-days` requires the operator to alter the table TTL and
restarts the admin role. File retention follows the same setting. `ingested_at`
supports delay measurements and is not used to extend retention.

A batch is serialized once and its SHA-256 digest becomes
`insert_deduplication_token`. A retry sends the identical bytes and token, so
ClickHouse can deduplicate it inside the configured 100-block window. A new
batch gets a new token. This is not an exactly-once guarantee outside that
window or across every ClickHouse deployment.

Analytics uses parameterized queries over an allowlist of the existing fields,
with the current role checks, row limits, and time limits. Viewers never supply
raw SQL and never receive the ClickHouse credential.

### Verification and non-goals

Tests cover default-off compatibility, configuration and file permissions,
queue bounds and drop metrics, HTTP framing, TLS and authentication, retry and
fallback behavior, and the generated TTL. A loopback mock covers protocol
behavior. An E2B run can cover a real ClickHouse using only synthetic records
and credentials created inside the sandbox. No secret is copied into it.

There is no throughput, delay, disk-use, or scaling claim without a linked
report. The measurements requested by issue 221 remain open, including 1, 5,
and 10 million requests per minute and comparisons over 1 hour, 1 day, and 30
days.

This does not add a request-path dependency, a native-protocol client, Kafka,
or cluster management. It does not promise zero loss, arbitrary SQL from
viewers, new audit fields, or a replacement for the file history.

## Alternatives

- **Proxies insert directly:** rejected because a slow database could delay or
  break the request path. Admin-side batching keeps that dependency out.
- **Native ClickHouse protocol or a new SDK:** rejected for the first version
  because HTTP reuse keeps the dependency and deployment surface smaller.
- **ClickHouse for every installation:** rejected because ADR 0031 already
  works without another service. The integration is opt-in.
- **Unbounded spooling:** rejected because a dead database must not consume
  unbounded memory or disk. Drops are counted and visible instead.

## Consequences

- Current installations see no new process, dependency, or required migration.
- Large installations can retain the same weighted sample for longer while
  accepting a bounded loss during an outage, with the loss counted rather than
  hidden. The sample is not represented as every audit record.
- The admin role has one more background thread and a bounded queue to monitor.
- Proxies sending every event is not implemented. Rare values can be missing
  from the weighted source sample, just as they can from the file history.
- Operators own the schema migration, TLS, credential file, and ClickHouse
  capacity. Analytics can be degraded and incomplete during an outage.
