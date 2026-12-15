# Build Plan

This file tracks milestones and their acceptance criteria. A milestone is done when every criterion is met and CI is green, not when the work feels finished. The reasoning behind each milestone is in [DESIGN.md](DESIGN.md).

Order matters: the path that replaces an existing WAF (M1 to M5) comes before the admin UI and the gateway features.

## Status

| Milestone | State |
| --- | --- |
| M0 Design and repository | Done, one validation item open |
| M1 Engine and policy | Done except fuzzing |
| M2 Proxy | Not started |
| M3 Rate limit, body, identity | Not started |
| M4 CRS and benchmark | Not started |
| M5 Shadow and cutover | Not started |
| M5a Admin and UI | Not started |
| M5b Gateway | Not started |
| M6 Later work | Not planned in detail |

## Where things stand

Last updated at the end of M1.

What exists on `main`:

- `arkgate-engine`: normalization, string matching, bounded JSON body parsing with schema validation, and policy evaluation
- `arkgate-config`: the configuration model with KDL, JSON, and TOML serialization
- `arkgate-policy`: validation, compilation, the policy hash, and the embedded test runner
- `arkgate-cli`: the `arkgate` binary with `check`, `test`, and `explain`
- Three example policies in every format and a golden corpus, all checked in CI

What does not exist yet: any network code. There is no proxy, no listener, and no rate limit enforcement.

### Next steps for the captain

1. Assign task #27 (fuzz targets). It is the only open item of M1.
2. Validate the one open item of M0: how the existing WAF is deployed today.
3. Start M2. Land the contracts first, in a captain pull request: the `arkgate-proxy` crate skeleton, the Pingora dependency, the adapter trait between Pingora and the engine, and the audit log record type. Then split the rest into tasks with separate paths.

Suggested M2 task split, each with its own paths:

| Task | Paths |
| --- | --- |
| Strict HTTP validation in the adapter | `crates/arkgate-proxy/src/strict.rs` |
| Trusted ingress and client identity | `crates/arkgate-proxy/src/identity.rs` |
| Request view construction and early body buffering | `crates/arkgate-proxy/src/request.rs` |
| Decision enforcement: block, respond, divert | `crates/arkgate-proxy/src/enforce.rs` |
| Audit log with redaction | `crates/arkgate-proxy/src/audit.rs` |
| Metrics | `crates/arkgate-proxy/src/metrics.rs` |
| Policy snapshot loading, hot reload, last known good | `crates/arkgate-proxy/src/snapshot.rs` |
| Integration tests with a mock upstream | `crates/arkgate-proxy/tests/` |
| Docker Compose `dev` profile | `deploy/compose/` |

### Known gaps in what M1 delivered

These are deliberate and belong to later milestones. None is a bug.

| Gap | Where it shows | Planned in |
| --- | --- | --- |
| Rate limits compile but are not evaluated | `Engine::evaluate` | M3 |
| Only `application/json` bodies are parsed. A route with another media type returns `NotImplemented` | `body::parse` | M3 |
| The design mentions a limit on the number of keys in a body. `BodyPolicy` has no such field | `ir::BodyPolicy` | M3 |
| Compile errors carry a model location, not a line and column in the source file | `arkgate check` | Later |
| Named lists such as a shared set of ingress ranges are not in the model | `model::Ingress` | M2 |
| `retry-after` on a rate limit response is not in the model | `model::Action` | M3 |
| Regular expression size limits are starting values and have not been tuned against real rule sets | `matcher.rs` | M4 |
| `not { country ... }` matches when the country is unknown, because an unknown country never matches | `eval.rs` | Decide in M2, when geo lookups exist |

## M0 Design and repository

- [x] `DESIGN.md` is merged
- [x] Initial architecture decision records are merged
- [x] README, contributing guide, security policy, code of conduct, and changelog are merged
- [x] CI runs the documentation checks on every pull request
- [x] The task workflow in `AGENTS.md` is merged and the task labels exist
- [x] `main` is protected and requires a pull request with passing CI
- [x] Private vulnerability reporting is enabled on the repository
- [ ] The current Coraza deployment form is known (assumptions A1 and A2 in the design)

## M1 Engine and policy

Scope: `arkgate-engine`, `arkgate-config`, `arkgate-policy`, and the CLI commands `check`, `test`, and `explain`. No network code.

- [x] The Cargo workspace, crate skeletons, and contracts are merged
- [x] The three example policies in the design compile and pass their embedded tests
- [x] Each example produces the same compiled hash from KDL, JSON, and TOML
- [x] The golden corpus of valid and invalid configurations passes
- [x] Invalid configuration is rejected with a message that points to the location
- [x] The engine crate has no dependency on Pingora and contains no `unsafe`
- [ ] Fuzzing of the configuration parsers and the normalizer runs without a crash (task #27)

## M2 Proxy

Scope: Pingora adapter, three listener modes, trusted ingress and identity, the five decision types, audit log, metrics, hot reload, last known good snapshot, Docker Compose `dev`.

- [ ] An integration test proves that blocked requests and requests seen by the upstream do not overlap
- [ ] Identity headers from an untrusted peer are ignored and stripped
- [ ] Ambiguous requests are rejected before the engine runs
- [ ] The log redaction test finds no planted secret in any log output
- [ ] Hot reload under load completes without errors
- [ ] Startup with a broken snapshot falls back to the last known good snapshot
- [ ] Each listener mode has an end to end test

## M3 Rate limit, body, identity

Scope: local and global GCRA, verdict cache, JSON and form inspection, schema validator, geo and ASN lookups, JWT verification.

- [ ] A local burst is detected and enforced in under one second in a test
- [ ] The limiter keeps working when the shared store is stopped
- [ ] Oversized and unparseable bodies follow the route policy
- [ ] Every parser limit has a test
- [ ] A token with a bad signature, a disallowed algorithm, or an expired claim is rejected
- [ ] An unverified identity can tighten a limit but cannot loosen one

## M4 CRS and benchmark

Scope: CRS importer, response inspection, Rust SQL injection and XSS tokenizers, regression harness, official benchmark, Docker Compose `prod` and Helm chart for the proxy role.

- [ ] The importer report lists translated and skipped rules with reasons
- [ ] CRS regression results are published per rule family
- [ ] The tokenizers pass the libinjection test corpus
- [ ] The benchmark report for tiers T0 to T2 is published with raw data and scripts
- [ ] The report includes capacity per replica, concurrent connections, a 24 hour soak, overload behavior, and horizontal scaling
- [ ] The README contains no performance or compatibility claim without a link to these reports
- [ ] The Helm chart passes lint and schema validation

## M5 Shadow and cutover

Scope: shadow deployment in front of the existing WAF, canary, rollback runbook, basic adaptive detection.

- [ ] The real configuration of the existing WAF is known and used as the parity target
- [ ] Decision differences against the existing WAF are reviewed over an agreed period
- [ ] False positives are below an agreed threshold
- [ ] Failure tests under load match the failure matrix in the design
- [ ] A rollback drill to the existing WAF succeeds
- [ ] Only then is the existing WAF removed from the traffic path

## M5a Admin and UI

Scope: admin role, admin API, OIDC and local accounts, roles and approval, admin audit log, snapshot store, web UI with write access, admin role in Docker Compose `prod` and the Helm chart.

- [ ] A change made in the UI reaches two proxy replicas in an end to end test
- [ ] Every admin endpoint rejects a request without credentials
- [ ] An enforcing change without a second approver is rejected
- [ ] A proxy rejects a snapshot with a bad signature
- [ ] A proxy keeps serving when the admin role is stopped

## M5b Gateway

Scope: aggregation, transformation, cache, header and path rewrite, CORS.

- [ ] Each feature has an end to end test
- [ ] A blocked request never touches the cache and never triggers a fan-out
- [ ] Cache poisoning and cache deception tests pass with local fixtures
- [ ] Limits on merged response size and backends per endpoint are enforced

## M6 Later work

Combined scoring, object access signals, asynchronous AI scoring in shadow mode, weighted traffic split, response compression. Planned in detail after M5 using real data.
