# Build Plan

This file tracks milestones and their acceptance criteria. A milestone is done when every criterion is met and CI is green, not when the work feels finished. The reasoning behind each milestone is in [DESIGN.md](DESIGN.md).

M4 is done. Complete the synthetic M5 drills before the browser pilot. Track production cutover evidence separately under [ADR 0010](docs/adr/0010-crs-gate-and-pilot.md).

## Status

| Milestone | State |
| --- | --- |
| M0 Design and repository | Done, one validation item open |
| M1 Engine and policy | Done |
| M2 Proxy | Done |
| M3 Rate limit, body, identity | Done |
| M4 CRS and benchmark | Done |
| M5 Shadow and cutover | Not started |
| M5a Admin and UI | In progress. The admin role and web UI work. OIDC and Helm are open |
| M5b Gateway | Not started |
| M6 Later work | Not planned in detail |

## Where things stand

M3 is complete. Every M4 criterion below has evidence from GitHub Actions. [The latest run on main](https://github.com/arkrwn/arkgate/actions/runs/49635498749) passed 241 workspace tests.

The [offline CRS importer](docs/crs.md) translates CRS 4.25.2 at paranoia level 1, including the two tokenizer rules. A route can run the imported program on [requests](docs/adr/0013-crs-request-enforcement.md) and, when it opts in, on [responses](docs/adr/0014-crs-response-inspection.md), in enforce or shadow mode.

The [CI inventory on main](https://github.com/arkrwn/arkgate/actions/runs/49635957104) reports:

| Measure | Result |
| --- | --- |
| PL1 request cases, offline | 2749 of 2813 passed (97.72 percent), 0 failed, 64 skipped with a reason |
| PL1 response cases, offline | 72 of 77 passed, 0 failed, 5 skipped with a reason |
| Differential against Coraza 3.8.1 | 2821 messages compared, 2821 with the same matched rules, no accepted difference |
| Requests replayed through a listener | 2702 passed, 0 failed, 47 answered by the strict HTTP validation before the rules, 5 not fully inspected |
| Responses replayed through a listener | 72 passed, 0 failed |

The owner [closed the CRS gate](docs/adr/0017-crs-gate-closed.md) on 2026-12-16 for this subset, measured against stock Coraza with the official setup. The comparison with the real Coraza configuration (assumptions A1 and A2) is a criterion of M5 and stays open.

The [bounded benchmark on main](https://github.com/arkrwn/arkgate/actions/runs/49635964340) ran on a shared runner with 4 logical CPUs. Read [how to read it](docs/benchmark.md) first. In that run:

- Without rules, the upstream alone, Arkgate and the Coraza reverse proxy all held 8000 requests per second, the top of the ladder.
- With the imported rules, Arkgate held 4000 requests per second with repeated bodies and 2000 with values that no earlier request carried. At 1000 per second p99 was 3.8 ms and 13.0 ms. The Coraza reverse proxy with the full rule set did not hold the first step of 200.
- No attack request reached the upstream through Arkgate at any rate.
- Arkgate with the rules used about 185 MiB of resident memory at 300 requests per second, and 300 MiB over a 90 second sample at 2000 per second, flat from start to end.

Earlier the same day one process held 500. Three changes account for the difference: a listener now uses one worker thread per CPU instead of one in total, large bodies are inspected on [bounded worker threads](docs/adr/0018-inspection-workers.md), and the evaluator skips values it has already found clean.

These numbers come from one short run and are not a sizing estimate. The two engines do different amounts of work, so the report is no basis for a claim about relative speed.

Overload is not handled well yet. In [a later run](https://github.com/arkrwn/arkgate/actions/runs/49727430980) the overload step sent new values at 8000 requests per second, four times the rate that held. The proxy answered about 10000 of 80000 requests, with a median of about 3 seconds, and most requests got no answer in 2 seconds. Its resident memory went from about 190 MiB to 962 MiB and stayed there. Right after, at 100 per second, p99 was 3.4 ms. The [limit on inspections in progress](docs/adr/0019-admission-limit.md) refuses work but does not fix this, because the time is lost before a request reaches it. [Issue 146](https://github.com/arkrwn/arkgate/issues/146) holds the data and the leads.

The [admin role and its web UI](docs/admin.md) can be tried on one machine with `scripts/admin-demo.sh`. The browser pilot is still pending.

### Synthetic fixture environment

On a GitHub Actions runner, use the [dev profile](deploy/compose/README.md) with synthetic traffic and isolated mock services.
For a native build, install Rust stable (1.95 or newer), CMake, a C/C++ toolchain, pkg-config and OpenSSL development files.
Run `cargo build --locked -p arkgate-cli`, then `target/debug/arkgate serve <process-file>`.
The [example process file](deploy/compose/config/arkgate.kdl) uses container addresses.
For a native job, replace them with loopback addresses and use a private writable state directory.

The process file selects listeners, upstreams, metrics, policy and state paths.
KDL, JSON and TOML map to one model. Paths resolve relative to the process file.
A process configuration change needs a restart. File policy changes are checked every second.
The compiler validates and runs embedded tests before publishing a generation.
Each request holds its snapshot until completion. Two signed generations are kept on disk.

### Verification

| Check | Evidence |
| --- | --- |
| M1 parser and normalizer fuzzing | [Six local runs of 63 seconds each](https://github.com/arkrwn/arkgate/pull/31), PR smoke runs and a scheduled workflow |
| HTTP framing and trusted identity | [Raw framing checks](crates/arkgate-proxy/src/strict.rs) and [identity tests](crates/arkgate-proxy/src/identity.rs) |
| Block before upstream selection | [Peer authorization test](crates/arkgate-proxy/src/enforce.rs) and [loopback ID comparison](crates/arkgate-cli/tests/proxy.rs) |
| Three modes, redaction and replay | [Binary integration test](crates/arkgate-cli/tests/proxy.rs) with two recording mocks and planted markers |
| Reload under traffic and recovery | [Four workers making 400 requests and two restart cases](https://github.com/arkrwn/arkgate/pull/51) plus [signed snapshot tests](crates/arkgate-proxy/src/snapshot.rs) |
| Local deployment | [Compose smoke test](deploy/compose/smoke.py) and [local results](https://github.com/arkrwn/arkgate/pull/52) |
| Burst under one second, rotating untrusted headers and no forwarding on denial | [Listener assertions](crates/arkgate-cli/tests/proxy.rs) |
| Local fallback after stopping Redis | [Two replicas on loopback](crates/arkgate-proxy/tests/store.rs) |
| Body size, parse errors, depth, keys and inspection time | [Body tests](crates/arkgate-engine/src/body.rs), [inspection deadline](crates/arkgate-proxy/src/request.rs) and the workspace run above |
| JWT rejection and key rotation | [Ephemeral RSA keys and invalid tokens](crates/arkgate-proxy/src/auth.rs) |
| Database validation and lookup | [Synthetic MMDB tests](crates/arkgate-proxy/src/geo.rs) |
| Named ingress ranges | [Format and hash equivalence tests](crates/arkgate-policy/tests/compile/main.rs) |

GitHub Actions runs `cargo test --workspace --locked`, including the listener and recovery checks. See [ADR 0009](docs/adr/0009-ci-only-verification.md).

### Pilot boundaries

- Use local fixtures only. No production traffic, benchmark or CRS parity claim.
- The file compiler and proxy run together. The local signing key and snapshots share a trusted state directory. Managed distribution, a separate signing authority and the admin API are the [admin role](docs/admin.md).
- Pingora 0.9.1 retains up to 64 KiB for request replay. Truncation returns 413 instead of sending a partial body. Diversion drops query and supplied headers and falls back to a block for requests with bodies.
- The proxy emits JSON lines to stdout and Prometheus metrics on a separate loopback endpoint. Audit events omit raw identity headers, arbitrary header values and bodies. The score is unset until scoring exists.
- Public listener addresses require mutual TLS. The loopback tests use HTTP and do not validate a certificate deployment. Upstreams use HTTP socket addresses.
- The proxy enforces limits across WAF listeners. The offline engine has no shared counters. Asynchronous coordination permits overshoot. See [store behavior](docs/config-kdl.md#global-limit-synchronization).
- Supply local key files and operator MMDB data for protected routes and geographic rules. Verified JWT claims do not yet relax quotas. Unknown countries can satisfy a negated country check.

### Next steps for the captain

1. Confirm the Coraza deployment assumptions A1 and A2 with the owner. This M0 item remains open.
2. Find by measurement why throughput collapses under overload and fix it, [issue 146](https://github.com/arkrwn/arkgate/issues/146).
3. Start M5 with synthetic drills: shadow mode in front of a local Coraza, failure tests under load against the failure matrix, and a rollback drill.
4. Finish M5a: the admin role in Helm, on top of fetching snapshots over HTTPS ([ADR 0024](docs/adr/0024-snapshots-over-https.md)), then OIDC. The dashboard still needs a way to find replicas whose addresses change.
5. Keep unknown country behavior explicit until geo data is available. A negated country condition currently matches unknown countries. Review enforce rules before using them with traffic.

### Remaining gaps

| Gap | Where it shows | Planned in |
| --- | --- | --- |
| Compile errors carry a model location, not a line and column in the source file | `arkgate check` | Later |
| Regular expression size limits for policies are starting values. Imported CRS expressions use separate, larger limits that every PL1 expression fits | `matcher.rs`, `crs.rs` | M4 |
| With values that no earlier request carried, CRS evaluation held 2000 requests per second on a 4 CPU runner. The SQL injection tokenizer and the scan of new values are the cost | `crs.rs` | Later |
| Remembered clean values are per process. A new replica or a new policy generation starts empty | `crs.rs` | Later |
| Under overload throughput collapses, refusals take seconds and memory is not returned | `service.rs`, `request.rs` | Next |
| The Helm chart keeps metrics on loopback, so a pod cannot be scraped from outside | Helm chart | M5 |
| A request whose body is not buffered in full still gets the cut off form of a refused response | `service.rs` | See ADR 0015 |
| Rules that depend on optional operator limits, such as argument length checks, are skipped | `import-crs` | Later |
| The dollar quoted string search in the SQL injection tokenizer is quadratic in the worst case, as upstream. Inputs are bounded by the body limit | `sqli.rs` | M4 benchmark |
| A setup that differs from the stock defaults needs a new import. The importer reads defaults from the initialization rules only | `import-crs` | M5 |
| Multipart bodies in a tolerant but ambiguous form are reported as not inspected | `multipart.rs` | By design, see ADR 0012 |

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
- [x] Fuzzing of the configuration parsers and the normalizer runs without a crash (task #27)

## M2 Proxy

Scope: Pingora adapter, three listener modes, trusted ingress and identity, the five decision types, audit log, metrics, hot reload, last known good snapshot, Docker Compose `dev`.

- [x] An integration test proves that blocked requests and requests seen by the upstream do not overlap
- [x] Identity headers from an untrusted peer are ignored and stripped
- [x] Ambiguous requests are rejected before the engine runs
- [x] The log redaction test finds no planted secret in any log output
- [x] Hot reload under load completes without errors
- [x] Startup with a broken snapshot falls back to the last known good snapshot
- [x] Each listener mode has an end to end test

## M3 Rate limit, body, identity

Scope: local and global GCRA, verdict cache, JSON and form inspection, schema validator, geo and ASN lookups, JWT verification.

- [x] A local burst is detected and enforced in under one second in a test
- [x] The limiter keeps working when the shared store is stopped
- [x] Oversized and unparseable bodies follow the route policy
- [x] Every parser limit has a test
- [x] A token with a bad signature, a disallowed algorithm, or an expired claim is rejected
- [x] An unverified identity can tighten a limit but cannot loosen one

## M4 CRS and benchmark

Scope: CRS importer, bounded XML and multipart parsing, response inspection, Rust SQL injection and XSS tokenizers, regression harness, bounded CI benchmark, Docker Compose `prod` and Helm chart for the proxy role.

- [x] The importer report lists translated and skipped rules with reasons
- [x] CRS regression results are published per rule family
- [x] The tokenizers pass the libinjection test corpus
- [x] The benchmark report for tiers T0 to T2 is published with raw data and scripts
- [x] The report includes observed per-replica throughput, concurrent connections, a bounded CI stability sample, overload behavior and horizontal scaling, with runner details and duration
- [x] The README contains no performance or compatibility claim without a link to these reports
- [x] The Helm chart passes lint and schema validation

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

Owner requirement for the web UI, recorded on 2026-12-15: the dashboard is served over TLS only, on port 443. It works out of the box with a self-signed certificate that the admin role creates on first start, and an operator can supply their own certificate and key instead.

- [x] The web UI and the admin API answer over TLS on port 443 and refuse plain HTTP
- [x] A first start without a certificate creates a self-signed one, and a supplied certificate and key replace it
- [x] A change made in the UI reaches two proxy replicas in an end to end test
- [x] Every admin endpoint rejects a request without credentials
- [x] An enforcing change without a second approver is rejected
- [x] A proxy rejects a snapshot with a bad signature
- [x] A proxy keeps serving when the admin role is stopped
- [x] The admin role runs from the Compose `prod` profile
- [ ] The admin role runs from the Helm chart
- [ ] People can sign in through OIDC

## M5b Gateway

Scope: aggregation, transformation, cache, header and path rewrite, CORS.

- [ ] Each feature has an end to end test
- [ ] A blocked request never touches the cache and never triggers a fan-out
- [ ] Cache poisoning and cache deception tests pass with local fixtures
- [ ] Limits on merged response size and backends per endpoint are enforced

## M6 Later work

Combined scoring, object access signals, asynchronous AI scoring in shadow mode, weighted traffic split, response compression. Planned in detail after M5 using real data.
