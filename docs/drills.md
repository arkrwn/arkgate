# Synthetic failure and rollback drills

The [drill workflow](https://github.com/arkrwn/arkgate/actions/workflows/drill.yml)
runs [drill.py](../scripts/drill.py) on one runner. Open a run for the
summary and the `drills` artifact. The job fails on a failed expectation.
The report contains counts and timings. Logs, state and temporary accounts
stay in the temporary directory for each case and are removed on exit.

Build the binaries as in the [workflow](../.github/workflows/drill.yml).
Run `python3 scripts/drill.py target/debug/arkgate` as an unprivileged user
with Redis on PATH. The report is in `reports/drills.md`. Each case uses
loopback and a client that waits 25 ms between replies and new requests.
The harness polls for state transitions. Status 0 means no complete reply.
The counts describe this run only. They do not establish capacity or
production parity.

## Failure matrix

These cases follow [section 15 of the design](../DESIGN.md). Each row
names the report entry or explains the missing coverage.

| Failure | Expected observation and reason |
| --- | --- |
| Invalid policy | snapshots checks CLI rejection and reload failures for invalid input and a failed embedded test. The active deny rule survives. A read-only state directory prevents publication. |
| Damaged snapshot | snapshots keeps traffic on a spare during restart. With invalid source, corrupting the newest generation selects the previous rule and reports recovery. Losing both generations stops boot. |
| Engine panic | Not drilled, because nothing in the binary can cause a panic on purpose. Every evaluation runs inside `catch_unwind` and reports ENGINE_ERROR. The unit test `a_panic_is_reported_and_the_worker_survives` covers the inspection threads. |
| Inspection deadline | inspection holds partial JSON bodies. The fail-closed route reports INSPECT_TIMEOUT. Excess work gets 503 and INSPECT_OVERLOAD under [ADR 0019](adr/0019-admission-limit.md). Admission recovers. |
| Oversize or malformed body | inspection expects 413 and BODY_OVERSIZE or 400 and BODY_UNPARSEABLE as configured. |
| Store unavailable | limits stops Redis and checks both store gauges, local admission then 429, reconnection and retained debt. A fresh denial propagates to the second replica. |
| Missing or expired geo file | geo replaces a one-node synthetic country database. Both failed reloads keep the country rule and the age of the active database. |
| Slow or absent AI provider | No provider is attached to the request path. There is no process to interrupt or provider metric to assert. |
| Unhealthy KrakenD | upstream checks 502 or 503 with the only peer stopped or silent, and recovery after restart. Local blocks continue during the silent peer request. A single address per upstream cannot exercise healthy peer selection or health check metrics. |
| Dead honeypot | inspection stops the decoy after a successful divert. The request now gets 403 and DIVERT_FALLBACK_BLOCK. |
| Slow audit sink | audit leaves the output pipe unread. Allow records drop first. The reserve accepts a block. Further blocks fill it and increment the block drop metric. |
| Counter pressure | limits supplies 4200 distinct documentation addresses through a trusted loopback ingress. Evictions must appear above the 4096 counter budget. The unit test `bounded_shards_evict_the_least_recent_key` checks eviction order. |
| Replica loss | admin probes the preferred replica before each request and switches to the survivor on failure. limits also checks a global denial after killing its originating replica. The ingress is synthetic. |
| Total outage | shadow switches the client directly to Coraza after the first missed reply and verifies its rule still blocks. |
| Response transformation refused | transform runs a `waf+gateway` listener with the experimental [transformation](config-kdl.md) and a JSON upstream on loopback. A body over `max-bytes`, a body that is not JSON, an encoded body and a body that ends before its length each get 502 without a byte of the upstream body. The audit log names the cause. A route without a transformation answers 200 unchanged meanwhile. A stopped upstream gives 502 or 503, and the transformation works again when it is back. |
| Response cache | cache keeps a public answer and gives it again until its ttl, also after the upstream is gone; past the ttl the client gets the upstream error, not the old answer. An answer with `Set-Cookie`, `Cache-Control: private` or a `Vary` beyond the route is never a hit for another client, and a request with `Authorization` or `Cookie` is a bypass that leaves nothing. With `cache-memory 1` and answers of 600 KB only the newest entry can be a hit, so the older one is evicted and the proxy keeps answering. A reload that takes the cache off the route stops hits at once. |
| Behavior table full | Not a case of `drill.py` yet. The end to end test `a_flood_of_clients_stays_within_the_table_and_fails_no_request` sends 3000 distinct documentation clients through a table of 1024 cells. Every request gets the answer of its route, cells stay within the cap, `arkgate_behavior_evictions_total{cause="capacity"}` rises and `arkgate_behavior_errors_total{cause="refused"}` stays zero. The procedure is below. |

The keys case uses an unknown key ID and a fresh empty JWKS. It expects
401 while cached, 503 with JWKS_STALE after expiry, continued refusal on
an expired replacement, and 401 on refresh. The unit test
`signed_tokens_and_rotation` covers valid signatures.

The cache case measures the memory bound with the hit and miss counters
only: the proxy exports no memory number, so it shows that an evicted entry
is never a hit and that every answer stays complete, not how many bytes
were held.

The admin case kills the publisher, checks both proxies still enforce and
replaces the publication with an unsigned higher sequence. Both must report
a failed reload. Existing process tests `real_listeners_and_file_lifecycle`,
`a_change_in_the_admin_role_reaches_two_proxies_that_outlive_it` and
`a_proxy_without_the_store_fetches_snapshots_over_tls` also cover file
recovery, admin loss and remote distribution respectively.

## Full behavior table

Start a proxy with a policy that has a `behavior` block and the process
file line `behavior-cells 1024`, the smallest table. Send a flood of
distinct clients from documentation addresses, for example `203.0.113.x`
and `203.0.114.x`, through a trusted loopback ingress, each with a failed
login on a route that has a `behavior` node. The operator checks:

- every request gets the answer of the route, here `401`, and none fails
  with a 5xx or a dropped connection,
- `arkgate_behavior_cells{kind="ip"}` stays at or below 1024,
- `arkgate_behavior_evictions_total{cause="capacity",kind="ip"}` grows,
  while the causes `idle` and `pinned` stay at zero for this short run,
- `arkgate_behavior_errors_total{cause="refused"}` stays at zero, and so do
  the causes `panic` and `lock`,
- the other clients that were seen less than eight times leave first, as
  the probation list explains, and the table keeps the clients it saw most
  recently.

The end to end test in `crates/arkgate-cli/tests/behavior.rs` covers the
same steps with 3000 clients. To go back, remove the `behavior` block and
publish, which drops the table and ends every stage at once, or raise
`behavior-cells` in the process file and restart the proxy. The table size
is read at start and a new policy cannot change it. A changed block builds
a new table before the old one is dropped, so allow twice the memory for a
moment.

## Shadow and rollback

Arkgate forwards to the local Coraza proxy with its T2 header rule and
one synthetic rule in place of the CRS corpus. Ten repetitions of four
cases compare the shadow reason with the actual Coraza status. Plain
requests pass both. The deny path with the T2 header matches both.
The deny path alone matches only Arkgate. Only Coraza denies the legacy
path. Any other difference fails the drill.

The outage timer runs from killing Arkgate to the first successful direct
reply observed by the harness. The policy timer starts before fetching
version one from the admin API. An editor proposes that text against
version two and another account approves it. Both replicas must restore
the old rule and drop the newer one. The survivor timer covers the kill
and five successful replies. Each measurement counts completed background
attempts during the interval. A missing reply or a non-200 counts as lost.
Detection and polling time are included. No production DNS, load balancer
or human approval delay is simulated.
