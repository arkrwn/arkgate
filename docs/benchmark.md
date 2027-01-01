# Bounded benchmark

[`scripts/bench.py`](../scripts/bench.py) is the bounded benchmark. The
pipeline of the project runs it as an optional job on one runner with four
CPUs. It prints the report in the job log and keeps a `benchmark` artifact with the
report and the raw result of every load run.

The benchmark and the soak test last ran on GitHub Actions in December
2026, and nothing was measured again since. The
[evidence report](reports/2026-12-26-evidence-from-github.md) holds the
numbers of the benchmark from that time.

Everything runs on loopback: a constant upstream, an open loop load
generator, Arkgate, and Coraza 3.8.1 behind the Go standard reverse proxy
as the reference. The tools are in [`tools/bench`](../tools/bench/main.go)
and [`tools/coraza-diff/proxy`](../tools/coraza-diff/proxy/main.go).

## What it measures

| Part | Meaning |
| --- | --- |
| Tiers | T0 has no rules. T1 has the CRS rules. T2 adds one custom rule, and for Arkgate one rate limit that never triggers |
| Latency at fixed rates | The same arrival rates against the upstream directly, Arkgate and Coraza, with latency measured from the scheduled send time |
| Highest rate that held | The highest step on a fixed ladder with every request answered and p99 under 50 ms |
| Non-forwarding | The upstream counts the attack requests it receives. The count for Arkgate must be zero, or the job fails |
| Overload and recovery | Four times the highest rate that held with new values, sent with new values over at most 1000 connections, then a low rate right after. The step runs twice. First a request that finds every connection in use is not sent, so the result shows the target alone. Then requests wait for a connection inside the load generator until they time out, as a client with a connection pool does. The report separates requests that were never sent from those that got no answer, and gives the time from sending to the answer |
| Novel values | The CRS tier again, with JSON values and a query value that no earlier request carried. The other rows repeat the same bodies, which is the best case for the clean value cache |
| Stability sample | Ninety seconds at a fixed rate with memory and descriptor counts at both ends |
| Idle connections | Resident memory per open connection that sends nothing |
| Replicas | One, two and four replicas on the same machine |

## How to read it

- The run is short and the runner is shared. Load generator, upstream and
  both proxies compete for the same cores. Results vary between runs.
- The request mix is an assumption until production proportions are known.
- At T1 and T2 Arkgate runs the imported subset. Coraza runs the full rule
  set at paranoia level 1, which is more work. The two rows are not a
  like for like comparison of engines.
- Replicas on one machine show whether adding replicas hurts. They do not
  show how a cluster scales.
- The report is not a sizing estimate, not a soak test, and no basis for
  a claim that one engine is faster than the other.

To repeat it, start the job, or build the three binaries as the job does
and run `python3 scripts/bench.py <CRS checkout>`.

## Next to other programs

[`scripts/compare.py`](../scripts/compare.py) measures Arkgate next to
NGINX, the smallest Pingora proxy, KrakenD, the reverse proxy of the Go
standard library, and with the Core Rule Set next to Coraza and ModSecurity,
on one machine with the program, the upstream and the load generator on
CPUs of their own. The pipeline of the project runs a short form of it, and
[`tools/compare`](../tools/compare/README.md) installs what it needs on a
machine that is made for the run.

The [report of 2026-12-31](reports/2026-12-31-comparison.md) has the first
full run, the raw data and what the numbers do not say. The rule engines do
not load the same rules there either.

## HTTP/2 comparison

The [bounded HTTP/1.1 and HTTP/2 report](benchmark-http2-f2a9e04.md) compares
identical T0 listeners in an external sandbox. Its
[raw JSON](benchmark-http2-f2a9e04/) records the negotiated protocol of every
answer. The short shared-machine run is not a sizing estimate or a claim that
one protocol is faster in production.

## Response cache

The [response cache A/B report](reports/2026-12-20-cache-ab.md) compares a
policy without a cache block on the commit before the cache and on `main`,
in an external sandbox. The median p50 is 0.014 ms higher on `main`, outside
the spread between rounds, and the difference of the median p99 is inside
it. The short shared-machine run is not a sizing estimate.

## Soak test

The soak test, [soak.py](../scripts/soak.py), keeps a proxy under load. On
GitHub Actions it ran on five machines at once, ten minutes each at 1000
requests per second unless told otherwise. Every request has new values, some
must be blocked, and the policy changes every five seconds. A run fails when
a request gets no answer or the wrong one, when a policy does not become
active, when memory still grows in the last quarter, or when descriptors stay
open after the load.

The state of the proxy grows with requests, connections and policies. The
test packs those into minutes in place of waiting for hours. It does not show
what only a long time brings, such as the rotation of keys and certificates.

In the pipeline of the project it is an optional job: one machine, four minutes at 1000 requests per second unless the variables
`SOAK_MINUTES`, `SOAK_RATE` and `SOAK_MACHINE` say otherwise. On a system without `/proc` the descriptors
are not counted.

The [report](soak.md) has the runs before the first release. Five of
six machines passed at 1000 requests per second, and one refused 6 of 600000
requests.
