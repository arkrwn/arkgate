# Bounded benchmark

A short run on one shared machine. Load generator, upstream, Arkgate and the Coraza
reverse proxy share the same cores, so they compete for CPU. The numbers are not a
sizing estimate, not a soak test, and say nothing about a production configuration.

## Environment

- Machine: Linux-7.0.0-1021-aws-x86_64-with-glibc2.43, 4 logical CPUs, 15700 MiB memory
- Commit: 8a904230db93ce022315fe9106d76fd779107972
- rustc 1.100.1 (20ddd0171 2026-11-25), go version go1.26.12 linux/amd64
- Reference: Coraza 3.8.1 behind the Go standard reverse proxy
- Rule set: CRS at the pinned revision. Arkgate runs the 205 imported rules.
  Coraza runs the full rule set at paranoia level 1, which is more work
- Load: open loop, constant arrival rate, 15 s per rate, latency from the scheduled send time
- Mix (an assumption): 70% GET, 20% POST 1 KiB, 8% POST 16 KiB, 2% POST 60 KiB JSON.
  Tiers T1 and T2 add 5% requests from the public CRS fixtures that must be blocked
- Rows marked novel give every request JSON values and a query value that were never sent
  before. Field names repeat. The other rows send the same bodies again and again, which
  is the best case for anything the target remembers between requests
- T0 has no rules. T1 has the CRS rules. T2 adds one custom rule, and for Arkgate one rate limit
  that never triggers. Coraza has no equivalent rate limit

## Latency at fixed rates

| Target | Rate | Answered | No answer | p50 ms | p95 ms | p99 ms | Peak RSS MiB | CPU s | Attacks blocked | Attacks without a 403 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| direct | 100 | 1500 | 0 | 0.77 | 1.22 | 1.31 | 12 | 0.0 | 0 | 0 |
| direct | 300 | 4500 | 0 | 0.70 | 1.19 | 1.34 | 14 | 0.0 | 0 | 0 |
| direct | 1000 | 15000 | 0 | 0.58 | 1.11 | 1.18 | 14 | 1.0 | 0 | 0 |
| arkgate-t0 | 100 | 1500 | 0 | 0.93 | 1.37 | 1.51 | 22 | 0.0 | 0 | 0 |
| arkgate-t0 | 300 | 4500 | 0 | 0.84 | 1.30 | 1.43 | 22 | 1.0 | 0 | 0 |
| arkgate-t0 | 1000 | 15000 | 0 | 0.69 | 1.23 | 1.28 | 23 | 1.0 | 0 | 0 |
| coraza-t0 | 100 | 1500 | 0 | 0.91 | 1.38 | 1.47 | 20 | 0.0 | 0 | 0 |
| coraza-t0 | 300 | 4500 | 0 | 0.86 | 1.28 | 1.39 | 20 | 1.0 | 0 | 0 |
| coraza-t0 | 1000 | 15000 | 0 | 0.69 | 1.20 | 1.28 | 20 | 2.0 | 0 | 0 |
| arkgate-t1 | 100 | 1500 | 0 | 1.15 | 1.80 | 2.83 | 110 | 1.0 | 71 | 0 |
| arkgate-t1 | 300 | 4500 | 0 | 1.02 | 1.66 | 2.42 | 110 | 2.0 | 214 | 0 |
| arkgate-t1 | 1000 | 15000 | 0 | 0.90 | 1.65 | 2.37 | 114 | 5.0 | 714 | 0 |
| coraza-t1 | 100 | 1500 | 0 | 37.03 | 494.84 | 917.23 | 1578 | 56.0 | 71 | 0 |
| coraza-t1 | 300 | 1257 | 3243 | 1005.04 | 1890.07 | 1974.28 | 6013 | 65.0 | 130 | 84 |
| coraza-t1 | 1000 | 21 | 14979 | 1569.51 | 1998.95 | 1998.95 | 11435 | 65.0 | 16 | 698 |
| arkgate-t2 | 100 | 1500 | 0 | 1.15 | 1.79 | 2.71 | 109 | 1.0 | 71 | 0 |
| arkgate-t2 | 300 | 4500 | 0 | 1.04 | 1.63 | 2.42 | 110 | 2.0 | 214 | 0 |
| arkgate-t2 | 1000 | 15000 | 0 | 0.91 | 1.64 | 2.39 | 113 | 5.0 | 714 | 0 |
| coraza-t2 | 100 | 1486 | 14 | 136.55 | 1404.70 | 1839.48 | 2600 | 60.0 | 71 | 0 |
| coraza-t2 | 300 | 1202 | 3298 | 898.62 | 1768.76 | 1939.40 | 6331 | 65.0 | 124 | 90 |
| coraza-t2 | 1000 | 10 | 14990 | 713.87 | 869.75 | 869.75 | 11615 | 65.0 | 10 | 704 |
| arkgate-t1-novel | 100 | 1500 | 0 | 1.21 | 3.34 | 8.60 | 115 | 1.0 | 71 | 0 |
| arkgate-t1-novel | 300 | 4500 | 0 | 1.10 | 3.22 | 8.27 | 121 | 3.0 | 214 | 0 |
| arkgate-t1-novel | 1000 | 15000 | 0 | 0.96 | 3.19 | 8.21 | 126 | 10.0 | 714 | 0 |
| coraza-t1-novel | 100 | 1500 | 0 | 15.00 | 303.02 | 488.03 | 978 | 50.0 | 71 | 0 |
| coraza-t1-novel | 300 | 1446 | 3054 | 1013.34 | 1859.60 | 1968.44 | 5248 | 66.0 | 153 | 61 |
| coraza-t1-novel | 1000 | 25 | 14975 | 1329.10 | 1768.08 | 1840.36 | 10302 | 64.0 | 25 | 689 |

## Highest rate that held

The highest rate on the ladder [200, 500, 1000, 2000, 4000, 8000] with every request answered 200 and p99 under 50 ms. Zero means the first step already failed.

| Target | Requests per second |
| --- | --- |
| direct | 8000 |
| arkgate-t0 | 8000 |
| coraza-t0 | 8000 |
| arkgate-t1 | 8000 |
| coraza-t1 | 0 |
| arkgate-t2 | 8000 |
| coraza-t2 | 0 |
| arkgate-t1-novel | 4000 |
| coraza-t1-novel | 0 |

## Blocked requests never reached the upstream

Attack requests counted by the upstream itself. Each number must be zero.

| Target | Attack requests seen by the upstream |
| --- | --- |
| arkgate-t1 | 0 |
| coraza-t1 | 0 |
| arkgate-t2 | 0 |
| coraza-t2 | 0 |
| arkgate-t1-novel | 0 |
| coraza-t1-novel | 0 |

## Arkgate with the imported rules, one replica

- Overload with new values at 16000 requests per second for 10 s, clients that give up when every connection is in use: 45924 answered, 0 sent without an answer in 2 s, 114076 never sent by the load generator. Time from sending to the answer: p50 212.4 ms, p99 410.5 ms. Answers by status: {'200': 45904, '503': 20}
- Overload with new values at 16000 requests per second for 10 s, clients that wait for a connection for up to 2 s: 19537 answered, 68806 sent without an answer in 2 s, 71657 never sent by the load generator. Time from sending to the answer: p50 174.6 ms, p99 434.1 ms. Answers by status: {'200': 19525, '503': 12}
- Recovery right after, at 100 per second: p99 3.01 ms, 0 without an answer
- Stability sample, 90 s at 4000 per second: p99 2.44 ms, resident memory 266 MiB at the start and 266 MiB at the end, open descriptors 143 and 138, peak requests in flight 20
- Idle connections: 1000 of 1000 opened, about 0.54 KiB resident memory each
- Idle connections: 5000 of 5000 opened, about 22.3 KiB resident memory each

## Replicas on the same machine

Replicas share the cores with each other and with the load generator, so this shows
whether adding replicas hurts, not how a cluster scales.

| Replicas | Highest rate that held |
| --- | --- |
| 1 | 8000 |
| 2 | 8000 |
| 4 | 8000 |
