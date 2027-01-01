# Numbers of two CI runs from December 2026

The inventory of the CRS fixtures and the bounded benchmark ran on GitHub
Actions in December 2026. The pages of those runs no longer exist, so this
file holds their numbers, copied from the artifacts of the runs. Every
number in the tables below was compared with the file that its section
names.

**Read this first.** Nothing was measured again since. This file is a copy,
not a new measurement, and it adds no result of its own. The commits of
both runs are older than the first public version and are not in this
repository.

## Run 49635957104, CRS inventory

| Item | Value |
| --- | --- |
| Workflow | CRS inventory |
| Started | 2026-12-15 20:09:15 UTC |
| Trigger | Started by hand on `main` |
| Result | Success |
| Artifact | `crs-coverage`: `summary.md`, `import.json`, `cases.json`, `pending.json`, `differential.json`, `replay.json`, `replay-requests.json`, `empty-files.json`, `revision.txt` |
| CRS | 4.25.2 at `b9818c3718bc75b99403aed6c4b23773004c5412`, from `revision.txt` |
| Reference | Coraza. The artifact does not name its version. `tools/coraza-diff/go.mod` pinned 3.8.1 at the commit of the run |
| SHA-256 of `summary.md` | `7cf979a399140f192f83d08b7004467e5293041c2860a891d25e1b724013ba15` |
| SHA-256 of `import.json` | `c9b449d1d6176bb7e22e78bccce5afd942298c497378aafe6521ca4ca47ccc65` |

The job imported the rules with `--xml-attributes`, evaluated the official
fixtures offline, compared every message with Coraza, and replayed the
requests and responses through a listener on loopback.

| Figure | In `summary.md` |
| --- | --- |
| 2749 of 2813 PL1 request cases passed (97.72 percent), 0 failed, 64 skipped | `PL1 request cases passed: 2749/2813 (97.72%).` and `PL1 request cases failed: 0. Skipped: 64.` |
| 72 of 77 PL1 response cases passed, 0 failed, 5 skipped | `PL1 response cases passed: 72/77. Failed: 0.` The 5 skipped cases are in `cases.json`, all of rule 953100 with the reason `requires a backend other than the reflector` |
| 2821 messages compared with Coraza, 2821 with the same matched rules, no accepted difference | `Messages compared: 2821. Same: 2821. Accepted differences: 0. Different: 0. Not compared: 5.` |
| 2702 requests passed through a listener, 0 failed, 47 answered by the strict HTTP validation before the rules, 5 not fully inspected | Row `request`: passed 2702, failed 0, rejected before the rules 47, not fully inspected 5 |
| 72 responses passed through a listener, 0 failed | Row `response`: passed 72, failed 0, rejected before the rules 0, not fully inspected 0 |

A count of `cases.json` and `replay.json` gives the same numbers.

`summary.md` also has the line `Gate incomplete. No verified rule claims or
differential results.` above its tables, and lists 78 unclassified cases of
4987 in total.

## Run 49798523557, Benchmark

| Item | Value |
| --- | --- |
| Workflow | Benchmark |
| Started | 2026-12-16 12:38:42 UTC |
| Trigger | A change to the behavior under overload, before it was merged |
| Result | Success |
| Artifact | `benchmark`: `report.md` and 89 files under `raw/`, copied unchanged to [benchmark-49798523557](2026-12-26-evidence-from-github/benchmark-49798523557/report.md) |
| Machine | `Linux-7.0.0-1021-aws-x86_64-with-glibc2.43`, 4 logical CPUs, 15700 MiB memory |
| Tools | rustc 1.100.1, go 1.26.12 |
| Reference | Coraza 3.8.1 behind the Go standard reverse proxy, with the full rule set at paranoia level 1 |
| Arkgate | The 205 imported rules of CRS at the pinned revision |
| Load | Open loop, constant arrival rate, 15 s per rate |
| SHA-256 of `report.md` | `caf210fc290c1e3f710284e86985b9dd6c7173f56eaba3c8f615d290f7133c9c` |

The job ran `scripts/bench.py` with the upstream, the load generator,
Arkgate and the Coraza reverse proxy on the same machine.

| Figure | In `report.md` |
| --- | --- |
| A shared runner with 4 logical CPUs | `4 logical CPUs` |
| Without rules, the upstream alone, Arkgate and the Coraza reverse proxy held 8000 requests per second, the top of the ladder | Highest rate that held: `direct` 8000, `arkgate-t0` 8000, `coraza-t0` 8000. The ladder is 200, 500, 1000, 2000, 4000, 8000 |
| With the imported rules Arkgate held 8000 with repeated bodies and 4000 with new values | `arkgate-t1` 8000, `arkgate-t2` 8000, `arkgate-t1-novel` 4000 |
| At 1000 per second p99 was 2.4 ms and 8.2 ms | `arkgate-t1` at 1000: p99 2.37 ms. `arkgate-t1-novel` at 1000: p99 8.21 ms |
| The Coraza reverse proxy with the full rule set did not hold the first step of 200 | `coraza-t1` 0, `coraza-t2` 0, `coraza-t1-novel` 0. Zero means that the first step failed |
| No attack request reached the upstream through Arkgate at any rate | Attack requests seen by the upstream: 0 for `arkgate-t1`, `arkgate-t2` and `arkgate-t1-novel` |
| About 110 MiB of resident memory at 300 requests per second | `arkgate-t1` at 300: peak RSS 110 MiB |
| 266 MiB over a 90 second sample at 4000 per second, flat from start to end | Stability sample, 90 s at 4000 per second: 266 MiB at the start and 266 MiB at the end |
| At 16000 requests per second with new values and 1000 connections, 45924 answered in 10 seconds and none that was sent was lost. The median took 212 ms | 45924 answered, 0 sent without an answer in 2 s, 114076 never sent by the load generator, p50 from sending to the answer 212.4 ms. Answers by status: 45904 with 200 and 20 with 503 |
| When the clients queue requests until they time out, 19537 were answered | 19537 answered, 68806 sent without an answer in 2 s, 71657 never sent by the load generator |

`report.md` does not print the number of connections of the overload step.
The raw file `raw/arkgate-t1-overload.json` has `peak_in_flight` 1000.

The same report has these lines too: the 20
refusals of the first overload step had a p99 of 170.5 ms in
`raw/arkgate-t1-overload.json`, and recovery right after at 100 per second
had a p99 of 3.01 ms with no request without an answer.

