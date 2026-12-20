# Response cache follow-up: which commit, and where a cache hit spends its time

Two questions were left by the response cache A/B report of 2026-12-20 (`2026-12-20-cache-ab.md`).

1. Which commit added the 0.014 ms at p50 on a policy without a cache block?
2. Why did a route that answers from the cache show a higher p50 than the same route without a cache?

Answers:

1. Not the cache commit. Between `bddd7e8` and `e561ab7` the ranges overlap in every value and the median of `e561ab7` is the lower one. The only adjacent pair with ranges that do not overlap is `e561ab7` to `c6a16b3` (the trace ID), by 0.034 ms at the p50 of the time after the request was written. At the p50 of the whole latency the ranges of that pair overlap by 0.006 ms.
2. The proxy answers a hit faster than it forwards. The higher p50 comes from the time before the request is written, which is spent inside the load generator. It appears only when no core is idle. Its cause inside the load generator was not found.

## Setup

| Item | Value |
| --- | --- |
| Sandbox | E2B `arkgate-claude-bisect`, id `i907n9vxnbmuh92r8fgbp`, template `arkgate-claude-8-8`, deleted after collection with zero remaining |
| Machine | 8 vCPU (Intel Xeon), 7955 MiB, Linux 6.1.190+ x86_64, Debian 12, no cpuidle driver, clock source kvm-clock |
| Toolchain | rustc 1.100.1 (20ddd0171 2026-11-25), go1.24.0 linux/amd64, perf 6.1.195 |
| A | `bddd7e8`, before the cache |
| A1 | `e561ab7` (#291), the cache in the request path. It is also the parent of `c6a16b3`, so there is no separate T0 |
| T1 | `c6a16b3` (#293), a trace ID on every request |
| M | `48432ca`, `origin/main` when the run started |
| Policy, listener, CRS, upstream, load | As in the A/B report: no `cache-response` block, `waf+gateway`, coreruleset 4.25.2 at `b9818c3`, 2000 requests per second, 60 s measured after a discarded 10 s warm-up, 1000 connections, `--novel` |

Everything ran on loopback. The load generator, the upstream and the proxy share the 8 vCPU. Seven rounds ran, and the order of the four builds moved by one place per round. There is no commit between A1 and T1, so nothing was left to bisect there.

## Part 1: four builds, no cache block

Each cell is p50 / p50 after the write / p99, in milliseconds. "After the write" is the time from the moment the load generator had written the request to the answer. The rest of the latency is spent inside the load generator before the write.

| Round | Order | A | A1 | T1 | M |
| --- | --- | --- | --- | --- | --- |
| 1 | A A1 T1 M | 0.839 / 0.542 / 7.934 | 0.830 / 0.539 / 7.890 | 0.858 / 0.558 / 7.927 | 0.859 / 0.560 / 7.918 |
| 2 | A1 T1 M A | 0.842 / 0.548 / 7.854 | 0.829 / 0.537 / 7.878 | 0.892 / 0.580 / 7.887 | 0.855 / 0.558 / 7.878 |
| 3 | T1 M A A1 | 0.830 / 0.533 / 7.822 | 0.835 / 0.544 / 7.827 | 0.841 / 0.553 / 7.857 | 0.858 / 0.560 / 7.838 |
| 4 | M A A1 T1 | 0.861 / 0.557 / 7.866 | 0.834 / 0.540 / 7.838 | 0.856 / 0.559 / 7.862 | 0.879 / 0.575 / 7.839 |
| 5 | A A1 T1 M | 0.857 / 0.558 / 7.878 | 0.836 / 0.542 / 7.822 | 0.880 / 0.576 / 7.891 | 0.874 / 0.568 / 7.863 |
| 6 | A1 T1 M A | 0.856 / 0.559 / 7.894 | 0.843 / 0.546 / 7.886 | 0.895 / 0.580 / 7.878 | 0.922 / 0.597 / 7.869 |
| 7 | T1 M A A1 | 0.858 / 0.558 / 7.907 | 0.847 / 0.549 / 7.868 | 0.893 / 0.579 / 7.853 | 0.852 / 0.556 / 7.830 |

Every run answered 120000 requests with HTTP 200 at 2000.0 requests per second, with none unanswered and none not sent.

| Build | p50 median (min to max) | p50 after the write, median (min to max) | p99 median (min to max) |
| --- | --- | --- | --- |
| A | 0.856 (0.830 to 0.861) | 0.557 (0.533 to 0.559) | 7.878 (7.822 to 7.934) |
| A1 | 0.835 (0.829 to 0.847) | 0.542 (0.537 to 0.549) | 7.868 (7.822 to 7.890) |
| T1 | 0.880 (0.841 to 0.895) | 0.576 (0.553 to 0.580) | 7.878 (7.853 to 7.927) |
| M | 0.859 (0.852 to 0.922) | 0.560 (0.556 to 0.597) | 7.863 (7.830 to 7.918) |

| Pair | p50 | p50 after the write | p99 |
| --- | --- | --- | --- |
| A to A1 | Overlap, median -0.021 | Overlap, median -0.015 | Overlap |
| A1 to T1 | Overlap by 0.006, median +0.045 | **No overlap**, median +0.034 | Overlap |
| T1 to M | Overlap, median -0.021 | Overlap, median -0.016 | Overlap |
| A to M | Overlap, median +0.003 | Overlap, median +0.003 | Overlap |

What this shows and what it does not:

- The cache commit (A to A1) shows no step. A1 is the build with the lowest median and the smallest spread.
- The largest step between neighbours is A1 to T1. Only at the p50 after the write are the two ranges apart.
- M is not above A in this session: the medians differ by 0.003 ms and the ranges overlap. The A/B report found A and `b87631e` apart by 0.014 ms with ranges of 0.008 ms and 0.006 ms. Here the ranges are 0.031 ms for A and 0.070 ms for M, so this session could not have shown a step of that size.
- A is uneven: rounds 1 to 3 gave 0.830 to 0.842 and rounds 4 to 7 gave 0.856 to 0.861. The cause is not known. With it, A lies above A1, which no change in the code explains.
- The step is therefore not found with certainty. The data point at `c6a16b3` and away from `e561ab7`.

## Part 2: the hit path

All runs in this part use build M and the load without `--novel`, so every GET has the same address. Variant MC has the `cache-response` block of the A/B report on the route.

### Latency split by where it is spent

Thirty seconds measured, after a 10 s warm-up, alternating order. "Busy" means that one loop per vCPU ran in the scheduling class `SCHED_IDLE`, so that no core goes idle.

| Cores | Variant | Rounds | p50 | p50 before the write | p50 after the write | p99 |
| --- | --- | ---: | --- | --- | --- | --- |
| Idle | M | 2 | 0.704, 0.714 | 0.215, 0.230 | 0.471, 0.471 | 1.963, 1.980 |
| Idle | MC | 2 | 0.683, 0.701 | 0.197, 0.194 | 0.414, 0.391 | 2.074, 1.928 |
| Busy | M | 3 | 0.649, 0.641, 0.641 | 0.156, 0.152, 0.152 | 0.442, 0.444, 0.446 | 1.988, 1.994, 2.021 |
| Busy | MC | 3 | 0.792, 0.781, 0.791 | 0.307, 0.296, 0.286 | 0.354, 0.357, 0.364 | 2.121, 2.102, 2.105 |

In every MC run the upstream received 18000 of 60000 requests.

- After the write the route with the cache is faster in both conditions, by 0.057 to 0.080 ms idle and by about 0.087 ms busy.
- With busy cores the p50 of the whole latency is 0.14 ms higher with the cache, and the time before the write is about twice as long (0.29 to 0.31 ms against 0.15 ms). These are the numbers of the A/B report (0.778 against 0.652), which that sandbox gave without any added load.
- With idle cores the p50 with the cache is the lower one.

The same split in the raw results of the A/B report gives 0.215 ms before the write with the cache against 0.170 ms without, and 0.380 ms after the write against 0.461 ms.

### One connection, the same GET 20000 times

A Python client on one keep-alive connection, with the headers of the load generator. The first 2000 requests are discarded. No connection was closed in any run.

| Cores | Variant | p50 | p90 | p99 |
| --- | --- | ---: | ---: | ---: |
| Idle | M | 405 | 476 | 636 |
| Idle | MC | 329 | 392 | 490 |
| Busy | M | 351, 358 | 395, 407 | 465, 475 |
| Busy | MC | 283, 265 | 325, 293 | 357, 335 |

Microseconds. A hit is answered 0.07 to 0.09 ms sooner than a forwarded GET in both conditions.

### Profile and metrics of the proxy

`perf record -e cpu-clock -F 1999 -g -p <proxy>` for 30 s under the load, two runs per variant. The binary has no frame pointers, so the call graphs are incomplete and the listing by own time is the reliable one. The first 60 symbols of each run are in [`perf`](2026-12-20-cache-bisect/perf).

| Run | Samples | Proxy binary | Kernel | libc | Request time, mean | Engine time, mean |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| MC 1 | 54053 | 52.80% | 25.02% | 21.76% | 0.383 ms | 0.216 ms |
| M 1 | 58014 | 52.20% | 27.52% | 19.76% | 0.454 ms | 0.213 ms |
| MC 2 | 53952 | 52.55% | 24.96% | 22.01% | 0.410 ms | 0.232 ms |
| M 2 | 59807 | 52.31% | 27.24% | 19.98% | 0.484 ms | 0.233 ms |

The two means come from `arkgate_request_seconds` and `arkgate_engine_seconds` and cover the warm-up too. With perf attached the load generator measured a p50 of 0.692 and 0.678 ms for MC and 0.777 and 0.795 ms for M.

- The proxy used 7 to 10 percent less processor time with the cache (fewer samples in the same 30 s).
- Both profiles have the same head: `arkgate_engine::crs::chain` (10 to 11 percent), `_raw_spin_unlock_irqrestore` and `finish_task_switch` (9 to 10 percent each, the cost of waking threads), `malloc` (4 percent), then hashing and regular expressions of the CRS.
- No function of the cache, of the trace ID or of the random source is among the first 60 symbols by own time, or among the first 70 with their callees, in any run.
- Futex calls take about 14 percent with their callees. Every request, a hit too, is handed to a worker thread for the CRS and back.

### Reading of the code

At `48432ca`. Nothing here was changed or measured on its own.

On a hit:

- `crates/arkgate-proxy/src/service.rs:583` to `611`: a hit runs the whole inspection first, as the design says. The mean engine time of 0.22 ms is the larger part of the 0.38 to 0.41 ms that a request takes. A cache hit cannot be faster than that.
- `crates/arkgate-proxy/src/pool.rs:60` to `77`: the inspection goes to a worker thread through a `sync_channel` and comes back through a `oneshot`. That is two thread wake-ups per request, and it is what the kernel part of the profile shows.
- `crates/arkgate-proxy/src/cache.rs:443` to `455`: `Store::get` takes one `Mutex` for the whole store and moves the entry in the LRU list, so hits on all threads wait for one lock. At 2000 requests per second it does not show in the profile. It is the first place to look at a higher rate.
- `crates/arkgate-proxy/src/service.rs:496` to `515`: `hit` builds the head again for each answer, with a clone of every stored name and value and two `to_string` calls, and writes head and body as two writes (`513`, `514`).
- `crates/arkgate-proxy/src/cache.rs:31` to `79` and `127` to `148`: `bypass` compares every request header with up to 33 fixed names and the `vary` list, and `key` builds a new `Vec`. `service.rs:668` formats a `String` for every bypassed request.

On every request, with or without a cache block:

- `crates/arkgate-proxy/src/service.rs:583` and `crates/arkgate-proxy/src/trace.rs:64` to `78`: `trace::begin` collects header names into a `Vec`, reads 8 bytes from the OpenSSL random source (`trace.rs:43`), formats the ID with eight `format!` calls (`trace.rs:35`) and inserts a request header.
- `crates/arkgate-proxy/src/service.rs:758` and `crates/arkgate-proxy/src/trace.rs:125` to `137`: `trace::stamp` collects the names of the response headers into a `Vec` and inserts one header. The answer to the client and the request to the upstream are each one header longer, and the audit record has one more field.
- `crates/arkgate-proxy/src/service.rs:594` and `crates/arkgate-proxy/src/trace.rs:103`: `trace::context`, added after T1 by #311.
- `crates/arkgate-proxy/src/service.rs:656` to `659`: the only thing the cache adds on a route without a cache block is one test of an `Option`. This agrees with A to A1 showing no step.
- `crates/arkgate-proxy/src/service.rs:623` to `627` and `639` to `647`: the route is found by comparing IDs in a loop, and the transformation and the CRS settings of the route are cloned. Both are older than A.

## Limits

- The spread of this session is several times that of the A/B report, on the same template: 0.031 ms for A and 0.070 ms for M, against 0.008 ms and 0.006 ms. A step of 0.014 ms cannot be seen in it.
- A was uneven between its rounds, and the cause is not known.
- The commits between T1 and M were not built one by one. M is `48432ca`, and `main` has moved since.
- Why the load generator needs longer before the write when the proxy answers from the cache was not found. The tool reports no reuse of connections for answers other than 503, so a difference in connection reuse could be neither shown nor excluded.
- The profile was taken with idle cores. With perf attached the route with the cache had the lower p50, so the profile does not show the condition in which its p50 is higher.
- The idle and busy comparison has two and three rounds of 30 s. It is a hint, not a result.
- No profile with frame pointers or debug information, no profile of the load generator, no higher rate, no HTTP/2, no TLS.
- Short runs on a shared sandbox, one machine, loopback only, an assumed request mix, and an upstream that answers in well under a millisecond.

## Reproduce

The raw result of every run is in [`2026-12-20-cache-bisect`](2026-12-20-cache-bisect): `novel-<build>-<round>.json` for part 1, `repeat-idle-*` and `repeat-busy-*` for the latency split, and [`perf`](2026-12-20-cache-bisect/perf) for the profiles, the metrics and the one connection runs. The scripts are next to them.

```bash
./setup.sh && ./build.sh
./perf.sh                          # profiles, metrics, one connection with idle cores
./run.sh p1 7 "a a1 t1 m" 1        # part 1
./extra.sh                         # latency split with idle and with busy cores
bash probe2.sh                     # one connection with busy cores
```
