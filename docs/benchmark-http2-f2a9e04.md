# HTTP/1.1 and HTTP/2 bounded benchmark

Paired T0 requests against identical Arkgate listeners on one shared machine.
Order alternates at each rate. This is a short synthetic run, not a sizing
estimate, a soak test, or evidence that one protocol is faster in production.

## Environment

- Machine: Linux-6.1.190+-x86_64-with-glibc2.36, 4 logical CPUs, 3930 MiB memory
- Commit: f2a9e040051059f300d7d2ee0c33818159bbeebd
- Sandbox: E2B `arkgate-opencode-h2-f2a9e04`, deleted after collection with zero remaining
- rustc 1.95.0 (59807616e 2026-04-14), go version go1.24.0 linux/amd64
- Load: 4 s per rate, rates [200, 500], open loop, loopback TLS only
- Mix: the existing T0 mix, 70% GET, 20% POST 1 KiB, 8% POST 16 KiB, 2% POST 60 KiB JSON
- Every answer is checked with Go's resp.Proto. Raw JSON is in [`benchmark-http2-f2a9e04`](benchmark-http2-f2a9e04).

| Protocol | Rate | Answered | No answer | Achieved RPS | p50 ms | p95 ms | p99 ms | Peak RSS MiB | CPU s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| http1 | 200 | 800 | 0 | 200.19 | 0.82 | 1.29 | 1.36 | 22 | 0.0 |
| http2 | 200 | 800 | 0 | 200.21 | 0.92 | 1.38 | 1.44 | 22 | 0.0 |
| http2 | 500 | 2000 | 0 | 500.08 | 0.87 | 1.36 | 1.44 | 23 | 0.0 |
| http1 | 500 | 2000 | 0 | 500.15 | 0.79 | 1.28 | 1.34 | 22 | 0.0 |

## Limits of this report

- The column "CPU s" is not a measurement. It comes from `ps`, which counts
  whole seconds, and each run here is four seconds at a low rate, so it reads
  zero in every row
- Each row is one run of four seconds at 200 or 500 requests per second. That
  shows that both protocols answer, and it is too short to compare them
- The runs were made at the commit named above. The limit on the client
  preface, the checks on the write path and the rule for GOAWAY came after it
  and are not measured here
