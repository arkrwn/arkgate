# HTTP/1.1 and HTTP/2 bounded benchmark

Paired T0 requests against identical Arkgate listeners on one shared machine.
Order alternates at each rate. This is a short synthetic run, not a sizing
estimate, a soak test, or evidence that one protocol is faster in production.

## Environment

- Machine: Linux-6.1.190+-x86_64-with-glibc2.36, 4 logical CPUs, 3930 MiB memory
- Commit: d10ff7c29aab59e0e298db867934ab8eeab4c070
- Sandbox: E2B `arkgate-opencode-h2-d10ff7c-setup`, deleted after collection with zero remaining
- rustc 1.95.0 (59807616e 2026-04-14), go version go1.24.0 linux/amd64
- Load: 4 s per rate, rates [200, 500], open loop, loopback TLS only
- Mix: the existing T0 mix, 70% GET, 20% POST 1 KiB, 8% POST 16 KiB, 2% POST 60 KiB JSON
- Every answer is checked with Go's resp.Proto. Raw JSON is in [`benchmark-http2-d10ff7c`](benchmark-http2-d10ff7c).

| Protocol | Rate | Answered | No answer | Achieved RPS | p50 ms | p95 ms | p99 ms | Peak RSS MiB | CPU s |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| http1 | 200 | 800 | 0 | 200.22 | 0.83 | 1.30 | 1.37 | 22 | 0.0 |
| http2 | 200 | 800 | 0 | 200.20 | 0.89 | 1.35 | 1.43 | 22 | 0.0 |
| http2 | 500 | 2000 | 0 | 500.18 | 0.86 | 1.34 | 1.42 | 22 | 0.0 |
| http1 | 500 | 2000 | 0 | 500.14 | 0.78 | 1.26 | 1.33 | 22 | 0.0 |

## Limits of this report

- The column "CPU s" is not a measurement. It comes from `ps`, which counts
  whole seconds, and each run here is four seconds at a low rate, so it reads
  zero in every row
- Each row is one run of four seconds at 200 or 500 requests per second. That
  shows that both protocols answer, and it is too short to compare them
- The runs were made at the commit named above. The limit on the client
  preface, the checks on the write path and the rule for GOAWAY came after it
  and are not measured here
