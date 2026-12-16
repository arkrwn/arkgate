# Soak test, 2026-12-16

One proxy with the imported CRS rules on a virtual machine with 4 dedicated
CPUs (AMD Ryzen 7 3800X or Intel Xeon E-2386G), shared with the load generator
and the upstream. The traffic is synthetic, with new values in every request.
[soak.py](../scripts/soak.py) runs it.

## Ten minutes at 1000 requests per second, six machines

Build of commit 2efc951. 600000 requests and a new policy about every six
seconds on each machine.

| Machine | Result | Memory by quarter, MiB | p99 of the slowest part | Harmless requests refused | Descriptors before and after |
| --- | --- | --- | --- | --- | --- |
| 1 | Passed | 294, 319, 322, 312 | 8 ms | 0 | 19, 19 |
| 2 | Passed | 307, 311, 298, 302 | 18 ms | 0 | 19, 19 |
| 3 | Passed | 318, 336, 338, 339 | 9 ms | 0 | 19, 19 |
| 4 | Passed | 291, 314, 318, 319 | 17 ms | 0 | 19, 19 |
| 5 | **Failed** | 287, 289, 296, 321 | 143 ms | 6 | 19, 19 |
| 6 | Passed | 285, 315, 317, 312 | 46 ms | 0 | 19, 19 |

Every request got an answer, all 171408 attacks got 403 and none reached the
upstream, and every policy became active.

Machine 5 failed two checks. Six harmless requests got 503 with the reason
`INSPECT_OVERLOAD`, which is the [admission limit](adr/0019-admission-limit.md).
Its memory grew by 9% in the last quarter and then stayed at 320 to 322 MiB,
where the other machines were too. The refusals came with a jump of the
latency. What caused the jump was not found. The host took CPU time away from
this machine, but it took more from machine 4, which passed.

## Thirty minutes at 2000 requests per second, one machine

Passed every check. 3.6 million requests, 281 policies, all 171432 attacks
blocked, no harmless request refused. Memory by quarter was 298, 300, 300 and
301 MiB, the slowest part had a p99 of 10 ms.

## Ten minutes at 2000 requests per second, three machines

All three failed the memory check, with a growth of 6 to 12% in the last
quarter. On one of them the load generator could not send 789 of 1.2 million
requests. The host took 62 to 98 seconds of CPU time from each machine, and
the p99 of single parts reached 73 to 594 ms. This rate is too close to the
limit of a machine that also runs the load generator, so the test now uses
1000.

Earlier runs found connections to the upstream that stayed open when idle.
That was fixed before the runs above.

## Ten minutes on eleven machines at five providers

The binaries of the release archive, from a rehearsal of the 0.1.0-rc.1 release
with the same source as its tag. Before the load, each machine ran the 37 steps of the
[test kit](../testkit/README.md), and a killed proxy with a broken policy had to
start from the last good one. All eleven passed every check.

| Provider and system | CPUs and memory | Requests per second | Highest memory | p99 of the slowest part |
| --- | --- | --- | --- | --- |
| E2B, Debian 12 | 1, 1 GB | 100 | 274 MiB | 8 ms |
| E2B, Debian 12 | 2, 2 GB | 300 | 303 MiB | 8 ms |
| E2B, Debian 12 | 4, 4 GB | 1000 | 285 MiB | 8 ms |
| E2B, Debian 12 | 8, 8 GB | 2000 | 348 MiB | 8 ms |
| Daytona, Debian 12 | 1, 2 GB | 100 | 277 MiB | 24 ms |
| Daytona, Debian 12 | 4, 8 GB | 1000 | 329 MiB | 18 ms |
| Modal, Debian 12 on gVisor | 2, 2 GB | 300 | 289 MiB | 58 ms |
| Modal, Debian 12 on gVisor | 4, 8 GB | 1000 | 302 MiB | 12 ms |
| Modal, Debian 12 on gVisor | 8, 8 GB | 2000 | 333 MiB | 8 ms |
| Blaxel, Debian 13 | 2, 4 GB | 300 | 287 MiB | 9 ms |
| Upstash, Debian 13 on ARM64 | 2, 4 GB | 300 | 260 MiB | 9 ms |

The load generator and the upstream share each machine, and the providers count
CPUs in different ways. The table shows that it works there, not which one is
faster.

The archive for `amd64` was also tried on other systems. Ubuntu 22.04, Ubuntu
24.04 and Debian 13 passed the test kit and the recovery. On Fedora 43, Rocky
Linux 9, Amazon Linux 2023 and Debian 12 slim only the start and the check of a
policy were tried, and they work. On Alpine 3.22 the binary does not start.

## What it does not show

TLS, a real network, real traffic, and what only a long time brings, such as
the rotation of keys and certificates.
