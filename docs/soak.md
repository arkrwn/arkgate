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

## What it does not show

TLS, a real network, real traffic, and what only a long time brings, such as
the rotation of keys and certificates.
