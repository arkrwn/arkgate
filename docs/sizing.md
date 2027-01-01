# Sizing

These are starting points, measured with synthetic traffic on 2026-12-16. Your
rules, bodies and latency target change them. Measure with your own traffic
before you rely on a number, and watch `arkgate_request_seconds` and the
memory of the process after that.

## Recommendations

For one proxy with the OWASP Core Rule Set:

| Where | Minimum | Recommended |
| --- | --- | --- |
| Kubernetes, each proxy pod | 1 replica, request 500m CPU and 512Mi, limit 512Mi | 2 or more replicas, request 1 CPU and 512Mi, limit 1Gi, `threads: 2` |
| Kubernetes, admin role | Request 100m CPU and 128Mi, limit 512Mi | The same with limit 1Gi |
| VM, proxy only | 1 vCPU, 1 GB RAM | 2 vCPU, 2 GB RAM |
| VM, proxy and admin role | 2 vCPU, 2 GB RAM | 2 vCPU, 4 GB RAM |
| Docker Compose, `dev` profile | 2 vCPU, 4 GB RAM, 10 GB of free disk | 4 vCPU, 8 GB RAM, 20 GB of free disk |
| Docker Compose, `prod` profile with a finished image | As for a VM | As for a VM |

The sizes for Compose `dev` were tried as they are. Those for Kubernetes and for
a VM follow from the limits measured below, with room for the system.

Two replicas are for availability, not for speed. Plan so that one of them can
carry the load alone.

- **Memory.** Do not go below 512 MiB with the CRS rules. A proxy with 1 CPU
  and 256 MiB ran out of memory while a policy was replaced, because the old
  and the new policy are in memory at the same time
- **CPU limit in Kubernetes.** The chart sets none. A limit slows a pod down
  during short bursts and while it compiles a policy
- **Threads.** Without the setting `threads` a proxy starts one worker per CPU
  that it can see. On a large node without a CPU limit that costs memory and
  gains nothing, so the chart sets 2. Raise it together with the CPU request
- **Admin role.** An idle one needs about 80 MiB. Each sign-in with a password
  takes 64 MiB for a moment, at most four at one time
- **Behavior table.** A policy with a `behavior` block allocates 43.2 MiB for the default `behavior-cells` of 65,536 and 690.5 MiB at the largest value of 1,048,576, from the constants of `Table::bytes`. The cells of addresses, networks and subjects share that table, so a policy that counts all three kinds of client fills it up to three times as fast. A policy without the block allocates no table, and a changed block holds the old and the new table for a moment
- **Several proxies that count together.** With `scope "global"` in the `behavior` or the `scoring` block each proxy holds the clients of all proxies, so size `behavior-cells` for the clients of the whole fleet and not for the share of one proxy. A process with a `behavior-key` allocates two lists of 16,384 waiting records at its start, at most 9 MiB together, from the constant assertion beside `OUTBOX` in `crates/arkgate-proxy/src/share.rs`. The store holds one stream of about 4096 batches of at most 16 KiB, so at most about 64 MiB when every batch is full, and every proxy reads what every other one writes. These are bounds from the constants of the code and not a measured footprint
- **Shapes.** Every listener with TLS hashes the ciphers of each handshake and the first frames of each HTTP/2 connection, whatever the policy says, and holds 96 bytes for an HTTP/2 connection until its first request. A policy with a `shapes` node in its `behavior` block allocates 553 KiB when it becomes active: 512 KiB for 16384 sessions, 9 KiB for the shapes of the three browser engines and 32 KiB for who was counted lately. A policy without the node allocates none of it. No benchmark of a policy with the node has been run yet
- **Prompts.** A policy with a `prompts` node in its `behavior` block allocates 1152 KiB when it becomes active: one table of 16384 clients of 72 bytes, from `SLOTS` and `SLOT_BYTES` of `crates/arkgate-behavior/src/prompt.rs`. A request on a route with `prompt` is buffered up to the `max-bytes` of its `body` section, as every request on a route with that section is. An answer in flight on such a route holds at most 127 bytes of its end, and one line of at most 64 KiB when the route has `answer` and the answer is a stream. A policy without the node allocates none of it. No benchmark of a policy with the node has been run yet
- **Given objects.** A policy with a `given` node in its `behavior` block allocates the `memory` of the node when it becomes active, 16 MiB by default and from 1 to 1024 MiB, from `Given::SLOT_BYTES` and the slots that the compiler sets. A request in flight on a route with `gives` holds a copy of its answer of at most `max-bytes`, 256 KiB by default. A policy without the node allocates neither, and a policy that changes `memory` holds the old and the new table for a moment
- **Flow table.** A policy with a `flow` block allocates the table of journeys: an estimate of 8.1 MiB for the default `flow-journeys` of 65,536, 130 KiB at the smallest value of 1,024 and 130 MiB at the largest of 1,048,576. The figures are 96 bytes for a journey and 17 bytes for each bucket of the index, two buckets for a journey, from `flow::bytes`, without the overhead of the allocator and not a measured footprint. The index is allocated with the table and the 96 bytes of a journey when the table first records it. Half of the table is for journeys that reached a `once` or `end` step, are locked by their strikes, hold a reserved one or have a count of `tries` or of a `budget`, and half for the others, so size it for twice the larger of the two numbers within one `expires`. A policy without a flow allocates no table, and a reload keeps the one that is there
- **Compose `dev`.** Most of it is for the build, which took 1.6 GB of memory
  and 5 GB of disk. Running, all five containers together used about 220 MiB when idle

## What one proxy held

A rate holds when for 8 seconds every request gets 200 and the p99 is at most
50 ms. Every request carries values that no earlier one had. That is harder
than real traffic, where values repeat. The peak is from one minute at half
that rate, with attacks and a new policy every ten seconds.

| Rules | CPU | Memory limit | Requests per second | Peak memory | Result |
| --- | --- | --- | --- | --- | --- |
| CRS | 0.25 | 256 MiB | 50 | 237 MiB | No request lost |
| CRS | 0.5 | 256 MiB | 500 | 247 MiB | No request lost, close to the limit |
| CRS | 0.5 | 512 MiB | 500 | 264 MiB | No request lost |
| CRS | 1 | 256 MiB | 1000 | 256 MiB | Out of memory |
| CRS | 1 | 384 MiB | 1500 | 285 MiB | No request lost |
| CRS | 1 | 512 MiB | 1000 | 308 MiB | No request lost |
| CRS | 1, second machine | 512 MiB | 1000 | 320 MiB | No request lost |
| CRS | 2 | 384 MiB | 3000 | 371 MiB | No request lost, close to the limit |
| CRS | 2 | 512 MiB | 1500 | 266 MiB | No request lost |
| CRS | 2 | 1024 MiB | 2000 | 344 MiB | No request lost |
| CRS | 3 | 512 MiB | 4000 | 362 MiB | No request lost |
| CRS | 3 | 1024 MiB | 4000 | 367 MiB | 1 of 120000 requests refused with 503 |
| None | 0.5 | 128 MiB | 4000 | 105 MiB | No request lost |
| None | 1 | 128 MiB | 8000 | 36 MiB | No request lost, highest rate tested |
| None | 1, second machine | 256 MiB | 6000 | 102 MiB | No request lost |
| None | 2 | 256 MiB | 8000 | 26 MiB | No request lost, highest rate tested |

The same share of a machine gave results that differ by up to a factor of two
between runs. Plan with the lower number, and with at most half of it.

With 4 CPUs on a machine that has 48, at 1000 requests per second and a new
policy every ten seconds:

| `threads` | Peak memory | p99 |
| --- | --- | --- |
| 2 | 264 MiB | 17.9 ms |
| 4 | 307 MiB | 18.7 ms |
| 16 | 366 MiB | 18.8 ms |
| 48 | 472 MiB | 18.4 ms |

## How it was measured

[sizing.py](../scripts/sizing.py) puts the proxy into a control group with a
CPU quota and a memory limit, which is what a container gets. The load
generator and the upstream run on the other CPUs of the same machine. The
machines were virtual ones with 2 or 4 dedicated CPUs, an Intel Xeon E-2386G
or an AMD Ryzen 7 3800X. The table of threads comes from a container on a
shared AMD EPYC 9254, so only its memory is worth comparing.

The numbers leave out TLS, a real network and a slow application. They were not
taken in a Kubernetes cluster. More CPUs than 3 for one proxy were not
measured here. The [benchmark](benchmark.md) and the soak test use a whole
machine with 4.
