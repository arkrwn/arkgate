# 0018. Large requests are inspected on bounded worker threads

- Status: Accepted
- Date: 2026-12-16

## Context

The engine ran on the I/O thread that accepted the request. Inspecting a
large body with the imported CRS rules takes milliseconds, and every
other request on that thread waited behind it. The route's inspection
time limit was checked only after the engine returned, so a slow
inspection was never cut short. The benchmark showed what follows under
overload: at four times the rate that held, most requests got no answer
within two seconds.

## Decision

A request with a buffered body of 2 KiB or more is inspected on a fixed
set of worker threads, one per worker thread of the listener, behind a
queue of four waiting jobs per worker. A smaller request stays on the
I/O thread, because the hand over would cost more than the inspection.

- The caller waits for what is left of the route's `max-inspect-time`
  after the body was read. When the time runs out, the request is
  answered under the route's `on-engine-error` setting with the reason
  `INSPECT_TIMEOUT`. Work that has not started by then is dropped.
- When the queue is full, the request is answered at once under the
  same setting with the reason `INSPECT_OVERLOAD`.
- A panic in the engine is answered with `ENGINE_ERROR`, as before.

- At most 32 requests per worker thread are being inspected at one
  time, large or small. A request beyond that is answered before its
  body is read, with the reason `INSPECT_OVERLOAD`. This limit was added
  after the first overload benchmark, in which only large bodies were
  limited and small requests piled up on the I/O threads.

A route that fails closed answers 503 in these cases. A route that
fails open forwards the request without the result.

## Consequences

Latency of small requests no longer depends on large ones. Under
overload a client gets a fast and explicit answer instead of a timeout,
and the audit record says why. A route that fails open forwards
uninspected requests under overload, which is the stated meaning of
that setting. The worker count follows the `threads` setting, so the
process uses up to twice that many threads when all are busy.
