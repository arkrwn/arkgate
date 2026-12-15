# 0019. A limit on inspections in progress

- Status: Accepted
- Date: 2026-12-16

## Context

[ADR 0018](0018-inspection-workers.md) limited the queue of large
requests that wait for a worker thread. The first benchmark that really
overloaded the proxy, at four times the rate it held, showed that this
is not enough. Small requests are inspected on the I/O threads and are
not queued anywhere. They piled up, each one slowed the others down,
and most clients got no answer within two seconds. Only a handful of
requests were refused.

## Decision

At most 32 requests per worker thread are being inspected at one time,
whatever their size. A request beyond that is answered before its body
is read, under the route's `on-engine-error` setting, with the reason
`INSPECT_OVERLOAD`. A route that fails closed answers 503. A route that
fails open forwards the request without inspection.

The place is held from the moment the route is known until the decision
is made. Forwarding to the upstream and waiting for its answer do not
count.

## Consequences

Under overload the excess is refused in well under the time an
inspection takes, and the requests that are admitted keep a bounded
latency. The limit is fixed per worker thread and does not adapt to
measured latency. A client that sees 503 with this reason should back
off and retry.
