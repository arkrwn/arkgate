# 0027. Small requests on CRS routes use separate workers

- Status: Proposed
- Date: 2026-12-16

## Context

[ADR 0018](0018-inspection-workers.md) left small bodies on the I/O
thread. New query values also require inspection. While that thread
evaluates rules, other connections wait to reach the admission check.
In the [isolated benchmark](https://github.com/arkrwn/arkgate/actions/runs/49843518281),
the three overload steps recorded 5292, 5340 and 6467 refusals. Their
p99 after the client wrote the request was 214 to 287 ms. From creation
of the request context through logging, p99 was below 0.1 ms.

## Decision

Keep the [32 places per worker](0019-admission-limit.md) while reading
the body. On a route with CRS, transfer requests below 2 KiB, including
requests without a body, to a separate pool after buffering. Release
the admission ticket at that point. The pool has one worker per listener
thread and room for 128 waiting jobs per worker. The separate queue
absorbs short bursts without increasing concurrent body reads or placing
small requests behind large bodies.

Large bodies retain their existing pool and four waiting jobs per worker.
Small requests without CRS retain inline inspection. Both pools use the
same engine, remaining route deadline and failure policy. If the new
pool cannot start, small requests keep their previous inline path.

## Consequences

Each listener thread adds one inspection thread and a bounded number of
owned request copies. A queued request can time out before evaluation.
A full queue produces INSPECT_OVERLOAD under the route's failure policy.
Fail-open routes can therefore forward without inspection during saturation.
The [paired measurements](https://github.com/arkrwn/arkgate/pull/185)
cover synthetic loopback traffic. Client scheduling and connection setup
can still dominate a cold start.
