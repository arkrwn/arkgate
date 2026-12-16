# 0020. An overload refusal keeps the connection

- Status: Accepted
- Date: 2026-12-16

## Context

[ADR 0019](0019-admission-limit.md) refuses a request past the admission
limit before its body is read. Pingora closes the connection after every
answer it generates itself. Together these made overload worse. A client
that was still writing its body saw a connection reset and not the 503.
Every refused client then had to connect again, and connecting is the
most expensive thing a client can ask of a busy proxy.

Measured on loopback with one worker thread, at about three times the
rate it holds and at most 1000 client connections: 15000 of 96000
requests got an answer, and 50000 ended in a connection reset. With the
two changes below, 95000 got an answer: 37000 were served and 58000 were
refused with a median of 16 ms.

## Decision

Before an overload refusal the proxy reads a request body of up to
64 KiB, for at most 200 ms, and throws it away. When the request was
read to its end, the refusal is sent with `Retry-After: 1` and the
connection stays open. A larger or slower body is not read, and the
connection closes as before.

This applies to the reason `INSPECT_OVERLOAD` on a route that fails
closed. Other local answers, such as a block by a rule, still close the
connection.

## Consequences

Under overload the proxy serves about what it can and refuses the rest
quickly, as long as the clients reuse connections. An edge or a load
balancer in front does that. A flood of new connections is a different
problem: there the kernel's accept queue is the limit, and the test
upstream without any proxy collapses the same way. A limit on
connections per listener is the tool for that and is not part of this
decision.

Reading a body that is thrown away costs network I/O. It is bounded per
request by the 64 KiB and 200 ms above.
