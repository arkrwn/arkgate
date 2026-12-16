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

A request whose client has already closed the connection is dropped before
any other work. It is not forwarded and not in the audit log. The counter
`arkgate_abandoned_requests_total` shows how many there were. The check
reads the TCP state, which works on Linux only. A client that closes its
sending side and still waits for the answer is treated as gone, as nginx
does for proxied requests by default.

The kept connection applies to the reason `INSPECT_OVERLOAD` on a route that fails
closed. Other local answers, such as a block by a rule, still close the
connection.

## What a second measurement showed

The result above did not carry over to the shared CI runner, so the step
was repeated on a machine with 4 dedicated CPUs, 8000 requests per second
with new values and 1000 connections. The load generator recorded when a
request was really sent.

| Clients | Proxy | Answered of 80000 | Sent without an answer |
| --- | --- | --- | --- |
| Wait for a connection up to 2 s | shares 4 CPUs with the generator | 9904, with the check for gone clients 17699 | 30448 and 56398 |
| Wait for a connection up to 2 s | 2 CPUs of its own | 12249, with the check 7308 | 54849 and 68929 |
| Give up when all are in use | shares 4 CPUs | 38162, with the check 40458 | 0 |
| Give up when all are in use | 2 CPUs of its own | 28605, with the check 29978 | 0 |

The proxy does not collapse. It answered 2000 to 4500 requests in every
second of the last two rows. The collapse needs clients that queue: they
send a request when its time is almost over, close the connection on the
timeout and connect again. At one point 4891 connections that the client
had closed were waiting in the proxy. The check for gone clients helps in
one of the two queueing cases and not in the other. These are single runs,
so small differences mean nothing.

The shared CI runner then showed the same
([run](https://github.com/arkrwn/arkgate/actions/runs/49798523557)). At 16000 requests per second
it answered 45924 in 10 seconds with clients that give up, 3700 to 4800 in
each second, and 19537 with clients that wait.

A shorter accept queue (128 and 512) did not help. A profile of
the first build showed CPU time going into compiling the unchanged policy
every second, a separate defect that is fixed in the rows above.

## Consequences

Under overload the proxy serves about what it can. An answer then takes
about the number of connections divided by the throughput, 200 to 350 ms
at the median with 1000 connections, because small requests are inspected
in turn and are rarely refused. Refusing those earlier is open work. A flood of new connections is a different
problem: there the kernel's accept queue is the limit, and the test
upstream without any proxy collapses the same way. A limit on
connections per listener is the tool for that and is not part of this
decision.

Reading a body that is thrown away costs network I/O. It is bounded per
request by the 64 KiB and 200 ms above.
