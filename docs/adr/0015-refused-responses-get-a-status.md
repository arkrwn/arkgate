# 0015. A refused response gets a status of its own

- Status: Accepted
- Date: 2026-12-16

## Context

Under [ADR 0014](0014-crs-response-inspection.md) a response that the
response rules reject was cut off after its header, because the proxy
framework sends the header before a filter sees the body. The client saw
the upstream status line and a broken body. Monitoring in front of
Arkgate recorded a success, and a content delivery network could show
its own error page. The owner decided on 2026-12-16 that a refused
response must be answered with a clear status, and that Arkgate should
carry the upstream exchange itself where the framework cannot.

## Decision

For a route that inspects responses, when the whole request is already
in hand, Arkgate does not hand the request to the proxy flow. It opens
the upstream connection itself, sends the request, reads the response
header and the body up to `max-bytes`, runs the response rules, and
only then writes anything to the client.

- A clean response is sent with its status and headers and an exact
  content length.
- A response whose anomaly score reaches the response threshold on an
  enforcing route is replaced by an empty 502 with the reason
  `CRS_RESPONSE_SCORE`. Nothing of the upstream response is sent.
- A body above `max-bytes` on a route that blocks incomplete inspection
  is replaced by an empty 502 with the reason
  `CRS_RESPONSE_INCOMPLETE`. On a route that passes them, the held part
  and the rest are streamed on without inspection.
- An engine failure is answered with 502.
- A shadow route records the reasons and sends the response.

A request whose body is still arriving when the decision is made goes
through the proxy flow as before, and a refused response there is cut
off as described in ADR 0014. This only happens when the request body
was not buffered in full.

## Consequences

The exchange for such a route does not use the retry and connection
handling of the proxy flow. It makes one attempt, with the same connect
and read timeouts, and reuses upstream connections through its own
pool. Protocol upgrades are not supported on a route that inspects
responses. A status of 502 was chosen because the upstream answer was
not acceptable, and so that a refused response is distinct from a
refused request, which gets 403.
