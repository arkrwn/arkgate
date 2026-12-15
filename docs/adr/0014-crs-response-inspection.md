# 0014. Response rules hold the response body back

- Status: Accepted
- Date: 2026-12-15

## Context

[ADR 0013](0013-crs-request-enforcement.md) put the imported CRS
program into the request path. The response rules of the program look
for leaked errors, source code and web shells in response bodies. The
proxy framework sends the response header to the client before it shows
the body to a filter. A body that turns out to be a leak can therefore
not be answered with a different status.

Holding a body back also delays the first byte and breaks streaming
responses.

## Decision

Response inspection is off unless a route sets `inspect-responses` in
its `crs` setting. Only responses to allowed requests on that route are
inspected. A diverted request is not.

For such a route the proxy removes the declared length, holds every
body chunk back up to the route's `max-bytes`, and runs the response
rules once the body is complete. A clean body is then sent in one
piece. When the anomaly score reaches the response threshold, an
enforcing route sends nothing of the body and closes the connection.
The client sees the upstream status line and an incomplete body. The
audit record gets the decision `block` and the reason
`CRS_RESPONSE_SCORE`. A shadow route records the reason and sends the
body.

A body above `max-bytes` follows `on-incomplete`. With `block` an
enforcing route closes the connection with the reason
`CRS_RESPONSE_INCOMPLETE`. Otherwise the held part and the rest are
sent without inspection. An engine failure never releases a body that
was not inspected.

## Consequences

Do not turn this on for streaming endpoints, large downloads or
server sent events. The status in the audit record is the one the
upstream sent, because that is what the client received. Compressed
bodies are not decompressed. The imported rules skip them, as the
original rules do. Answering a leak with a clean error status would
need header buffering that the proxy framework does not offer.
