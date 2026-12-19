# 0043. A refused transformation cuts a response whose header is already out

- Status: Accepted
- Date: 2026-12-19

## Context

[ADR 0041](0041-body-transformation.md) says that a refused transformation
answers `502` with a fixed body, that `Content-Length` is computed again
from the transformed body, and that both paths of the proxy behave the
same.

That cannot hold on one of the two paths. The proxy has the whole response
in hand before it answers only when the whole request is in hand too, which
is the path that [ADR 0014](0014-crs-response-inspection.md) and the
response rules already use. While a request body is still arriving, the
proxy framework sends the response header to the client before it shows the
body to a filter. At that point the status line of the upstream is out, and
the length of the transformed body is not known yet.

The other ways out were looked at. Reading the request body first needs a
limit on request bodies that ADR 0041 does not have, and it would refuse
uploads that work today. Passing such a response through without the
transformation would send what the block was written to hide.

## Decision

ADR 0041 stays as it is for a request that is whole when the proxy turns to
the upstream. For a request whose body is still arriving, three things
differ:

- The answer has no `Content-Length`. Its body is sent with chunked encoding
  over HTTP/1.1 and as data frames over HTTP/2
- The body of the upstream is held back up to `max-bytes`, transformed and
  then sent in one piece, as on the other path
- When the transformation is refused, no byte of the body is sent and the
  connection is closed, or the stream is ended in error over HTTP/2. The client sees
  the status and the headers of the upstream and an incomplete body, not a
  `502`. This is what ADR 0014 does with a response that the response rules
  block

What does not differ: nothing of an upstream body leaves the proxy before
the transformation succeeded, body validators such as `ETag` are removed,
the checks that need only the status and the headers are made before the
body, and the audit record names the outcome with the same values.

## Alternatives

- A limit on request bodies for routes with a transformation, so that every
  request is whole first: rejected for now. It changes which requests a
  route accepts, and that needs a setting and a record of its own
- Pass the response through when the header is already out: rejected. It
  fails open on the one thing the block is for
- Hold every request body in the proxy before the upstream sees it:
  rejected. It ends streaming uploads and moves the memory of every upload
  into the proxy

## Consequences

- A client that sends a body and gets a refused transformation sees a
  broken response with the status of the upstream. The audit record is the
  place that says why
- A monitor that counts `502` answers does not see these refusals. The
  field `transform` of the audit record does
- The docs of the block describe both cases
- A later version can give such requests a `502` too, with a limit on the
  request body
