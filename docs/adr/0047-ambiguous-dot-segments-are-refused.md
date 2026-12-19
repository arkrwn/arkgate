# 0047. A dot segment that upstreams read differently is refused

- Status: Accepted
- Date: 2026-12-20

## Context

[ADR 0046](0046-places-are-matched-leniently.md) let `..` go past a segment
that has path parameters and no name, so `/a/;x/../b` was `/b`. That is the
reading of an upstream that drops path parameters. An upstream that keeps
them reads `/a/b`. The proxy can take one reading only, and a route or rule
for `/a` did not see a request that the second kind of upstream serves
under `/a`.

The same holds in two more places. `/a//../b` is `/b` to an upstream that
merges slashes and `/a/b` to one that follows RFC 3986 to the letter.
`/a/x%2F..%2F..%2Fb` is `/b` to an upstream that reads `%2F` as a border
and a place under `/a/` to one that reads it as a letter. A backslash is a
border to some upstreams as well.

No client has a use for these forms.

## Decision

This replaces the last sentence of point 6 of ADR 0046. The rest of
ADR 0046 stands.

A request is refused with `400` when its path has

1. `..` right after a segment that starts with `;`, written or
   percent-encoded,
2. `..` right after an empty segment, with nothing but `.` segments
   between, or
3. a `..` segment together with a percent-encoded slash, a percent-encoded
   backslash or a backslash anywhere in the path. For this check a
   backslash and an encoded slash count as borders of a segment.

## Consequences

- For these forms the proxy no longer picks a reading that some upstreams
  do not share.
- A client that sends such a path gets `400`. Paths with `..` between
  plain segments, with `//`, or with `%2F` and no `..`, pass as before.
- Not covered, and still a matter of the upstream: an upstream that
  decodes a path twice, one that reads `%2E%2E` as a name, and one that
  reads a backslash as a border in a path without `..`.
