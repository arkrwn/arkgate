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

A first version of this decision refused three forms next to the `..`
itself. A search over three million paths against models of five kinds of
upstream showed that this is not enough: in `/a//x/../..` the empty segment
is far from the `..` whose meaning it changes, `/a/%2E/..` is `/` to an
upstream that decodes first and `/a/` to one that resolves dots first, and
`/\a` is `/a` to an upstream that reads a backslash as a slash.

No client has a use for these forms.

## Decision

This replaces the last sentence of point 6 of ADR 0046. The rest of
ADR 0046 stands.

A request is refused with `400` when its path has

1. a backslash, written or percent-encoded,
2. a segment that is `.` or `..` only after percent-decoding, such as
   `%2E` or `.%2e`, or
3. a `..` segment together with a percent-encoded slash anywhere, or with
   an empty segment or a segment that starts with `;` anywhere before the
   last `..`.

## Consequences

- For these forms the proxy no longer picks a reading that some upstreams
  do not share. A second search over six million paths, against the same
  models, found no accepted path that misses a route or rule for a place
  while an upstream serves it there. This rests on a port of the function
  to a script and on models of upstreams, not on real servers.
- A client that sends such a path gets `400`. Paths with `..` between
  plain segments, with `//` and no `..` before it, or with `%2F` and no
  `..`, pass as before. A path with a backslash no longer passes.
- A path with `%2F` and without `..` passes, and the proxy reads the
  `%2F` as a border. An upstream that reads it as a letter serves
  `/public%2Fx` as one name at the root, while a route for `/public/`
  takes it. That cannot lead past the route or rule of a place. It can
  give a request the demands of a looser route than its owner meant.
- Not covered, and still a matter of the upstream: an upstream that
  decodes a path twice, and one that treats names as equal that differ by
  a dot or a space at the end or by Unicode case.
