# 0012. Bounded multipart parsing for CRS upload rules

- Status: Accepted
- Date: 2026-12-15

## Context

[ADR 0011](0011-crs-mixed-targets.md) left multipart parsing outside M4.
After mixed targets and chained values were translated, the CI inventory
passed 2504 of 2813 PL1 request cases, which is 89.02 percent. Of the 309
cases still skipped, 223 belong to rules that read uploaded file names,
part headers or multipart fields. Without them the
[approved threshold](0010-crs-gate-and-pilot.md) of 95 percent cannot be
reached. The design already lists `multipart/form-data` as the next body
type after JSON and form data.

Multipart is a known source of parser differences. A lenient parser can
accept a body that the application behind it reads in another way.

## Decision

Parse `multipart/form-data` in the I/O-free engine, on a complete buffered
body only. Bound input bytes, the number of parts, the header lines of one
part and the length of one header line.

Accept one unambiguous form and reject every other. Lines end with CR LF.
The body starts at the first delimiter and ends at the closing delimiter,
with no preamble and no epilogue. Each part has exactly one
`Content-Disposition: form-data` header with a nonempty `name`. Reject
continued header lines, repeated parameters, extended parameters such as
`filename*`, parameters other than `name` and `filename`, and a backslash
before a quote or another backslash inside a quoted value. Never return a
partial list of parts.

Expose a part without a file name as an argument, without percent
decoding. Expose a part with a file name through the file collections and
count its size. Do not inspect file content. Expose every part header
line, keyed by the field name. A rejected body marks the request as
incompletely inspected under [ADR 0007](0007-failure-policy-per-route.md).

## Consequences

Bodies that a tolerant server would accept are reported as not inspected.
The route policy decides whether such a request is blocked. Uploaded file
content is outside CRS inspection, as it is in the reference engine.
Nested multipart and other multipart subtypes stay unsupported. The
parser needs its own fuzz target.
