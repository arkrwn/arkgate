# 0013. Imported CRS rules run per route on requests

- Status: Accepted
- Date: 2026-12-15

## Context

The [importer](0005-crs-compile-time-importer.md) produces a program
that nothing enforced. The offline inventory and the differential
against Coraza evaluate rule matches only. Replacing the existing WAF
needs the program in the request path, under the same rule that a
blocked request never reaches an upstream.

## Decision

A policy names one import report with a top level `crs` entry. The
policy compiler reads the report from inside the policy directory,
checks the program and stores it in the compiled policy. The program is
part of the policy hash and of the signed snapshot. A new import is a
policy change like any other.

A route turns the program on with its own `crs` setting. The setting
has a mode, a body size limit, an inspection time limit and a choice
for requests that could not be inspected in full. There is no global
switch. A route without the setting does not run the program.

The proxy buffers the body of such a route before it selects an
upstream, as it does for a body policy. The engine builds the request
view from the request as received and runs the program after the
policy rules of the route. When the anomaly score reaches the request
threshold, an enforcing route answers 403 with the reason
`CRS_ANOMALY_SCORE`. A shadow route records the same reason and
forwards the request.

A body above the size limit, a multipart body outside the strict form,
malformed JSON and XML outside the parser limits leave the request
incompletely inspected. The route then blocks with its configured
status and the reason `CRS_INCOMPLETE`, or passes the request. The
audit record carries the score and the matched rule numbers. It never
carries request content.

A route cannot have both a body policy and the CRS setting.

## Consequences

Response rules are imported but not enforced. That needs response
buffering in the proxy and is a separate step. The program runs every
expression on every value, so a route pays the full cost of the rule
set until the benchmark exists and a prefilter is considered. Changing
a CRS setup value needs a new import and a new policy generation.
