# 0016. A policy wide CRS setting with a per route override

- Status: Accepted
- Date: 2026-12-16

## Context

Under [ADR 0013](0013-crs-request-enforcement.md) every route had to
turn the imported program on by itself, and a route could not combine a
body policy with the CRS setting. A policy with many routes then repeats
the same block, and a new route is unprotected until someone remembers
to add it. The owner asked on 2026-12-16 for a way to turn the rules on
for all routes at once.

## Decision

The top level `crs` entry can carry the same settings as a route. They
apply to every route that has no `crs` setting of its own. A route can
replace them with its own block, or opt out with `crs "off"`. The
compiled policy stores the resulting setting on each route, so the
engine and the proxy see no difference between a default and a route
setting.

A route can have both a body policy and the CRS setting. The body policy
decides how much of the body is buffered and what happens to a body of
another type or above its limit. The program then inspects what was
buffered.

Requests that match no route are not covered. A policy that should
cover everything needs a route that matches every path.

## Consequences

A new route is covered as soon as it exists. An opt out is explicit and
visible in the policy. The setting still does not apply to a listener in
gateway mode, which skips the WAF rules altogether.
