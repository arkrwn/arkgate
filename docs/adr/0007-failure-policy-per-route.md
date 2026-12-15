# 0007. Failure policy per route

- Status: Accepted
- Date: 2026-12-15

## Context

A WAF can fail in ways a plain proxy cannot: the engine can error, inspection can time out, a body can be unparseable. A single global fail open or fail closed setting is wrong for some routes in every deployment.

## Decision

Each route declares its own behavior:

- `on-engine-error`: `fail-open` or `fail-closed` for engine errors and inspection timeouts.
- `on-oversize` and `on-unparseable`: explicit choices for bodies that exceed limits or cannot be parsed.

The compiler rejects a route with body rules that leaves these unset.

A block decision is made before an upstream is selected, so a blocked request never reaches an upstream. Routes with body rules must buffer the body before upstream selection.

A new policy that fails validation, compilation, or its embedded tests never replaces the active one. On startup, a broken snapshot falls back to the last known good snapshot.

## Consequences

- Operators must make these choices for every route that inspects bodies.
- Every failure path emits a reason code and a metric.
- Tests must prove that the set of blocked requests and the set of requests seen by the upstream do not overlap.
