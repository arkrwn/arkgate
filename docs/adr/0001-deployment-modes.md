# 0001. Deployment modes per listener

- Status: Accepted
- Date: 2026-12-15

## Context

Arkgate must work in front of an existing gateway such as KrakenD or Envoy, replace that gateway, or act as a gateway alone. It must also work behind a CDN, in front of one, or without one. A fixed role would force operators to run a second product for the cases Arkgate does not cover.

## Decision

Each listener selects one of three modes: `waf`, `waf+gateway`, or `gateway`. One process may run several listeners with different modes.

- `waf`: the WAF engine is on. Traffic goes to one fixed upstream, plus an optional honeypot upstream.
- `waf+gateway`: the WAF engine is on and full routing is available.
- `gateway`: the WAF engine is off and full routing is available.

Strict HTTP validation and client identity resolution run in every mode and cannot be disabled. The WAF engine always runs before cache lookup and before request fan-out.

## Consequences

- Operators can adopt Arkgate without removing their current gateway.
- The gateway feature set (aggregation, transformation, cache, JWT verification) is part of the product and must be maintained.
- Every feature must define its behavior in each mode, and tests must cover each mode.
