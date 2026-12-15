# 0006. Local first rate limit state with asynchronous sync

- Status: Accepted
- Date: 2026-12-15

## Context

Rate limits must hold across replicas, but a store call on the request path makes latency and availability depend on that store.

## Decision

Rate limit decisions always come from local state. Each replica sends deltas to and pulls aggregates from a Redis compatible store on a short interval, off the request path. The limiter algorithm is GCRA.

Once a key exceeds its limit, a verdict with an expiry is cached so later requests are rejected with one lookup. Verdicts are propagated to other replicas on a priority channel, separate from counter sync.

When the store is unavailable, each rule follows its `on-store-error` setting and keeps limiting locally. There is no option that blocks all traffic.

An identity that has not been verified may only tighten limits, never loosen them.

## Consequences

- Global limits are approximate. The maximum overshoot is bounded by replicas, rate, and sync interval, and is documented per rule.
- Local enforcement time and cross replica propagation time are measured separately.
- Memory per rule is capped, with eviction of idle keys.
