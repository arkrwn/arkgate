# 0002. WAF engine independent of the proxy framework

- Status: Accepted
- Date: 2026-12-15

## Context

Pingora provides HTTP parsing, TLS, and proxying. It is still before version 1.0, its API changes between minor releases, and it has had request smuggling fixes. The detection logic must outlive any single proxy framework, and it must be testable without a network.

## Decision

The engine is a separate crate that does not depend on Pingora and performs no I/O. It receives a normalized `RequestView` and returns a `Decision`. A thin adapter crate translates between Pingora and the engine.

The adapter rejects ambiguous requests before the engine runs. It does not normalize them silently.

## Consequences

- The engine can be unit tested, fuzzed, and benchmarked in isolation.
- A second adapter, for example for Envoy external processing, can be added later without touching detection logic.
- The adapter must copy or borrow request data into the engine's view, which needs care to keep cheap.
- Pingora upgrades are confined to one crate.
