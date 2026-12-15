# 0008. SQL injection and XSS tokenizers written in Rust

- Status: Accepted
- Date: 2026-12-15

## Context

Some of the most effective CRS rules rely on libinjection through the `@detectSQLi` and `@detectXSS` operators. libinjection is a C library. Binding to it would put C code and unsafe calls in the request path and conflict with the goal of owning the core engine.

## Decision

The SQL injection and XSS tokenizers are written in Rust inside the engine, without a C binding. They are verified against the libinjection test corpus and compared with Coraza results on the same inputs.

Until the tokenizers pass, rules that depend on them are skipped and counted in the importer report.

## Consequences

- Reaching detection parity takes longer than a binding would.
- Coraza is not removed from the traffic path until the tokenizers pass their corpus.
- The tokenizers need their own fuzzing and regression tests.
