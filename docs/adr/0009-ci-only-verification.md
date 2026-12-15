# 0009. GitHub CI verification and bounded benchmarks

- Status: Accepted
- Date: 2026-12-15

## Context

The project has no dedicated benchmark fleet or host available for an
uninterrupted 24 hour run. The owner requires automated testing to run
exclusively in GitHub Actions.

## Decision

Use GitHub Actions for verification, including the full workspace suite,
fuzzing, browser checks, container integration and bounded benchmarks.
Tests run against synthetic fixtures and local services on the runner.
No production connections, credentials or customer inputs are allowed.

For M4, replace the dedicated machines and day-long soak in the original
plan with a time-boxed CI job. Use fixed scenario durations and a job
timeout. Capture raw time series for latency, memory, open descriptors,
concurrency, rejections and recovery. Include versions, resource limits,
runner characteristics, workload, replica count and the effective sample
duration. Preserve the raw output and scripts alongside the summary for
T0, T1 and T2. Missing or interrupted runs are incomplete.

## Consequences

These observations describe a short interval on a shared runner. They
cannot establish long-term stability, production sizing or Coraza parity.
A missing real configuration remains an explicit limitation. Keep actual
deployment approval and rollback evidence separate from CI simulation.
No passing workflow authorizes a production traffic change.
