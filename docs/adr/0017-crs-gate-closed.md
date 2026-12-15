# 0017. The CRS regression gate is closed for the documented subset

- Status: Accepted
- Date: 2026-12-16

## Context

[ADR 0010](0010-crs-gate-and-pilot.md) set the regression gate for M4
and left it open until results existed. The
[inventory run on main](https://github.com/arkrwn/arkgate/actions/runs/49597065136)
recorded, for CRS 4.25.2 at paranoia level 1 with the official test
setup:

- 2749 of 2813 PL1 request cases passed, 0 failed, 64 skipped with a reason
- 72 of 77 PL1 response cases passed, 0 failed
- 2821 of 2821 compared messages gave the same matched rules as Coraza 3.8.1
- 2702 requests and 72 responses passed when replayed through a listener, 0 failed

The five conditions of [ADR 0005](0005-crs-compile-time-importer.md)
hold for this subset: the version, level and phases are stated, the
official suite runs in CI per rule family, every failed or skipped case
is listed with a reason, the threshold was agreed before results
existed, and differential results against Coraza are published.

## Decision

The owner closed the gate on 2026-12-16. M4 is done.

The closure covers the documented subset, measured against stock Coraza
with the official setup. It does not cover the configuration of the WAF
that Arkgate is meant to replace. That comparison is a criterion of M5
and stays open until the real configuration is known (assumptions A1
and A2).

The CI inventory keeps running on every change to the rules path and
fails on a failed case or a difference. A later change that lowers the
request pass rate below 95 percent, or that introduces a difference
against Coraza, reopens the gate.

## Consequences

Project documents may describe Arkgate as supporting a documented
subset of CRS 4.25.2 at paranoia level 1, with a link to the inventory.
A statement about another version, level or setup needs its own
evidence. Closing this gate does not authorize a traffic switch.
