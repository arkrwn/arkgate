# 0005. OWASP CRS support through a compile time importer

- Status: Accepted
- Date: 2026-12-15

## Context

Replacing an existing WAF requires comparable detection coverage, and OWASP CRS is the reference rule set. CRS is written in SecLang. Embedding a third party SecLang engine would hand the core function to that engine, and writing a full runtime interpreter would duplicate one.

## Decision

Arkgate does not execute SecLang at runtime. An importer translates supported CRS rules into Arkgate's internal representation at compile time and produces a report of translated and skipped rules with reasons.

The starting point is the CRS 4.25 LTS line at paranoia level 1, for the request and response phases. CRS anomaly scoring maps to Arkgate scoring.

The project only uses the word compatible when all of these hold:

1. The CRS version, paranoia level, and phases are stated.
2. The official CRS regression suite for that version runs in CI and the pass rate is published per rule family.
3. Every failed or skipped test is listed with a reason.
4. The pass threshold was agreed before results existed.
5. Differential results against Coraza with the same rule set are available.

Until then the wording is: supports a documented subset of CRS.

## Consequences

- Rules that need features the engine lacks are rejected per rule and reported, not approximated.
- Persistent collections and runtime engine control actions in SecLang are not carried over.
- Each CRS upgrade needs a new import run and a new report.
