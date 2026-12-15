# 0011. Bounded XML before mixed CRS targets

- Status: Accepted
- Date: 2026-12-15

## Context

[Issue 80](https://github.com/arkrwn/arkgate/issues/80) records owner approval
to move bounded XML parsing from later work into M4. In the initial inventory,
93 rules with XML selectors account for 2227 classified PL1 request cases.
Many of these rules also inspect other inputs. Dropping a selector changes
the rule.

## Decision

Implement XML parsing in the I/O-free engine before importing mixed rules.
Inspect only a complete buffered document on a configured XML route.
Bound input bytes, element depth, the number of nodes and attributes, and
decoded output. Require UTF-8. Reject malformed documents, DTDs and custom
entities. Never fetch external resources. Apply the route's explicit failure
choices under [ADR 0007](0007-failure-policy-per-route.md).

Support the two CRS selectors `XML:/*` and `XML://@*` as collections of
nonempty trimmed character data and attribute values respectively. Preserve
duplicates. This follows the [Coraza collection model](https://github.com/corazawaf/coraza/blob/4e7f975169d3f3a493ca9ef454795a0f6bf02ba3/internal/bodyprocessors/xml.go).
Strict XML parsing can differ from its error recovery.

Translate a mixed rule only when every selector, transformation, operator
and scoring action can be represented. Skip the entire rule with a reason
otherwise. Score a rule once across its targets. A known non-XML request
has no XML values. Missing, truncated, unsupported or unparseable inspection
must never be treated as evidence for a negative assertion.

## Consequences

Keep the [full A9 denominator](0010-crs-gate-and-pilot.md). Record every
incomplete fixture as skipped or failed, including unsupported media,
ambiguous body processing and parser differences. Do not claim support
until all required cases and differential checks pass. Multipart and
general XPath evaluation remain outside this decision.
