# 0010. CRS regression gate and browser pilot sequence

- Status: Accepted
- Date: 2026-12-15

## Context

The owner approved assumption A9 in [issue 72](https://github.com/arkrwn/arkgate/issues/72)
before any M4 results were evaluated. Automated verification runs exclusively
in GitHub Actions under [ADR 0009](0009-ci-only-verification.md).

## Decision

Pin [CRS 4.25.2](https://github.com/coreruleset/coreruleset/tree/b9818c3718bc75b99403aed6c4b23773004c5412)
at paranoia level 1. Require at least 95% of the official PL1 request cases
and 100% of cases for every rule claimed as supported. Count failures and
skips in the denominator. Report each family, phase and individual exception
with its reason. Missing results leave the gate open. Publish response results
separately. All conditions of [ADR 0005](0005-crs-compile-time-importer.md)
still apply.

Proceed in order through M4 and the synthetic M5 drills, then the M5a browser
pilot. Track production evidence independently. Keep the M5 deployment gate
open until the actual Coraza configuration, agreed observation period and
false positive limit, reviewed decisions and rollback evidence are available.

## Consequences

The browser pilot can exercise policy distribution and approvals with
synthetic inputs while the existing WAF remains in place. A bounded runner
sample provides no production sizing estimate or long-term stability guarantee.
Neither a green workflow nor the browser pilot authorizes a traffic switch.
