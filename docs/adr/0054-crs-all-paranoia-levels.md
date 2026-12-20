# 0054. CRS at every paranoia level

- Status: Accepted
- Date: 2026-12-20

## Context

Arkgate supports a documented subset of OWASP CRS 4.25.2 at paranoia
level 1. [ADR 0005](0005-crs-compile-time-importer.md) chose the importer
and set five conditions for the word "compatible".
[ADR 0010](0010-crs-gate-and-pilot.md) pinned the version and the level,
and [ADR 0017](0017-crs-gate-closed.md) closed the gate for that subset.

The owner now asks for all of CRS: paranoia levels 1 to 4 and everything
that is skipped today. The
[gap report](../reports/2026-12-20-crs-gap.md) measured what that means:

- 341 rules carry a level: 213, 89, 30 and 9 for levels 1 to 4. 205 are
  translated.
- The official fixtures hold 4,987 cases. 2,821 pass today. The rest are
  skipped, most of them only because their rule is above level 1.
- With the level check lifted in a copy of the rules, 318 rules translate
  and 4,649 cases pass with none failing. Fifteen rules need a construct
  the importer does not read.
- In that run Arkgate and Coraza gave different matches on 15 messages
  that are not an artifact of the test adapter.
- At level 1 today, two harmless fixture requests match a rule in Arkgate
  and none in Coraza, because the importer drops the 55
  `SecRuleUpdateTargetById` directives of the rule set.

Two things about these numbers shape the decision. They exist before the
threshold, which ADR 0005 does not allow for gate evidence. And they come
from one run on a loaded laptop with rewritten rules, which
[ADR 0009](0009-ci-only-verification.md) does not accept as evidence
either.

## Decision

### 1. What full parity means

Full parity is a claim about one rule set, one reference and one set of
fixtures: CRS 4.25.2 at commit `b9818c3`, Coraza 3.8.1, and the 4,987
cases of the official regression suite, evaluated with detection at
paranoia level 4. It holds when all four of these hold:

1. **Import.** Each of the 341 rules with a level is translated. Each of
   the 290 directives without one is a control rule, is part of the
   transaction builder, or is named in this record as not carried.
2. **Fixtures.** Of the 4,987 cases none fails. Every case that is not
   evaluated is listed by file and test with a reason.
3. **Differential.** On every message both engines evaluate, the set of
   matched translated rules is the same as Coraza's, or the difference is
   on the accepted list of section 5.
4. **Listener.** The same cases sent through a listener give no failure
   and no disagreement with the offline evaluation.

A claim for a lower level uses the same four criteria with the rules and
cases of that level and below.

### 2. The threshold, and how the gate stays honest

The threshold is zero failing cases and zero unexplained differences, at
every level, with the denominator 4,987. A pass rate is not a threshold
here: a skipped case is neither a pass nor a failure, so the number of
skips is published next to it and each skip needs its reason.

This threshold is written after a what-if run produced numbers for levels
2 to 4. That is said here plainly so that nobody takes those numbers for
the gate. The gate stays honest by these rules:

- Only a CI run is gate evidence, as ADR 0009 says. The what-if numbers
  are in the gap report as measurements and are never quoted as a result.
- The threshold cannot be met by moving a case. A case counts as skipped
  only with a reason from a list in `scripts/crs-report.py`. A new reason
  is a reviewed change to that script.
- The accepted differences are written in the repository, in the report
  script, one entry per rule and side, each with its reason. An entry
  that is not in the file fails the job.
- The gate for levels above 1 is open. The owner closes it, per level,
  with the run that shows the four criteria. Until then the wording stays
  "a documented subset at paranoia level 1".

The 12 cases whose rule ID is not in the rule set (9331200 and 944000)
stay skipped with that reason.

### 3. The model

A rule carries its paranoia level. The importer reads it from the
`paranoia-level/N` tag and checks it against the score variable the rule
updates.

The engine keeps one score per level and direction. A policy sets two
levels for its imported rules:

- the **detection level**: rules up to this level run and are logged,
- the **blocking level**: only the scores up to this level are compared
  with the threshold.

The blocking level may not exceed the detection level, as in CRS. Both
default to 1. A policy that names neither behaves as today, and its hash
does not change.

The import report for level 1 stays byte for byte what it is today. The
importer takes the highest level to translate as an option that defaults
to 1. A pull request that changes the level 1 output says so and shows
the difference between the two reports. The first one to do so on purpose
is the one that applies the target exclusions.

Levels above 1 are **experimental** until section 9 is met.

### 4. Which reference wins

Coraza 3.8.1 is the reference, as [docs/crs.md](../crs.md) already says
for the XSS tokenizer. Arkgate is meant to replace a Coraza deployment,
and Coraza is the engine the differential can run in CI. ModSecurity is
not run anywhere in this project, so nothing is claimed about it.

Where the two engines differ, the direction decides:

- A match in Coraza that Arkgate lacks is a **finding**. It is a missed
  detection against the reference. It is fixed, not accepted.
- A match in Arkgate that Coraza lacks is a **difference**. It is fixed
  where the fix is exact. Otherwise it may go on the accepted list with
  its reason.

### 5. The known differences

| Rule | Difference | Decision |
| --- | --- | --- |
| 942100 | Coraza matches three values with typographic quotes | A finding. Find the cause and fix it before level 1 is described as on par with Coraza on these messages |
| 932200 and every bare `\s` | `\s` takes a vertical tab in Arkgate and not in Go | Match Coraza. The importer rewrites `\s` to the class without the vertical tab. Rules that want it write `[\s\x0b]` themselves |
| 942460 and every `\W`, `\w`, `\b` on text outside ASCII | Arkgate works on bytes, Coraza on code points | Match Coraza where it is exact: a value that is valid UTF-8 is matched by code point. If that cannot be done without a second compiled form of each expression, the difference is listed as accepted. It is a false positive, on rules at level 3 and above, on text outside ASCII |
| 920273 | A request target with a fragment | Find the cause. Follow Coraza on what the argument collection holds |
| 920320 | The adapter's own request has no `User-Agent` | Not a difference. Fix the adapter |

A value that is not valid UTF-8 keeps the byte reading. An expression is
never made to match less than Coraza on such a value.

### 6. Target exclusions

`SecRuleUpdateTargetById` is applied at import to a rule that was
translated before the directive. Only exclusions are read. A directive
that cannot be applied is reported and leaves the rule as strict as it
was.

This inherits a risk from CRS. The stock exclusions name cookies by a
name the client chooses: `_ga` and `_ga_*`, `__gads`, `__gpi`, `FCCDCF`,
`__eoi`, `FCNEC`, `sharedid`, `_clsk`, `_clck`, `_awl`, `pbjs-*` and
`_pk_ref*`. A value in such a cookie is not seen by the rules the
directive names. Arkgate follows the reference so that a move from
Coraza adds no false positives. docs/crs.md names the cookies and the
rules.

### 7. Persistent collections

Refused. No stock rule needs them. In CRS 4.25.2 one rule, 901320, opens
the `global` and `ip` collections, and only when the operator sets
`tx.enable_default_collections`, which the stock setup leaves unset. No
rule reads or writes `ip`, `session`, `global` or `user`, and
`expirevar` and `deprecatevar` do not occur. A store that a client can
grow is not built for a rule that does nothing with it. State across
requests is the subject of
[ADR 0051](0051-behavior-analysis.md).

The importer keeps reporting such a rule as skipped. A local rule that
uses a collection is skipped with a reason.

### 8. Parts of CRS that are not rules about a request

| Part | Rules | Decision |
| --- | --- | --- |
| Blocking evaluation | 949110, 949111, 959100, 959101 and the 36 rules that add up the scores | Not translated. The engine's own comparison of score and threshold replaces them. Their 8 fixture cases are evaluated through the listener in enforce mode, by status |
| Early blocking | 901115, 949111, 959101 | A justified skip. Arkgate evaluates a request once, after the body is read, so the verdict is the same and only the moment differs. An early verdict before the body is a separate change to the proxy and is not part of parity |
| Sampling | 901410, 901450 | A justified skip. It is random by design and cannot be compared. A route that should see a share of traffic uses shadow mode |
| Phase 5 and reporting | The 13 rules of `RESPONSE-980-CORRELATION.conf` | Not carried. They only write a log line. The audit record holds the matched rules and the score. The 3 cases of 980170 are skipped with that reason |
| Body parser choice | 901340 to 901370 | Stay in the transaction builder. Their 18 cases are evaluated by what the builder chose |
| Loopback probes | 905100, 905110 | Stay not carried |
| Optional limits | 920360 to 920410, 920250 | An option of the importer sets them, as the official test setup does. Unset, the rules stay skipped as in stock CRS |

### 9. Bounds

- A `tx` variable per argument name (931130, 921170) lives for one
  request and is bounded by the limits on arguments that the request
  already passed. The bound is stated in the code and tested.
- Every expression keeps the size limits of the engine. An expression
  that does not compile under them skips its rule.
- Before any level above 1 is called ready, CI measures memory and
  latency with the 318 rules that translate today and again with 341,
  under [the bounded benchmark](../benchmark.md), next to the numbers for
  level 1. The report is published with the run.

### 10. Rollback

Each step is behind the level. A policy at level 1 does not reach the new
rules. A report imported at a higher level and a policy with a higher
detection level are both reverted by a policy change, which is a new
policy generation and needs no restart. The exception is the target
exclusions, which change level 1: reverting them is an import with an
older binary, or with the directives removed from the rule files.

## Implementation plan

Twelve pull requests. Each raises a number that CI prints.

| # | Change | Gain |
| --- | --- | --- |
| 1 | The report lists every level. The adapter takes a level and sends a `User-Agent` | The denominator 4,987 is visible. 83 artifact differences cannot appear |
| 2 | Apply `SecRuleUpdateTargetById`. Evaluate the exclusion fixtures | 37 cases evaluated. Two false positives at level 1 gone |
| 3 | A level on each rule. The importer takes the highest level to translate | Rules 205 to 318 at level 4 |
| 4 | Scores per level. Detection and blocking level in the policy | Cases passing 2,821 to about 4,649 |
| 5 | The differences of section 5 | Differences against Coraza to 0, or to the accepted list |
| 6 | `t:escapeSeqDecode` | 7 rules, 73 cases |
| 7 | A capture from any earlier condition, `MATCHED_VAR`, a comparison of two captures | 4 rules, 35 cases |
| 8 | Rules 931130, 920650 and 921180 | 3 rules, 66 cases |
| 9 | `@validateUrlEncoding` | 1 rule, 6 cases |
| 10 | Setup values as an import option, `ARGS_COMBINED_SIZE` | 7 rules, 12 cases |
| 11 | The harness: status through the listener, log expressions, `encoded_request`, two stages, other backends | Up to 62 cases |
| 12 | Section 8, each part as decided, and the measurements of section 9 | 29 cases classified. Levels above 1 can leave experimental |

The gains for 3 to 10 come from the what-if run. CI decides what they
really are.

## Consequences

- "Full parity" becomes a claim that one CI run can show or refute.
- Levels above 1 can be used early, marked experimental, without changing
  anything for a policy at level 1.
- Arkgate inherits the cookie exclusions of CRS and says so.
- Arkgate will not offer persistent collections, early blocking, sampling
  or the reporting rules. A deployment that depends on one of them is not
  covered by a parity claim.
- A match that Coraza has and Arkgate lacks blocks a claim. A match that
  only Arkgate has can be accepted in writing.
- ADR 0005 and ADR 0010 keep their conditions. This record widens the
  level they name and adds the criteria for it.
- The work is twelve small pull requests. The importer and the engine
  stay free of SecLang at run time.
