# Offline CRS import

Run `arkgate import-crs rules/*.conf > report.json` on local files from the
[pinned source](adr/0010-crs-gate-and-pilot.md). The command writes a
`program` and an ordered `entries` array. Inspect every skipped entry before
using a program. Exit zero means the report was produced, even if no rules
translated. Unreadable inputs return exit code 2. Import does not activate a policy.

Translation is distinct from verified detection. See the
[regression requirements](adr/0005-crs-compile-time-importer.md).

## What is translated

A rule is translated only when every part of it can be represented.
Otherwise the whole rule is skipped and its entry states the reason.
Nothing is approximated.

| Part | Supported |
| --- | --- |
| Level and phase | Rules with one `paranoia-level/N` tag up to the level of the import, 1 unless `--paranoia-level` says more, in phases 1 to 4 with `block` and a severity. See [paranoia levels](#paranoia-levels) |
| Request variables | `ARGS`, `ARGS_NAMES`, `ARGS_GET`, `ARGS_GET_NAMES`, `REQUEST_COOKIES`, `REQUEST_COOKIES_NAMES`, `REQUEST_HEADERS`, `REQUEST_HEADERS_NAMES`, `REQUEST_FILENAME`, `REQUEST_BASENAME`, `REQUEST_URI`, `REQUEST_URI_RAW`, `REQUEST_LINE`, `REQUEST_METHOD`, `REQUEST_PROTOCOL`, `QUERY_STRING`, `REQUEST_BODY`, `REQUEST_BODY_LENGTH`, `REQBODY_PROCESSOR`, `XML:/*`, `XML://@*`, `FILES`, `FILES_NAMES`, `FILES_COMBINED_SIZE`, `MULTIPART_PART_HEADERS` |
| Response variables | `RESPONSE_STATUS`, `RESPONSE_HEADERS`, `RESPONSE_BODY` |
| Selectors | A literal name, a `/expression/` name, `!` exclusions and `&` counts |
| Operators | `@rx`, `@pm`, `@pmFromFile`, `@streq`, `@contains`, `@beginsWith`, `@endsWith`, `@within`, `@eq`, `@gt`, `@ge`, `@lt`, `@le`, `@validateByteRange`, `@validateUtf8Encoding`, `@unconditionalMatch`, `@detectSQLi`, `@detectXSS`, each with optional negation |
| Transformations | The [engine list](../crates/arkgate-engine/src/crs/transform.rs) |
| Chain values | `MATCHED_VARS`, a numbered capture such as `TX:1`, and a `tx` variable that the previous condition fills from its captures |
| Operand macros | A setup value with a default in the initialization rules, such as `%{tx.allowed_methods}`, and a request header as the whole operand |
| Other actions | `chain`, `capture`, `multiMatch`, `msg`, `logdata`, `tag`, `ver`, and `ctl:forceRequestBodyVariable=On` on a scoring rule |
| Scoring | One standard anomaly score increment at the end of the rule |

Default weights are 5, 4, 3 and 2 for critical, error, warning and notice.
The request threshold is 5 and the response threshold is 4.

Phrase files named by `@pmFromFile` are read from the directory of the rule
file. A name with a path separator is rejected.

Expressions run on bytes with a linear time engine. The importer rewrites
escapes that the engine reads differently from the source dialect:
`\<`, `\>` and `\_` become literals, and a braced code below 256 becomes
one byte. An expression that still does not compile skips its rule.

The two tokenizer operators use [Rust ports](adr/0008-rust-sqli-xss-tokenizers.md)
of libinjection 4.0.3. Each port runs the upstream test corpus in CI.

For each expression the importer also works out a set of bytes of which
every matching value contains at least one, when such a set exists. It
walks the automaton of the expression, first over letters and digits
only, then with common punctuation added one byte at a time. The
evaluator skips a rule when no value of its targets holds any of those
bytes. The fact is stored in the program as `required`. An import takes
a few seconds longer because of this.

The evaluator also remembers values that turned out to be harmless. When
every screened condition on a selector ran over a message without a
possible match, the values of that selector are stored, and later
messages skip them. A value is stored as it is, never as a digest, at
most 256 bytes long. One program keeps at most about 64 MiB of them,
shared evenly between its selectors and never more than 4 MiB for one,
and a selector that reaches its share starts again. The memory belongs to one policy generation. Selectors
that a later condition of a chain reads are never treated this way,
because such a condition does not run for every message.

## What is not translated

- `TX` variables that are not filled by the previous condition of the same rule, and operands that compare two captures
- Rules that only act when an operator sets an optional limit, such as the argument length checks
- Rules above the paranoia level of the import, persistent collections and phase 5

The per category score counters such as `tx.rce_score` are accepted and
dropped. Stock rules only read them to write a log line.

## Paranoia levels

Levels above 1 are **experimental**.
[ADR 0054](adr/0054-crs-all-paranoia-levels.md) sets what has to hold
before one of them is called ready, and its gate is open. Arkgate still
supports a documented subset at paranoia level 1 and nothing more.

`arkgate import-crs --paranoia-level N` translates the rules up to level
N, from 1 to 4. The default is 1. Each translated rule carries its level
in the program. The level is the one `paranoia-level/N` tag of the rule,
and the rule has to add to the score variable of that level, such as
`tx.inbound_anomaly_score_pl2`. A rule with no such tag, with two, or
with the score variable of another level is skipped with a reason. A
report at level 1 is byte for byte what it was before, and a report at a
higher level names its level as `paranoia_level`.

A route chooses two levels in its
[`crs` setting](config-kdl.md#crs-rules):

- `detection-level`: the rules up to this level run and are in the audit
  record. A rule above it is not evaluated at all.
- `blocking-level`: the engine keeps one score per level, and only the
  scores up to this level are compared with the threshold of the
  program. A match above it is logged and never blocks.

Both default to 1. The `score` of the audit record is the sum over every
level that ran. The response rules of a route run at the same two levels.

What is refused, and where:

| Value | Refused by |
| --- | --- |
| `--paranoia-level` outside 1 to 4 | The command, with exit code 2 and no report |
| A level outside 1 to 4 in a policy | The compiler |
| `blocking-level` above `detection-level` | The compiler |
| `detection-level` above the level of the report | The compiler. The rules are not in the report, so the route would run fewer rules than it asks for |
| A program or a compiled policy with a level outside 1 to 4 | The engine, when the policy loads |

A higher level costs what its rules cost. A report holds the rules of
every level up to its own, and all of them are compiled when a policy
loads, whatever level a route runs. So import at the highest level that
a route uses, not above it. One request evaluates only the rules up to
the detection level of its route. Neither cost has been measured under
the [bounded benchmark](benchmark.md). ADR 0054 asks for that
measurement in CI before a level above 1 is called ready.

One local run on 2026-12-20, which is a measurement and not gate
evidence, gave these numbers. The
[report](reports/2026-12-20-crs-level-2.md) has the method, the cases
that were not evaluated and a first look at the cost.

| | Import at level 1 | Import at level 2 |
| --- | --- | --- |
| Rules translated | 205 | 283, of which 78 of the 89 rules at level 2 |
| Fixture cases of 4,987: passed, failed, skipped | 2,857, 0, 2,130 | 4,086, 0, 901 |
| Request cases at level 2, of 1,369 | all skipped | 1,218 passed, 0 failed, 151 skipped |
| Messages with other matched rules than Coraza | 0 of 2,857 | 1 of 4,086: rule 932200 matches in Arkgate only |

Levels 3 and 4 were not run.

**Going back.** Level 1 is the rollback. Remove `detection-level` and
`blocking-level` from the policy, or set them to 1, and publish it. That
is a new policy generation and needs no restart. A report imported at a
higher level can stay in place, because a route at level 1 does not
evaluate its other rules. Importing again without `--paranoia-level`
gives the level 1 report back.

## Values between conditions

A chained condition can read what the condition before it matched.
`MATCHED_VARS` holds the matching values in their transformed form. A
capture reference or a derived `tx` variable holds text built from the
capture groups of each match. Setup macros are replaced at import with
the default from the initialization rules. A different local setup needs
a new import.

Two initialization rules add a JSON media type to the allowed list for
the request that carries it. A rule that reads the allowed list is
skipped for such a request.

A rule that does not score can fill a numbered `tx` variable from each
of its matches. A later rule whose first condition reads that variable is
translated with the filling condition in front of its own.

Rules run by phase, then in file order.

## Control rules

Some rules do not score. They skip later rules or remove a target from
them. The importer resolves these and records each one with the status
`control`.

- A condition on a setup variable with a known value is decided at import.
  Known values are the detection paranoia level of the import, sampling at 100 percent,
  early blocking off, forced form parsing off, response analysis on and
  the XML attribute choice below.
- A condition on the request becomes a condition of every rule it covers.
  Examples are the removal of `REQUEST_FILENAME` from selected rules when
  the path holds only safe characters, and the skip of one rule when the
  body is JSON.
- A control rule that cannot be translated causes every rule it covers to
  be skipped with a reason that names it.
- Two rules that exempt a web server's own loopback probes are not carried.
  Four rules that choose a body parser are part of the transaction builder.

## Target exclusions

`SecRuleUpdateTargetById` takes a target away from a rule that stands
before it. Stock CRS 4.25.2 has 55 of these directives in
`REQUEST-999-COMMON-EXCEPTIONS-AFTER.conf`, for 22 rules. They silence
false positives on cookies that common third party scripts set.

The importer applies a directive when its rule was translated. The
exclusion goes to the first condition of the rule, as in the reference
engines. The report records the directive with the status `control` and
the effect `removes <target> from rule <id>`. A directive for a rule that
was not translated is recorded as skipped with the reason `rule <id> is
not translated`. A directive that adds or replaces a target, names a
range of rules, or whose key does not compile is skipped with a reason
and leaves its rule as strict as it was.

Of the 22 rules, four are translated today. They lose these targets:

| Rule | Targets no longer inspected |
| --- | --- |
| 941100, 942290, 942550 | The cookies `FCCDCF` and `__gads`, and every cookie whose name matches `^_ga(?:_\w+)?$` or `^pbjs-\w+$` |
| 930120 | The argument name `json.profile`, which is the key `profile` at the top of a JSON body |

The other 18 rules are above paranoia level 1. Their directives name
the same cookies and also `__gpi`, `__eoi`, `FCNEC`, `sharedid`, `_clsk`,
`_clck`, `_awl` and every cookie whose name starts with `_pk_ref`.

This is an inherited risk. A client chooses its cookie names. A value
sent in a cookie called `_ga`, `_ga_x`, `__gads`, `FCCDCF` or `pbjs-x`
is not seen by rules 941100, 942290 and 942550. These are the XSS
tokenizer rule and two SQL injection rules. Every other rule still reads
that cookie, and the cookie name itself is still inspected. An
application that puts the value of such a cookie into a query or a page
without its own checks is exposed to the three attack classes those rules
cover. CRS made this trade and the reference engines carry it. Arkgate
follows them so that a move from Coraza does not add false positives.
There is no switch to turn the exclusions off, short of removing the
directives from the rule files before the import.

## XML attribute values

Stock CRS 4.25 removes `XML://@*` from attack rules unless the operator
sets `tx.crs_xml_attr_inspect=1`. The importer follows the stock default.
Pass `--xml-attributes` to keep the attribute targets. The report records
the choice in `xml_attributes`. The official regression setup turns the
setting on, so the CI inventory imports with the flag.

## Request view

The engine builds the values a rule inspects from complete request parts.

- `REQUEST_FILENAME` is the path with percent escapes decoded once. A plus sign is kept
- Query and form arguments are decoded once. Invalid escapes are kept as written
- A form body fills the argument collections and `REQUEST_BODY`
- A JSON body fills arguments named by their path, such as `json.user.name`
- An XML body fills the two XML collections under the [XML decision](adr/0011-crs-mixed-targets.md)
- A multipart body fills arguments from its fields and the file collections from its uploads under the [multipart decision](adr/0012-bounded-multipart.md). A part is an upload when it has a file name that is not empty. With `filename=""` it is a field, and its content is inspected as one. File content is not inspected
- Any other body is exposed as `REQUEST_BODY` only
- Malformed JSON, and XML or multipart outside the parser limits, mark
  the request as incompletely inspected

A route runs the imported program on requests when the policy names the
report and the route has a [`crs` setting](config-kdl.md#crs-rules). See
[ADR 0013](adr/0013-crs-request-enforcement.md). Response rules run when
the route also sets `inspect-responses`, see
[ADR 0014](adr/0014-crs-response-inspection.md) and
[ADR 0015](adr/0015-refused-responses-get-a-status.md).

## Regression inventory

The [CI inventory](https://github.com/arkrwn/arkgate/actions/workflows/crs.yml)
publishes a summary and a `crs-coverage` artifact containing the pinned revision,
import report and every case outcome. The job checks report integrity. The
summary records detection results separately. A green inventory job cannot
establish the regression threshold.

The adapter builds each single stage request the way the reference test
client does, including default headers and form encoding. It evaluates
the imported program offline and compares the match of the rule under
test with the fixture's log assertion. It never connects to a fixture
address. Cases that need a status assertion or a raw encoded request
count as skips.

The file `REQUEST-999-COMMON-EXCEPTIONS-AFTER` holds the fixtures of the
target exclusions. Its rule ID names no rule. Such a case sends a harmless
request and passes when no translated rule matches, or when the rules it
names behave as it says. It says nothing about rules that were not
translated. The summary counts these cases on their own line.

Response fixtures tell a reflecting backend which status, headers and
body to return. The adapter reads that instruction and evaluates the
response it describes. It does not model headers that a real server adds
or a response body type filter. A fixture for any other backend path is
skipped. A request that was not fully inspected can
confirm a match. It cannot confirm the absence of one. PL comes from the
rule tag. Cases without a known PL are reported separately and keep the
gate incomplete.

The summary also counts every case of the suite by direction and paranoia
level, 4,987 for the pinned revision, with the reason for each skip. A
case above the level of the import is skipped with the reason from the
import report, because its rule is not translated. That table is the denominator for any
statement about more than level 1.

## Differential against Coraza

The same job builds a [small adapter](../tools/coraza-diff/main.go) around
Coraza 3.8.1 and loads the same pinned rules with the setup of the
official regression suite, in detection only mode. Both engines evaluate
the same messages offline. A message counts as the same when both report
the same set of translated rules, not only the rule under test. The
summary lists the counts and every rule that only one side matched, and
`differential.json` in the artifact holds each differing message.

The adapter takes the detection paranoia level as a second argument, and
the report script passes `CRS_PARANOIA_LEVEL` to it. The job leaves it at
1 and imports at level 1. For a run at a higher level, import with
`--paranoia-level N` and set `CRS_PARANOIA_LEVEL` to the same N. For a response the adapter first sends a
request of its own, with the default headers of the fixtures, so that no
rule for a missing header matches it.

The job fails when a case fails or when the two engines differ in a way
that is not on the list of accepted differences in the report script.

No difference is accepted at the moment.

The first comparison of the XSS tokenizer showed one. The upstream C
code treats an attribute name that starts with an event handler name,
with `xmlns` or with `xlink` as dangerous. The Go port inside Coraza
only treats the exact names that way. Rule 941100 then matched XML
namespace declarations that Coraza lets through. The engine keeps both
comparisons. `@detectXSS` uses the exact one, so that a move from Coraza
does not add false positives. The upstream behavior stays available in
the engine and is the one the upstream corpus tests.

The comparison covers the fixture messages only. It says nothing about
traffic that the fixtures do not contain, about rules that were not
translated, or about performance.

## Replay through the listener

The same job then starts the binary on loopback with the imported
program on one route, in shadow mode with response inspection, and a
local reflecting upstream. It sends every fixture request over a socket
and reads the matched rules from the audit record of each request. This
covers the path that real traffic takes: HTTP parsing, strict request
validation, body buffering, the engine and the response filter.

A request that the strict HTTP validation answers itself is counted as
rejected before the rules. Such a request never reaches an upstream. The
job fails when a case fails through the listener.
