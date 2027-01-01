# Offline CRS import

Run `arkgate import-crs rules/*.conf > report.json` on local files from the
pinned source. The command writes a
`program` and an ordered `entries` array. Inspect every skipped entry before
using a program. Exit zero means the report was produced, even if no rules
translated. Unreadable inputs return exit code 2. Import does not activate a policy.

Translation is distinct from verified detection. See the
regression requirements.

## Try it with the quickstart

The quickstart of the [README](../README.md#quickstart) starts a proxy with
`quickstart/arkgate.kdl` and a policy without rules of the rule set, because
those are a project of their own. Download and import them, then use the
policy that has them. The running proxy takes it over within seconds:

```sh
curl -fLO https://github.com/coreruleset/coreruleset/releases/download/v4.25.2/coreruleset-4.25.2-minimal.tar.gz
echo "a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e  coreruleset-4.25.2-minimal.tar.gz" | sha256sum --check
tar -xzf coreruleset-4.25.2-minimal.tar.gz
./arkgate import-crs coreruleset-4.25.2/rules/*.conf > quickstart/crs.json
cp quickstart/policy-crs.kdl quickstart/policy.kdl
sleep 5
curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/?q=hello'                       # 200
curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/?q=%3Cscript%3Ealert(1)%3C/script%3E'  # 403
```

## What is translated

A rule is translated only when every part of it can be represented.
Otherwise the whole rule is skipped and its entry states the reason.
Nothing is approximated.

| Part | Supported |
| --- | --- |
| Level and phase | Rules with one `paranoia-level/N` tag up to the level of the import, 1 unless `--paranoia-level` says more, in phases 1 to 4 with `block` and a severity. See [paranoia levels](#paranoia-levels) |
| Request variables | `ARGS`, `ARGS_NAMES`, `ARGS_GET`, `ARGS_GET_NAMES`, `REQUEST_COOKIES`, `REQUEST_COOKIES_NAMES`, `REQUEST_HEADERS`, `REQUEST_HEADERS_NAMES`, `REQUEST_FILENAME`, `REQUEST_BASENAME`, `REQUEST_URI`, `REQUEST_URI_RAW`, `REQUEST_LINE`, `REQUEST_METHOD`, `REQUEST_PROTOCOL`, `QUERY_STRING`, `REQUEST_BODY`, `REQUEST_BODY_LENGTH`, `REQBODY_PROCESSOR`, `XML:/*`, `XML://@*`, `FILES`, `FILES_NAMES`, `FILES_COMBINED_SIZE`, `ARGS_COMBINED_SIZE`, `MULTIPART_PART_HEADERS` |
| Response variables | `RESPONSE_STATUS`, `RESPONSE_HEADERS`, `RESPONSE_BODY` |
| Selectors | A literal name, a `/expression/` name, `!` exclusions and `&` counts |
| Operators | `@rx`, `@pm`, `@pmFromFile`, `@streq`, `@contains`, `@beginsWith`, `@endsWith`, `@within`, `@eq`, `@gt`, `@ge`, `@lt`, `@le`, `@validateByteRange`, `@validateUtf8Encoding`, `@validateUrlEncoding`, `@unconditionalMatch`, `@detectSQLi`, `@detectXSS`, each with optional negation |
| Transformations | The [engine list](../crates/arkgate-engine/src/crs/transform.rs), which includes `escapeSeqDecode` |
| Chain values | `MATCHED_VARS`, `MATCHED_VAR` (the last value that matched), a numbered capture such as `TX:1` that the condition before made or that the conditions between pass on unchanged, a `tx` variable that the previous condition fills from its captures, also one for each argument name, and a count for each argument name that an earlier rule keeps. See [values between conditions](#values-between-conditions) |
| Operand macros | A setup value with a default in the initialization rules, such as `%{tx.allowed_methods}`, a request header or an argument at the end of the operand with literal text in front, such as `.%{request_headers.host}`, and a capture group of the condition before, such as `%{tx.1}`, as the whole operand |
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

The two tokenizer operators use Rust ports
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

- `TX` variables other than the ones that [values between conditions](#values-between-conditions) lists
- Rules that only act when an operator sets an optional limit, such as the argument length checks, unless the import is given the value with [`--setup`](#setup-values)
- Rules above the paranoia level of the import, persistent collections and phase 5
- The rules that are not carried: the blocking evaluation, early blocking, sampling, the reporting rules and the loopback probes. At a level above 1 a report names most of them with the reason `no single paranoia level`, because they carry no level tag

The per category score counters such as `tx.rce_score` are accepted and
dropped. Stock rules only read them to write a log line.

## Paranoia levels

Levels above 1 are **experimental**.
What has to hold before one of them is called ready is written down, and that gate is open. Arkgate still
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
the [bounded benchmark](benchmark.md). That measurement in CI comes before a level above 1 is called ready.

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

Levels 3 and 4 were not run in that run. A later local run covers all
four levels after the importer learned the constructs of
[the rules that were skipped](#rules-that-were-skipped-before). It was
made on 2026-12-27 with a debug build on a laptop, on the pinned rule set,
and it only counts what the importer translates. It is not gate evidence,
and the regression inventory was not run for it.

| Import | Rules translated, before | Rules translated, after | Rules with a level that stay skipped |
| --- | --- | --- | --- |
| Level 1 | 205 | 206 | 7: the optional limits |
| Level 1 with every `--setup` value | not possible | 213 | 0 |
| Level 2 | 283 | 295 | 7: the optional limits |
| Level 3 | 309 | 325 | 7: the optional limits |
| Level 4 | 318 | 334 | 7: the optional limits |
| Level 4 with every `--setup` value | not possible | 341 | 0 |

The rule set has 341 rules with a level: 213 at level 1, 89 at level 2, 30
at level 3 and 9 at level 4. After the change, all of the 89, 30 and 9 are
translated, and so are the 213 when the import has the setup values. The
other directives of the rule set are control rules, setup, the blocking
evaluation, the reporting rules and the like, and
they are not scored rules about a request. A translated rule is not a
verified rule: nothing here says that a rule detects what the reference
engines detect.

**Going back.** Level 1 is the rollback. Remove `detection-level` and
`blocking-level` from the policy, or set them to 1, and publish it. That
is a new policy generation and needs no restart. A report imported at a
higher level can stay in place, because a route at level 1 does not
evaluate its other rules. Importing again without `--paranoia-level`
gives the level 1 report back.

## Rules that were skipped before

Until this change the importer skipped 23 of the 341 rules that carry a
level, because it could not read one construct in each. Each one is now
translated, or translated when the import is given a setup value. A rule
that still cannot be read stays in the report as skipped with its reason,
and the importer never drops a part of a rule to translate it.

| Construct | Rules |
| --- | --- |
| `t:escapeSeqDecode` | 932210, 932300, 932310, 932320 (level 2), 932301, 932311, 932321 (level 3) |
| Optional limits and `ARGS_COMBINED_SIZE`, see [setup values](#setup-values) | 920250, 920360, 920370, 920380, 920390, 920400, 920410 (level 1) |
| Two captures of one match compared, `%{tx.N}` as operand | 920190 (level 1), 942130, 942131 (level 2) |
| A capture handed on by a condition that does not capture, and `MATCHED_VAR` | 932205, 932207 (level 2) |
| A `tx` variable for each argument name, and a header macro with a prefix | 931130 (level 2) |
| A count for each argument name, kept by one rule and read by the next | 921170 with 921180 (level 3) |
| A setup value read by the first condition, and `%{ARGS._method}` as operand | 920650 (level 2) |
| `@validateUrlEncoding` | 920240 (level 2) |

One of these changes level 1. Rule 920190 now translates there, so a
report at level 1 holds 206 rules and not 205. A comparison of two local
reports, before and after, showed that nothing else in it changed.

The engine keeps its bounds for the new parts. A value gathered for each
argument name never holds more than 16,384 names. A request with more names
makes the rule that reads them match, so that it is not waved through. The
operands read from an argument, a header or a capture are as long as the
value they come from, and a comparison of two captures needs both to be
whole decimal numbers, as the reference engine does, and fails otherwise.

## Setup values

Stock CRS leaves some limits unset, so the rules that read them never run.
These are the argument name length, the argument length, the total length
of the arguments, the number of arguments, the size of one upload, the
size of all uploads and the check of UTF-8. The reference setup of the
rule set shows them as commented examples.

`arkgate import-crs --setup NAME=VALUE` gives one of them and can be
repeated. A value is a whole number from 1 to 2,147,483,647. The names are
`arg_name_length`, `arg_length`, `total_arg_length`, `max_num_args`,
`max_file_size`, `combined_file_sizes` and `crs_validate_utf8_encoding`,
which takes only 1. The importer then decides the first condition of the
rule, which asks whether the value is set, and writes the limit into the
condition that compares with it. The report lists the values in `setup`.
A different limit needs a new import, as for every setup value.

Without `--setup` the seven rules stay skipped with the reason
`unsupported variable TX`, as in stock CRS, and the report is as it was.
A limit is a choice of the operator. Arkgate does not choose one for you,
and it is not part of any claim about the rule set.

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

More than one value can come from one match. A condition can compare the
capture group `TX:1` with the group `%{tx.2}` of the same match, as rules
920190, 942130 and 942131 do. A capture that a condition does not make
itself can be read through conditions that match it without a
transformation and without negation, as rule 932205 does. `MATCHED_VAR`
is the last value that matched in the condition before, where
`MATCHED_VARS` is all of them.

A rule can name a variable after the argument that matched, as 931130
does with `tx.rfi_parameter_%{MATCHED_VAR_NAME}`. The translated rule keeps
one value for each argument name and the last match of a name wins, as a
variable of that name would. A rule such as 921170 can instead count the
matches for each name, and the rule that reads the counters, 921180,
matches when one is above 1. Names are compared without regard to case.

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
- An XML body fills the two XML collections under the XML decision
- A multipart body fills arguments from its fields and the file collections from its uploads under the multipart decision. A part is an upload when it has a file name that is not empty. With `filename=""` it is a field, and its content is inspected as one. File content is not inspected
- Any other body is exposed as `REQUEST_BODY` only
- Malformed JSON, and XML or multipart outside the parser limits, mark
  the request as incompletely inspected

A route runs the imported program on requests when the policy names the
report and the route has a [`crs` setting](config-kdl.md#crs-rules). Response rules run when
the route also sets `inspect-responses`.

## Regression inventory

The CI inventory is an optional job of the pipeline of the project.
It prints a summary in the job log and keeps a `crs-coverage` artifact
containing the pinned revision,
import report and every case outcome. The job checks report integrity. The
summary records detection results separately. A green inventory job cannot
establish the regression threshold.

The inventory last ran on GitHub Actions in December 2026, and nothing was
measured again since. The
[evidence report](reports/2026-12-26-evidence-from-github.md#run-49635957104-crs-inventory)
holds the numbers of the run that `README.md` quotes.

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
