# Offline CRS import

Run `arkgate import-crs rules/*.conf > report.json` on local files from the
[pinned source](adr/0010-crs-gate-and-pilot.md). The command writes a
`program` and an ordered `entries` array. Inspect every skipped entry before
using a program. Exit zero means the report was produced, even if no rules
translated. Unreadable inputs return exit code 2. Import does not activate a policy.

The first subset accepts standalone PL1 block rules with explicit phases,
one literal header, method or body target, no transformations and one
standard anomaly score increment. Default weights are 5, 4, 3 and 2 for
critical, error, warning and notice. The request threshold is 5 and the
response threshold is 4. The importer uses the bounded Rust expression
engine and literal comparison operators. Chained rules, tokenizer-dependent
operators and runtime controls remain outside this subset.

Translation is distinct from verified detection. See the
[regression requirements](adr/0005-crs-compile-time-importer.md).

## Regression inventory

The [CI inventory](https://github.com/arkrwn/arkgate/actions/workflows/crs.yml)
publishes a summary and a `crs-coverage` artifact containing the pinned revision,
import report and every case outcome. The job checks report integrity. The
summary records detection results separately. A green inventory job cannot
establish the regression threshold.

The adapter evaluates single-stage literal request header and method cases
with one explicit rule ID assertion. It never connects to a fixture address.
Cases requiring other behavior count as skips. PL comes from the rule tag.
Cases without a known PL are reported separately and keep the gate incomplete.
