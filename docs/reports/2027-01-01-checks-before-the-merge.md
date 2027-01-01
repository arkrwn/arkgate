# Checks before the merge of the stack, 2027-01-01

Question: what ran, and where, before the stack of pull requests 11 to 27
went to `main`?

Answer: the list below. Everything passed in its last run. Three faults of
the product and one of a test script were found on the way and are named
at the end.

**Read this first.** The free runner minutes of December were used up
while the pipeline of the pull request ran. Its job `rust` ended before
that, and its job `ui` waited for a runner. So the job `ui`, and the jobs
`drill` and `fuzz` that a person starts by hand, ran on a Linux machine of
our own with the scripts of the CI file. Nothing here is a measurement of
speed.

## Where

| Place | What it is |
| --- | --- |
| Runner | A shared Linux runner of the pipeline, image `rust:1.100.1-bookworm` with Rust 1.101.0, pipeline 3269771499 of commit `6990627` |
| Machine | A rented machine, 4 vCPU and 8 GiB, Debian 12 on x86_64, kernel 7.0.0. Rust 1.101.0, Node 24.24.0, Chromium 156.0.8078.159, Go 1.27.5. Made for this run and deleted after it |
| Docker | The `dev` profile of Docker Compose on a laptop, Linux on aarch64 in a virtual machine |
| Laptop | macOS on aarch64. Not a platform of Arkgate: its results are a first look and decide nothing |

The machine got the tree of commit `6990627` as an archive, and the drill
script of the commit after it. No key of any service was on it.

The commits that this report names are of the branch `feat/prompts`. The
stack went to `main` as one squash, commit `65455f5`, whose tree is the
tree of `6990627`.

## What ran

| Check | Where | Result |
| --- | --- | --- |
| CI job `rust`: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --workspace --locked --no-fail-fast`, build of the command line | Runner | Passed in 14.8 minutes |
| CI jobs `docs` and `mr-rules` | Runner | Passed |
| CI job `ui`, its script word for word: the eight suites of `tools/ui-test`, four of them with a browser | Machine | All eight passed |
| CI job `drill`: `scripts/drill.py`, 12 drills | Machine | 12 of 12 as an ordinary user. As root 11 of 12 with the script of `6990627` and 12 of 12 with the corrected one |
| CI job `fuzz`: all 36 targets built with nightly, 20 seconds each | Machine | No finding |
| Test kit, every case, against the two proxies | Docker | 287 of 287 steps, from a volume of an older start and from an empty one (`deploy/compose/dev-smoke.py`) |
| `cargo test --workspace --locked` | Laptop | 1865 passed, 0 failed |
| The eight UI suites, the main one also three times at once under load | Laptop | Passed |
| `cargo deny check`, `helm lint --strict` with the renders of the chart, `docker compose config` of both profiles | Laptop | Passed |

Not run: the CI jobs `crs`, `bench`, `soak`, `overload` and `compare`. No
benchmark of a policy with the newer nodes exists.

## What the checks found

| Found by | What | State |
| --- | --- | --- |
| Test kit in Docker | A client that a stage of the response ladder slowed got 503 with `INSPECT_TIMEOUT` on every route whose body a worker inspects. The wait counted as time of the inspection | Fixed in `8090a3f`, with a test of the command line that fails without the change |
| `cargo test` | The compiler refused `delay "0ms"` in `answers`, which the web form writes for a face that waits a random time alone | Fixed in `a71fa29` |
| A new test of the test kit | The kit took an answer that ended before its declared length for a whole answer | Fixed in `a71fa29` |
| `scripts/drill.py` as root | The drill that takes the write bit off the state folder waited until its timeout, because the mode of a folder does not hold root back | The script leaves the step out as root and says so |
| `cargo test` | 15 tests that were behind the code, and a property test that was stronger than the table of given objects is. The limit is written down in the design | Corrected in `a71fa29` |
| Test kit in Docker | Three cases that counted the `dev` policy wrong: `challenge`, `ladder` and `traps` | Corrected in `8090a3f` |

## Limits

- One run of each check. The fuzz targets ran for 20 seconds each, which
  finds a crash on the first inputs and little else.
- The test kit ran on aarch64 and the other Linux checks on x86_64. No
  check ran on both.
- The security review of the stack is by its author alone.
