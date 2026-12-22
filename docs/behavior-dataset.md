# Behavior datasets

The behavior layer ships a set of seeded synthetic datasets. They are
input for the replay driver, the proxy tests and the drills, not data
from people. Each dataset has an observation file (`.obs`) and the exact
verdicts that the same analyzer code gives it (`.expect`). The files are
reproducible from fixed seeds and have no personal data.

A dataset is useful when a signal definition, a threshold or a stage
changes: replay gives an exact answer for every observation in
milliseconds, without opening a socket or waiting for time to pass. It is
also the right place to pin a new traffic shape before it becomes a
regression. The layer has no model and does not learn from other parties;
these datasets do not train a model, they keep the deterministic rules
fast to verify.

| Dataset | Clients and traffic | What it pins |
| --- | --- | --- |
| `burst-fast` | One account, 40 failures in 4 seconds | Burst fires once, no stage |
| `burst-slow` | One wrong password every 20 seconds | Burst fires per bucket, stages climb |
| `burst-too-slow` | One wrong password every minute | Below every threshold |
| `decay` | Burst then ordinary requests | Score decay and stage end |
| `enumeration` | Scanner, repeated path and dead links | Enumeration threshold and twins |
| `hysteresis` | Exact `enter` and `leave` thresholds | Stage enters and leaves exactly |
| `office` | 150 people, 6 typing errors | Ordinary office stays silent |
| `office-typos` | 150 people, 15 typing errors | Known stage-one false positive is pinned |
| `stuffing` | One address, 30 accounts, two tries each | Both login signals and both stages |
| `time` | Time jumps forward, back and to the last tick | Clock never goes backwards |
| `two-entities` | A stuffer and an ordinary user interleaved | Cells stay apart |
| `mixed-campaign` | Quiet office, 20-account stuffer and scanner in one timeline | All three signals together, office silent |

The observation format and the verdict format are documented in
`crates/arkgate-behavior/src/replay.rs`. The generator for every dataset
is in `crates/arkgate-behavior/src/replay/generate.rs`; the seed is part of
its entry in `FIXTURES`. To check a dataset, run:

```sh
cargo test -p arkgate-behavior --lib replay --locked
```

After changing a generator on purpose, rewrite the files and read the
diff before committing it:

```sh
cargo test -p arkgate-behavior --lib rewrite_generated_fixtures --locked -- --ignored
```

Add a new dataset by adding its generator, a `FIXTURES` entry, a test of
what it must show and its `.obs` and `.expect` files. Do not edit an
`.expect` file by hand.

The proxy tests also play the recorded fixtures through a running proxy
and the full-table drill is in `docs/drills.md`. The complete behavior
description and its known limits are in
[Behavior analysis](config-kdl.md#behavior-analysis).
