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
| `objects` | A walker over order numbers, a prober of refused IDs and a scraper, each with twins | The three object signals fire, six look-alikes stay silent |
| `networks` | A scanner with 30 addresses of one network, a campus, a lone scanner, a network just under and the same scan without a network | The network is seen where no address is, four look-alikes stay silent for it |
| `subjects` | One token from twelve networks, a traveller, a desk, an account just under and guests without a token | `identity-change` fires for the subject alone, four look-alikes stay silent |
| `order` | A script that takes the checkout and the export in turns, a shopper, a bookmark, two people behind one address, a client just under, one that is mostly in order and one that comes back after a pause | `unusual-order` fires for the script alone, six look-alikes stay silent |

`objects` is the dataset of the three object signals, with their defaults. Its
lines carry `role=object` and `id=<label>`, where `id=7+` with `times=3`
is the numbers 7, 8 and 9. The twins are a person who opens the own
orders in no order, a list read in pages of ten, a bookmark of an object
that is gone, refusals on a route that names no object, answers of the
kind 500, and a dashboard that asks for three objects again and again.

`networks` and `subjects` are the datasets of the kinds of client. A line can carry `net=<label>`
for the network of its address and `sub=<label>` for the subject of its
token, and a label that ends with `*` is a new one for each repeat, as for
`ip=`. Their policy counts the address, a network with a factor of 4 and
the subject, so the `.expect` file has one line for each kind of client
that a request has: `ip=`, then `net=`, then `sub=`. A line without `net=`
or `sub=` is counted for its address alone, and a policy that names no
kind ignores both words, which is how every older dataset reads as before.

`order` is the dataset of the usual order of the routes. A line can carry
`route=<number>`, the position of its route in the policy. Its policy has an
order over seven routes of a shop: home, catalog, item, cart, checkout,
account and export, with a gap of ten minutes. A policy without an order
ignores the word.

The four signals of exploration have no dataset yet. The format
reads what one needs: `route=3+` with `times=3` is the routes 3, 4 and 5 in
turn, `names=q,page` are the names of the query parameters of a request, at
most 16, and the status of a line says what the upstream refused. Until the
dataset is there, the signals are held by the unit tests of the analyzer,
of the compiler and of the proxy, and by the case `exploration` of the test
kit.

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
