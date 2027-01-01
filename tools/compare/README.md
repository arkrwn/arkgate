# Comparison benchmark

The parts that [`scripts/compare.py`](../../scripts/compare.py) needs to
measure Arkgate next to other programs on one Linux machine. Everything
runs on loopback. The run of 2026-12-31 is in
[docs/reports/2026-12-31-comparison.md](../../docs/reports/2026-12-31-comparison.md).
The same programs can also be asked from another machine, see below and
[docs/reports/2027-01-01-over-the-internet.md](../../docs/reports/2027-01-01-over-the-internet.md).

| Name in the report | Program | How it is set up |
| --- | --- | --- |
| `direct` | The constant upstream of [`tools/bench`](../bench/main.go) | No proxy, the floor of the measurement |
| `arkgate` | Arkgate | One route to the upstream, no rules |
| `nginx` | NGINX of the distribution | `proxy_pass` with keepalive to the upstream, access log to a file |
| `nginx-no-log` | The same | Access log off |
| `pingora` | [`pingora/`](pingora/src/main.rs), the smallest proxy that the Pingora library allows | The same version of the library as Arkgate, no filter, no log |
| `krakend` | KrakenD Community Edition | Two endpoints with `no-op` encoding, all headers and query strings passed |
| `go-proxy` | [`tools/coraza-diff/proxy`](../coraza-diff/proxy/main.go) without rules | The reverse proxy of the Go standard library |
| `arkgate-crs` | Arkgate | The imported Core Rule Set, paranoia level 1 |
| `coraza-crs` | Coraza 3 inside the Go proxy above | The whole rule set, paranoia level 1 |
| `modsecurity-crs` | ModSecurity 3 inside NGINX | The same directives and the same rule set as Coraza |
| `arkgate-crs-repeated` | Arkgate with the rules | The load repeats its bodies, which shows what the memory of clean values is worth |

## Run it

Use a machine that is made for the run and deleted after it, with eight
CPUs if it can have them. The install script wants Debian 12 on amd64 and
root, installs packages, and builds
ModSecurity from its release, which takes about ten minutes on four CPUs.

```sh
sh tools/compare/install.sh
ulimit -n 65536
python3 scripts/compare.py /opt/arkgate-compare/crs
```

`--quick` runs one short round to see that every program starts.
`--rounds 5` changes the number of rounds, and `--only arkgate,nginx`
measures a part. The result is in `reports/compare/`: `report.md`,
`summary.json`, `runs.json`, and the raw answer of the load generator for
every step in `raw/`.

A program that is not installed is left out and named at the end of the
report. The optional `compare` job of the pipeline of the project runs the quick form with
the programs that the runner can install as packages, to check the script
and not to measure.

## Ask it from another machine

`--serve` starts every program and leaves it running, for a client on
another machine:

```sh
python3 scripts/compare.py /opt/arkgate-compare/crs --serve
```

The programs listen on the private address of the machine (`--bind` names
another one), on fixed ports from 19000 in the order of the table above,
and the upstream of each stays on loopback. Arkgate refuses a listener
without mutual TLS on an address that is not private, so the way from
outside is what the provider of the machine puts in front of the ports: a
tunnel, a balancer or a forwarded port. The script prints a line with the
name and the port of each program, writes `reports/compare/serve.json`,
and stops everything when it gets `SIGTERM`.

[`scripts/compare-remote.py`](../../scripts/compare-remote.py) is the
client. It needs Python 3 and a file that names the address of each
program as the client reaches it:

```json
{"direct": "http://192.0.2.10:19000", "arkgate": "http://192.0.2.10:19001", "arkgate-crs": "http://192.0.2.10:19007"}
```

```sh
python3 scripts/compare-remote.py targets.json --requests 300
python3 tools/compare/corpus.py /opt/arkgate-compare/crs > corpus.json
python3 scripts/compare-remote.py targets.json --corpus corpus.json --workers 4
```

- `--requests` asks every program in turn, one request at a time on a
  connection that stays open, and gives the median, the 90th and the 99th
  percentile for each, with the median of the difference to `direct` in
  the same turn. Over the internet the time is the time of the network,
  and the difference between two programs is smaller than what the
  network adds from one request to the next. It shows that a program
  works over a real connection. It is not a measurement of its speed.
- `--corpus` sends every request of the regression tests of the Core Rule
  Set to the upstream alone and to the three programs with the rules.
  [`corpus.py`](corpus.py) makes the file from a checkout of the rule set
  and needs PyYAML. A request counts when the upstream alone answered it
  with 200: what the way stopped says nothing of a program. A program
  stopped a request when it answered with an error. A request without an
  answer is sent again, `--tries` times in all.
- `--as-written` sends the requests as the corpus has them. Use it for a
  plain TCP address of a program. Without it the `Host` header is the
  name of the target, which an HTTP ingress needs.

Some requests of the corpus look like attacks. Send them only to programs
that you run yourself, over a way whose owner allows such tests.

## How it measures

- The load generator is open loop: it sends at the given rate whether or
  not the answers come back, and it measures latency from the time a
  request was due. A program that falls behind shows it.
- On a machine with eight CPUs or more, the program has four CPUs to
  itself, and the upstream and the load generator have two each. With
  fewer CPUs all three share all of them, the report says which, and the
  rates that held then vary a lot between rounds.
- Every part of the measurement starts a new upstream and a new copy of
  the program, so what an overload leaves behind does not reach the next
  part.
- The order of the programs rotates between the rounds. The report gives
  the median of the rounds with the lowest and the highest round.
- CPU time and memory are read from `/proc` for the whole process tree of
  the program.
- With the rules, every request carries values that no earlier request
  carried. Arkgate remembers the values that it found clean, and a load
  that repeats itself would measure that memory.

## What it does not show

The load comes over loopback from the same machine, and the row `direct`
shows where the load generator and the upstream themselves stop. One
machine, one kernel and one request mix are not a sizing estimate. The rule engines do not do the same work, see the report for
what each of them loads.
