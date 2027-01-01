# Arkgate next to other proxies and rule engines, measured on 2026-12-31

This is the first measurement of Arkgate against other programs. It ran on
one rented Linux machine, over loopback, with
[`scripts/compare.py`](../../scripts/compare.py) and the parts in
[`tools/compare`](../../tools/compare/README.md). Read
[What the numbers do not say](#what-the-numbers-do-not-say) before quoting
anything from here.

## In short

- **Without rules Arkgate is not the cheapest proxy.** At 5000 requests per
  second it used 0.196 ms of CPU for a request, NGINX 0.128 ms, the smallest
  proxy that the Pingora library allows 0.186 ms, the reverse proxy of the
  Go standard library 0.326 ms and KrakenD 0.337 ms. Arkgate costs about
  one and a half times NGINX and about the same as plain Pingora, which it
  is built on.
- **The highest rate that each program held does not separate them.** The
  upstream without any proxy held between 4000 and 16000 requests per
  second from round to round, so the load generator and the upstream were
  the limit. Arkgate held 4000 in the median round, NGINX and plain Pingora
  8000, and the ranges overlap. Nothing here shows Arkgate ahead of NGINX
  in plain proxying.
- **With the Core Rule Set at paranoia level 1, the three engines refused
  the same attacks of the test kit and passed the same harmless requests.**
  The cost differs by a lot, and almost all of the difference is in request
  bodies: Arkgate used 2.3 ms of CPU for a request of the mix, Coraza 45 ms
  and ModSecurity 103 ms. On a request without a body the three are 2.5 ms,
  4.9 ms and 8.9 ms at the median.
- **The engines do not load the same rules,** and the bodies of this load
  are the hard case for an engine that runs every rule over every value.
  Both are explained below, and both favour Arkgate.

## What ran

| | |
| --- | --- |
| Machine | A rented virtual machine with 8 CPUs (Intel Xeon E-2386G, 3.50 GHz, one thread per core as the machine reports it) and 32 GiB, Debian 12.15, kernel 7.0.0-38 |
| Use of the CPUs | The program under test on CPUs 0 to 3, the upstream on 4 and 5, the load generator on 6 and 7 |
| Arkgate | 0.1.0-dev built from commit `c2809ba` with Rust 1.101.0, release profile |
| NGINX | 1.22.1 of Debian, `worker_processes 4`, keepalive to the upstream. `nginx` writes an access log to a file, `nginx-no-log` does not |
| Pingora | [`tools/compare/pingora`](../../tools/compare/pingora/src/main.rs): Pingora 0.9.1 from crates.io with no filter and no log |
| KrakenD | Community Edition 3.0.8, two endpoints with `no-op` encoding |
| Go proxy | [`tools/coraza-diff/proxy`](../../tools/coraza-diff/proxy/main.go) without rules, Go 1.27.5 |
| Coraza | 3.8.1 inside the Go proxy above |
| ModSecurity | 3.0.19 with the NGINX connector 1.0.6, both built from the tags of their projects, inside the NGINX above. The ModSecurity 3.0.9 of Debian 12 does not read this rule set |
| Rule set | OWASP CRS 4.25.2 at commit `b9818c37`, paranoia level 1, request bodies up to 128 KiB inspected, response bodies not |
| Rounds | 3, with the order of the programs rotated |

The checksums of the binaries are in
[`sums.txt`](2026-12-31-comparison/sums.txt).

The load is the mix of [`tools/bench`](../../tools/bench/main.go): 66.5% GET
requests, 19.25% POST with a JSON body of 1 KiB, 7.5% with 16 KiB, 2% with
60 KiB, and 4.75% attacks (SQL injection and cross-site scripting). A body
is a JSON array of objects with three fields each, so 16 KiB hold about 780
values and 60 KiB about 2900. With rules, every request carries values that
no earlier request carried, except in the row `arkgate-crs-repeated`.

The load generator is open loop and measures from the time a request was
due. A request waits 2 seconds for its answer, and 30 seconds in the part
"what one request costs". A step of a ladder runs 10 seconds after 10
seconds of load that is not measured, and it holds when every request is
answered with 200 and p99 is at most 50 ms.

## Without rules

Median of three rounds, lowest and highest round in brackets. `direct` is
the upstream without a proxy.

At 5000 requests per second:

| Program | p50 ms | p99 ms | CPU ms per request | Peak memory MiB |
| --- | ---: | ---: | ---: | ---: |
| direct | 0.670 | 24.391 (4.273 to 49.651) | n/a | n/a |
| arkgate | 0.430 (0.385 to 0.889) | 3.620 (3.345 to 678.783) | 0.196 (0.184 to 0.333) | 35.2 (34.5 to 187.8) |
| nginx | 0.512 | 9.173 (4.133 to 11.204) | 0.128 (0.112 to 0.139) | 45.8 (44.9 to 46.7) |
| nginx-no-log | 0.512 | 5.846 (5.106 to 30.437) | 0.106 (0.085 to 0.126) | 46.3 (46.0 to 47.5) |
| pingora | 0.551 | 5.991 (5.291 to 7.462) | 0.186 (0.177 to 0.198) | 16.1 (15.2 to 18.6) |
| krakend | 0.789 | 57.305 (8.721 to 64.347) | 0.337 (0.330 to 0.379) | 90.2 (68.3 to 94.6) |
| go-proxy | 0.894 | 28.684 (18.260 to 50.084) | 0.326 (0.303 to 0.358) | 50.6 (39.8 to 60.1) |

No program left a request without an answer at 1000, 5000 or 10000 requests
per second.

- In one of the three rounds Arkgate had a p99 of 679 ms and a peak of
  188 MiB at 5000 requests per second. The other two rounds were 3.3 ms and
  3.6 ms with 35 MiB. NGINX and plain Pingora had no such round. What
  happened in that round is not known.
- At 10000 requests per second the p99 of every program, and of the
  upstream alone, was between 27 ms and 892 ms in the median round, and the
  rounds differ by a factor of ten and more. That rate is past what the two
  CPUs of the load generator and the two of the upstream carry evenly, so
  the row says little about the programs. It is in the
  [full report](2026-12-31-comparison/report.md).

The highest rate that held, with the steps 2000, 4000, 8000, 12000, 16000,
24000 and 32000:

| Program | Whole mix |
| --- | ---: |
| direct | 8000 (4000 to 16000) |
| arkgate | 4000 (4000 to 12000) |
| nginx | 8000 (4000 to 8000) |
| nginx-no-log | 8000 (2000 to 16000) |
| pingora | 8000 (4000 to 12000) |
| krakend | 4000 (2000 to 4000) |
| go-proxy | 4000 (4000 to 8000) |

The upstream alone moves between 4000 and 16000, so this ladder measures
the load generator and the upstream as much as the programs.

## With the Core Rule Set

### The same answers

Every engine refused the 13 attack steps of the test kit cases `sqli`,
`xss` and `other-attacks` and passed the 6 steps of the case `harmless`. No
attack request of the load reached the upstream behind any of them.

That is all this report says about detection. It is 19 requests and two
kinds of attack in the load. Arkgate runs 206 rules that it translated from
the rule set, and Coraza and ModSecurity load the whole rule set, see
below.

### What one request costs

At 20 requests per second, where no engine falls behind, with 30 seconds to
answer. p50 in ms, median of three rounds with the lowest and the highest
round:

| Kind of request | arkgate-crs | coraza-crs | modsecurity-crs |
| --- | ---: | ---: | ---: |
| GET | 2.45 (2.41 to 2.47) | 4.86 (4.08 to 5.28) | 8.90 (4.31 to 9.13) |
| POST, 1 KiB of JSON | 2.68 (2.61 to 2.85) | 26.84 (23.53 to 31.24) | 39.69 (17.32 to 44.81) |
| POST, 16 KiB of JSON | 5.22 (5.16 to 5.47) | 289.88 (282.17 to 300.99) | 533.80 (221.74 to 560.21) |
| POST, 60 KiB of JSON | 12.50 (12.35 to 12.90) | 416.19 (413.91 to 507.72) | 2003.45 (824.62 to 2078.83) |
| SQL injection | 2.24 (2.13 to 2.43) | 3.63 (3.23 to 4.39) | 6.11 (2.97 to 6.22) |
| Cross-site scripting | 2.05 (1.91 to 2.09) | 4.16 (3.68 to 4.35) | 7.17 (3.43 to 7.52) |

| | arkgate-crs | coraza-crs | modsecurity-crs |
| --- | ---: | ---: | ---: |
| CPU ms per request of the mix | 2.275 (2.075 to 2.400) | 45.475 (45.000 to 48.625) | 102.700 (42.300 to 105.950) |
| Peak memory MiB at 50 requests per second | 122.6 | 670.3 (652.6 to 852.5) | 207.1 |

ModSecurity was about 2.4 times faster in one round than in the other two,
on every kind of request. The cause is not known, so the table shows the
whole range.

When the load repeats its bodies, Arkgate needs 1.8 ms of CPU for a request
of the mix (1.0 to 2.0) and 4.5 ms at the median for the body of 60 KiB,
because it remembers the values that it found clean. A real site is
somewhere between the two rows.

### At a fixed rate

| Rate | Program | p50 ms | p99 ms | Requests without an answer in 2 seconds |
| ---: | --- | ---: | ---: | --- |
| 50 | arkgate-crs | 2.686 | 17.281 (15.059 to 20.586) | 0 of 1000 in each round |
| 50 | coraza-crs | 5.947 (4.860 to 12.538) | 635.020 (493.307 to 839.226) | 0 of 1000 in each round |
| 50 | modsecurity-crs | 7.542 in the one round that answered | 1102.697 in that round | 1000, 1000 and 0 of 1000 |
| 500 | arkgate-crs | 2.501 (2.154 to 2.706) | 32.718 (18.995 to 34.167) | 0 of 10000 in each round |
| 500 | coraza-crs | 915.968 (782.020 to 1217.806) | 1955.172 | 9393, 9291 and 9252 of 10000 |
| 500 | modsecurity-crs | 340.889 in the one round that answered | 1407.384 in that round | 10000, 10000 and 9688 of 10000 |

In two rounds ModSecurity answered nothing at 50 requests per second. At
103 ms of CPU for a request of this mix, 50 requests per second ask for
more than five CPUs, and NGINX has four workers here. So the queue grows
during the 10 seconds before the measurement, and every answer comes after
the 2 seconds that a request waits. In the round where ModSecurity was
faster, it answered all of them.

### The highest rate that held

| Program | Whole mix | GET and POST of 1 KiB | GET only |
| --- | ---: | ---: | ---: |
| arkgate-crs | 2000 (1000 to 2000) | 2000 (2000 to 4000) | 2000 (2000 to 4000) |
| coraza-crs | 0 (0 to 0) | 0 (0 to 100) | 500 (200 to 1000) |
| modsecurity-crs | 0 (0 to 0) | 0 (0 to 100) | 200 (200 to 200) |
| arkgate-crs-repeated | 3000 (3000 to 4000) | 2000 (500 to 4000) | 2000 (2000 to 4000) |

Zero means that the first step did not hold: 25 requests per second for the
whole mix and 100 for the others. Coraza and ModSecurity answered every
request of those first steps, with one exception of 3 and one of 7 requests
for ModSecurity. They did not hold because a body of 16 KiB alone takes
longer than the 50 ms that p99 may be.

## What the numbers do not say

- **The engines do not run the same rules.** `arkgate import-crs` turned 206
  rules of paranoia level 1 into its own program and left out 49 that it
  cannot translate yet: 42 rules and 7 that read a `TX` variable. Coraza and
  ModSecurity load every rule of the rule set and skip at run time what is
  above the level. Arkgate does less work, and it sees less. The
  [gap report](2026-12-20-crs-gap.md) and
  [docs/crs.md](../crs.md) say what is missing. A comparison of detection
  needs the replay corpus of the rule set against all three, which this is
  not.
- **The bodies are the hard case.** An engine that runs every rule over
  every argument pays for each of the 780 values of a 16 KiB body. Arkgate
  scans a value once for all rules. A site whose requests are mostly GET or
  small forms sees the first rows of the cost table, where the three are
  within a factor of four, and not the factor of 20 to 45 of the mix.
- **Nothing is tuned.** Every program runs with the settings that its
  documentation starts with. Coraza runs inside a small Go proxy of this
  repository, not inside Caddy or another server that people run it in.
  ModSecurity has no cache and no tuning of PCRE. Somebody who knows one of
  these programs well can make it faster than it is here.
- **One machine, loopback, three rounds.** There is no network between the
  load and the program, the machine is rented and its neighbours are not
  known, and three rounds leave wide ranges at high rates. The numbers are
  not a sizing estimate. The [sizing guide](../sizing.md) is.
- **Plain Pingora is not Arkgate without rules.** The row `pingora` uses
  the library from crates.io. Arkgate uses its own copy of one of its
  crates with a change, and does
  strict checks of every request, an audit record and metrics.
- **Speed is one reason among several.** NGINX has been run at every scale
  for twenty years, Coraza and ModSecurity run the rule set that they were
  written for, and KrakenD does things that Arkgate does not.
  [COMPARISONS.md](../../COMPARISONS.md) says when each of them is the
  better choice.

## The files

- [`report.md`](2026-12-31-comparison/report.md): every table that the
  script wrote, also for 1000 and 10000 requests per second and the step
  that did not hold in each round.
- [`summary.json`](2026-12-31-comparison/summary.json) and
  [`runs.json`](2026-12-31-comparison/runs.json): the same as data.
- [`raw.tar.gz`](2026-12-31-comparison/raw.tar.gz): the result of every one
  of the 336 load runs as the load generator wrote it.
- [`first-run-4-cpus.md`](2026-12-31-comparison/first-run-4-cpus.md): an
  earlier run on a machine with 4 CPUs (AMD Ryzen 7 3800X) that the
  program, the upstream and the load generator shared. Its rates that held
  vary more, and ModSecurity is missing from two of its parts because of a
  mistake in the script that was fixed before the run above. The cost of a
  request agrees with the run above: 2.4 ms of CPU for Arkgate and 43.6 ms
  for Coraza.

## Run it again

```sh
sh tools/compare/install.sh        # Debian 12 on amd64, as root, on a machine made for it
python3 scripts/compare.py /opt/arkgate-compare/crs
```

The whole run takes about an hour and a half on eight CPUs.
[`tools/compare/README.md`](../../tools/compare/README.md) has the details.
