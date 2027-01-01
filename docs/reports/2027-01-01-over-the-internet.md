# Arkgate over the internet, 2027-01-01

Question: does Arkgate do over real connections, from clients far away,
what it does on loopback, and how does it stand next to the other programs
of the [comparison](2026-12-31-comparison.md) when a client on another
machine asks them?

Answer: yes for everything that reached it. The test kit passed all 287
steps beside the proxies, 281 from a machine in another country and 273
from a laptop on another continent, and every step that failed was
answered or changed by what stood between the kit and the proxy, or
counted on a client that is near. The proxy knew two real clients apart
by their addresses and held one while it served the other. Next to the
other programs, Arkgate added about a third of a millisecond to a request
as a plain proxy and 1.1 to 1.5 milliseconds with the Core Rule Set,
where Coraza added 1.9 to 6.3 and ModSecurity 2.5 to 4.5, each with up to
a millisecond of doubt from the way. With the
requests of the regression tests of the rule set, Arkgate and Coraza gave
the same verdict on every request but the ones that Arkgate refuses
before any rule.

**Read this first.** No machine here had a public address of its own.
Every way from outside went through something of the provider of the
machine: an HTTPS edge with a filter of its own, or a plain TCP tunnel.
The clients were real: two rented machines in Europe and a laptop on a
home connection in Asia, each with its own public address. The times are
from one run on shared machines, and they say that the programs work over
a real connection. They are not a measurement of speed: for that see the
comparison on one machine.

## Where

| Name | What it is |
| --- | --- |
| Server | A rented virtual machine in the east of the United States, 4 vCPU and 8 GiB, Ubuntu 26.04 on x86_64, Docker 29.1.3. It ran the `dev` profile of Docker Compose from `main` at `eed678f`, started from empty volumes |
| Comparison machine | A rented machine in the same place, 4 vCPU and 8 GiB, Debian 12 on x86_64, kernel 7.0. Set up by `tools/compare/install.sh`. Built twice, because the first one was deleted before the rules part ran |
| Sandbox | A sandbox of a second provider in Belgium, 2 cores and 8 GiB, Debian 12 on a gVisor kernel. It ran the binaries that the comparison machine built, which arrived with a SHA-256 that was checked |
| Client A | A rented machine in England, 2 vCPU and 4 GiB, Debian 12, Python 3.11 |
| Client B | A rented machine in France, the same size. It took the place of client A for the rules part and for the times over TCP |
| Laptop | macOS on a home connection in Indonesia. A client only |
| Edge | The HTTPS front of the first provider, a content delivery network. It ends TLS, writes its own `Host` header, cleans the path, answers some requests itself, and tells the origin the address of the client in a header. The server and the comparison machine were reached through it |
| Tunnel | A plain TCP address of the second provider for each port of the sandbox. Nothing reads the bytes on the way |

Versions: Arkgate 0.1.0-dev, NGINX 1.22.1, KrakenD 3.0.8, ModSecurity
3.0.19 with its NGINX connector 1.0.6, Coraza 3 in the Go proxy of this
repository, Pingora 0.9.1, Core Rule Set at revision `b9818c37`. Arkgate
imported 206 rules of it at paranoia level 1.

Every machine was made for the run and deleted after it. No key of any
service was on one, and only synthetic data. The requests that look like
attacks went to programs of our own.

## The test kit

The kit ran every case against the two proxies of the `dev` profile,
which count together.

| From | Way | Passed | Failed |
| --- | --- | --- | --- |
| The server itself | Loopback | 287 | 0 |
| Client A | Edge, TLS, each proxy at a name of its own (`-tls -target2`) | 281 | 6 |
| Laptop | The same | 273 | 14 |

One change was made on the server for the two runs from outside: the
`trust` block of the policy also took the header `X-Demo-Client` from the
address of the edge. Without it the proxy ignores that header from a peer
that it does not trust, which is right, and all steps are one client.

The six steps that failed from both places:

| Steps | What happened |
| --- | --- |
| 2 of `agents` | The proxy answered `403`. The edge writes its own `Host` header, and a signature of an agent covers the host that the agent asked for |
| 1 with the Log4j text in a header | The edge answered `403` with a page of its own. The request did not reach the proxy |
| 3 of `strict-http` | The edge answered `403` to a request that two servers could read differently, where the proxy answers `400` |

Eight more steps failed from the laptop, all of the case `challenge`. A
request took about a second from there. The audit records show the input
`rhythm` beside the trap inputs for that client: it reached the steps
`slow` and `respond` of the ladder earlier than the case counts on, and
the proxy answered it by itself, reason `SCORE_ANSWER`, where the case
expects the request for work. The proxy did what the policy says. The
case is made for requests that follow each other at once, and
[the guide of the kit](../../testkit/README.md#from-another-machine) says
so now.

## The address of a real client

A third proxy on the server, with the same image and a policy that takes
the client address from the header of the edge, and only from the address
of the edge. Client A and the laptop asked it through the edge.

| Check | Result |
| --- | --- |
| The client in the audit record | The public address of each client, with the ingress named and the edge as the peer |
| `X-Forwarded-For`, `X-Demo-Client`, `X-Real-IP` and `Forwarded` with other addresses, from the laptop | Ignored. The record has the real address |
| The header of the edge itself, written by the client | The edge answered `403`. The request did not reach the proxy |
| Nine sign-ins from each client | `200` four times and then `429` with `LOGIN_LIMIT`, for each client alone |
| Client A reads the decoy file and uses the key in it | The decoy is answered, reason `TRAP_DECOY`. The key gets `404`, reason `TRAP_CREDENTIAL`, and the score of the client goes to 102 |
| Client A asks for the shop after that | `429` with `SCORE_HOLD`, three times |
| The laptop asks for the shop in the same minute | `200`, twice |

The field `country` of the records was empty: the `dev` profile ships a
demo database with no real networks in it.

## Time for a request

`scripts/compare-remote.py` asked every program in turn, one request at a
time on a connection that stays open, 300 turns for each kind of request
after 5 turns to warm up. `get` is a GET with a query, `post-1k` a POST
with a body of 1 KiB. The last two columns are the difference to `direct`
in the same turn: its median, and the range of the middle half.

From client B to the sandbox over the tunnels, about 36 ms for a request:

| Kind | Program | Median ms | 90% | 99% | Over `direct` | Middle half |
| --- | --- | --- | --- | --- | --- | --- |
| get | `direct` | 36.4 | 36.7 | 37.1 | | |
| get | `arkgate` | 36.7 | 37.0 | 37.3 | +0.3 | +0.2 to +0.5 |
| get | `nginx` | 36.9 | 37.2 | 37.6 | +0.5 | +0.3 to +0.7 |
| get | `nginx-no-log` | 36.0 | 36.2 | 36.7 | -0.4 | -0.6 to -0.3 |
| get | `pingora` | 35.6 | 35.8 | 36.4 | -0.8 | -1.0 to -0.6 |
| get | `krakend` | 36.4 | 36.7 | 42.0 | -0.0 | -0.3 to +0.2 |
| get | `go-proxy` | 36.7 | 36.9 | 37.9 | +0.2 | +0.0 to +0.4 |
| get | `arkgate-crs` | 37.5 | 38.0 | 38.8 | +1.1 | +0.9 to +1.4 |
| get | `coraza-crs` | 38.3 | 38.8 | 40.3 | +1.9 | +1.7 to +2.2 |
| get | `modsecurity-crs` | 39.0 | 39.9 | 40.4 | +2.5 | +2.4 to +2.9 |
| post-1k | `direct` | 35.9 | 36.5 | 37.0 | | |
| post-1k | `arkgate` | 36.3 | 36.9 | 37.3 | +0.3 | +0.2 to +0.5 |
| post-1k | `nginx` | 36.5 | 37.1 | 38.7 | +0.5 | +0.4 to +0.7 |
| post-1k | `nginx-no-log` | 35.5 | 36.1 | 37.2 | -0.5 | -0.6 to -0.3 |
| post-1k | `pingora` | 35.1 | 35.7 | 36.1 | -0.8 | -1.0 to -0.7 |
| post-1k | `krakend` | 35.9 | 36.5 | 41.5 | -0.1 | -0.2 to +0.1 |
| post-1k | `go-proxy` | 36.2 | 36.8 | 38.1 | +0.2 | +0.1 to +0.4 |
| post-1k | `arkgate-crs` | 37.4 | 38.1 | 38.5 | +1.5 | +1.4 to +1.7 |
| post-1k | `coraza-crs` | 42.2 | 43.2 | 47.2 | +6.3 | +6.1 to +6.6 |
| post-1k | `modsecurity-crs` | 40.4 | 41.1 | 42.5 | +4.5 | +4.4 to +4.6 |

Every program answered all 300 requests of each kind. Two programs are
faster than no proxy at all, by up to 0.8 ms and in every turn. That
cannot be the program: each port has a tunnel of its own, and the tunnels
differ by about that much. So a difference under one millisecond in this
table is the way and says nothing of a program. What is larger than that
is the three programs with the rules.

From client A to the comparison machine through the edge, about 300 ms
for a request:

| Kind | Program | Median ms | 90% | 99% | Over `direct` | Middle half |
| --- | --- | --- | --- | --- | --- | --- |
| get | `direct` | 302.9 | 339.2 | 372.8 | | |
| get | `arkgate` | 307.3 | 342.1 | 376.9 | +2.2 | -14.7 to +24.2 |
| get | `nginx` | 304.6 | 344.7 | 378.0 | +3.9 | -16.2 to +23.3 |
| get | `nginx-no-log` | 305.3 | 342.4 | 391.6 | +2.3 | -13.9 to +18.3 |
| get | `pingora` | 305.4 | 340.2 | 362.1 | +3.0 | -13.7 to +18.2 |
| get | `krakend` | 306.2 | 346.6 | 386.1 | +3.9 | -16.4 to +23.7 |
| get | `go-proxy` | 308.1 | 353.1 | 384.9 | +6.7 | -14.6 to +29.7 |
| get | `arkgate-crs` | 309.0 | 345.9 | 386.4 | +4.8 | -12.2 to +25.7 |
| get | `coraza-crs` | 311.4 | 346.5 | 378.9 | +8.4 | -9.1 to +29.5 |
| get | `modsecurity-crs` | 312.1 | 353.8 | 392.3 | +9.5 | -10.0 to +30.5 |
| post-1k | `direct` | 301.1 | 342.0 | 373.4 | | |
| post-1k | `arkgate` | 301.5 | 345.4 | 600.8 | -0.2 | -17.7 to +24.3 |
| post-1k | `nginx` | 304.5 | 344.6 | 443.9 | +3.8 | -14.9 to +25.7 |
| post-1k | `nginx-no-log` | 304.7 | 346.0 | 575.5 | +3.7 | -9.0 to +23.4 |
| post-1k | `pingora` | 305.9 | 346.3 | 629.6 | +4.2 | -17.6 to +30.6 |
| post-1k | `krakend` | 304.2 | 343.2 | 386.6 | +3.8 | -12.2 to +21.0 |
| post-1k | `go-proxy` | 307.3 | 344.2 | 395.5 | +6.5 | -10.9 to +29.4 |
| post-1k | `arkgate-crs` | 308.1 | 348.1 | 628.6 | +5.9 | -11.9 to +30.5 |
| post-1k | `coraza-crs` | 310.8 | 357.7 | 639.7 | +12.3 | -6.3 to +30.7 |
| post-1k | `modsecurity-crs` | 313.7 | 355.8 | 401.6 | +12.9 | -3.5 to +35.5 |

One `post-1k` request to `arkgate-crs` and one to `modsecurity-crs` got no
answer in 20 seconds. All others were answered with `200`. The middle
half of every difference is 30 to 45 ms wide and has zero in it: on this
way the network decides, and no order of the programs can be read from
the table.

## The regression tests of the Core Rule Set

`tools/compare/corpus.py` made 2768 requests from the tests of the rule
set for rules of paranoia level 1: 2205 whose rule must match and 563
whose rule must not. Client B sent each to the upstream alone and to the
three programs with the rules. A request counts when the upstream alone
answered `200`. A program stopped a request when it answered with an
error.

Two ways: through the edge to the comparison machine, where the edge
writes the `Host` header, and over the tunnels to the sandbox, where
every request arrived as the test has it.

| | Edge | Tunnel, as written |
| --- | --- | --- |
| Requests that count, of 2768 | 2754 | 2761 |
| Never answered after three tries | 1 | 1 |
| **Rule must match** | 2195 | 2202 |
| Stopped by `arkgate-crs` | 2053, of them 21 not with `403` | 2048, of them 40 not with `403` |
| Stopped by `coraza-crs` | 2049 | 2042 |
| Stopped by `modsecurity-crs` | 2086 | 2079 |
| The same verdict from all three | 2126 | 2131 |
| Stopped by none | 91 | 103 |
| Only ModSecurity stopped it | 51 | 51 |
| Only ModSecurity passed it | 14 | 14 |
| Only Arkgate stopped it | 4 | 6 |
| Only Coraza stopped or passed it | 0 | 0 |
| **Rule must not match** | 559 | 559 |
| Stopped by `arkgate-crs` | 83, of them 9 with `400` | 88, of them 15 with `400` |
| Stopped by `coraza-crs` | 75 | 77 |
| Stopped by `modsecurity-crs` | 99 | 102 |
| The same verdict from all three | 527 | 522 |
| Only ModSecurity stopped it | 24 | 24 |
| Only Arkgate stopped it | 8 | 11 |
| One program alone passed it | 0 | 2, see below |

What the differences are:

- **Arkgate and Coraza.** On the way through the edge there is no request
  that one of the two stopped with its rules and the other passed. Every
  difference between them is a request that Arkgate answered with `400`
  before any rule, because it does not take a request that two servers
  could read differently: 12 through the edge and 17 over the tunnel,
  among them the tests of rules 920250, 920260 and 920420. Over
  the tunnel there is one more, a test of rule 920100: Arkgate passed it
  and the two others answered `403`, and for another test of that rule
  Arkgate and ModSecurity answered `400` and Coraza passed it. Those two
  were not looked into.
- **Only ModSecurity stopped it**, 75 requests on each way, 51 and 24. All
  have an XML body, and all but one are tests of the rules 944100 to
  944130. The
  rule set reads the values of XML attributes only with an option that
  all three setups leave off, as the rule set ships it, see
  [docs/crs.md](../crs.md#xml-attribute-values). ModSecurity stopped all
  of them, also the 24 that the tests say must not match, so it did not
  tell where in the document the text stood. Why was not looked into.
- **Only ModSecurity passed it**, 14 requests: tests of 933110, 933220 and
  944140, which are about the names of uploaded files.
- **Stopped by none.** A test says that its rule matches. A program stops
  a request when the score of all rules reaches the threshold, and one
  rule of the 920 family alone stays under it. The client sees a status
  and no log, so it cannot tell a rule that did not match from one that
  matched and was not enough. `scripts/crs-report.py` reads the log of
  Arkgate and is the measure of that.
- **A rule that must not match and a request that is stopped.** The test
  speaks of one rule. Another rule can stop the request, and all three
  programs stopped the same 75 or so.

A way over the internet loses connections. An earlier run from the laptop
with 16 connections at one time lost about 6 of 100 for each program, at
random, and its counts were thrown away. The script now sends a request
without an answer again, three times in all, and says how many needed
that: one request for each program on each way in the runs above.

## What the run changed

| Found | What | State |
| --- | --- | --- |
| Starting Arkgate on a machine with a public port | `arkgate serve` said `cannot load process configuration` and nothing else for a listener without mutual TLS on an address that is not private. The rule is right, and nobody could tell which rule it was | The command now says the reason when a check refuses a file that the parser could read. A message of the parser stays hidden, because it can repeat a part of the file |
| The kit from another machine | The kit could name a second port and no second address | `-target2` |
| The kit from far away | The case `challenge` counts on requests that follow each other at once | Written down in the guide of the kit. The case is not changed |
| An ingress that writes its own `Host` | A signed agent is refused behind it, because the signature covers the host | Written down in the guide of the kit. Arkgate has no setting for it |
| Asking the programs of the comparison from elsewhere | The comparison ran on loopback alone | `scripts/compare.py --serve`, `scripts/compare-remote.py` and `tools/compare/corpus.py` |

## Limits

- One run of each part, on shared machines, with one client at a time.
  No part says how much load a program carries.
- No way without something of a provider in it. Through the edge the
  proxy never saw the TLS of a client, HTTP/2 or a request that the edge
  refuses, so the cases `shapes` and `strict-http` say less there than on
  loopback. The tunnel carries plain TCP, and the kit did not run over
  it.
- The comparison machine and the sandbox are different machines with
  different kernels. The two tables of times are not to be compared with
  each other.
- The times over the tunnels carry a difference between the tunnels of
  up to a millisecond that cannot be taken out.
- The rules part reads statuses. It does not say which rule stopped a
  request.
- The client for the rules part and for the times over the tunnels was
  client B, the client for the kit and the times through the edge was
  client A.
