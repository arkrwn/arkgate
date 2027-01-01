# Arkgate next to other tools

This page is for somebody who has to choose. It says what Arkgate is, what
the tools around it are, and when each of them is the better choice. That is
often not Arkgate.

- What is said about other projects comes from their own public pages,
  listed under [Sources](#sources) and checked on 2026-12-31. Those projects
  change. If a line is wrong or old, open an issue or a pull request.
- Speed is one part of a choice and not the first. [Measured](#measured) has
  the numbers of two runs of Arkgate next to NGINX, Pingora, KrakenD, Coraza
  and ModSecurity, with the limits that their reports name.
- The names belong to their owners. Being named here does not mean that a
  project endorses Arkgate or the other way round.

## Arkgate in one paragraph

Arkgate is one binary for Linux that sits in front of HTTP services. It
inspects each request with your own rules and with an import of the OWASP
Core Rule Set, limits rates, checks JWTs, and either passes the request to
one upstream or routes it like a gateway. A rule can run in shadow mode
first. A policy carries its own tests, and with the admin role a change is
proposed by one person and approved by another in a web UI. It is written in
Rust on the Pingora framework. Its license is its own, the
[Arkgate License 1.0](LICENSE): everybody may use, change and pass it on
free of charge, and a written permission is needed to rename it, to offer
it as a service or to earn money from it. It is not an open source license,
so read the [summary](README.md#license) before you build a product or a
service on it.

**Where it stands today.** Version 0.1.0 is a release candidate. No
production traffic has run through it. Many gateway features are
experimental and off by default. The [feature table](README.md#features)
says for each feature whether it is ready, tested or experimental.

## At a glance

| | What it is | Runs by itself | Written in | License |
| --- | --- | --- | --- | --- |
| **Arkgate** | A firewall for HTTP requests and a gateway in one binary, with a web UI | Yes | Rust | [Arkgate License 1.0](LICENSE), source-available |
| **NGINX** (open source) | A web server, reverse proxy, load balancer and cache | Yes | C | BSD-2-Clause |
| **Pingora** | A framework for building your own proxy or gateway | No, you write the program | Rust | Apache-2.0 |
| **KrakenD** (Community Edition) | A stateless API gateway that is configured by a file | Yes | Go | Apache-2.0 |
| **Coraza** | A WAF engine as a library, which reads the rule language of ModSecurity | No, it runs inside a host such as Caddy, a proxy-wasm filter or your Go program | Go | Apache-2.0 |
| **ModSecurity** (version 3) | A WAF engine as a library, the origin of that rule language | No, it runs inside a server through a connector, such as the one for NGINX | C++ | Apache-2.0 |
| **A WAF as a service** | Inspection at the network of a provider, in front of your origin | Run by the provider | Not yours to see | A contract |

## What each one does

"You build it" means that the project gives you the parts and you write the
program. "Not its job" means that the project does not try to do it.

| | Arkgate | NGINX (open source) | Pingora | KrakenD CE | Coraza | ModSecurity |
| --- | --- | --- | --- | --- | --- | --- |
| Reverse proxy and routing | Yes | Yes | You build it | Yes | Not its job | Not its job |
| Serves files as a web server | No | Yes | You build it | No | Not its job | Not its job |
| Rules of the OWASP Core Rule Set | An import of a documented subset at paranoia level 1 | Through a WAF module of another project | You build it | Not its job | Yes, it reads the rule language itself | Yes, it reads the rule language itself |
| Rate limits | Yes, local or shared through Redis | Yes | Parts for it, you wire them | Yes | Not its job | Not its job |
| JWT check | Yes, RS256 | Not in the open source build | You build it | Yes | Not its job | Not its job |
| One answer from several backends | Experimental | With scripting | You build it | Yes, this is its core | Not its job | Not its job |
| A rule that records without blocking | Yes, for each rule | It has no WAF of its own | You build it | Not its job | A detection only mode of the engine | A detection only mode of the engine |
| Tests inside the configuration | Yes, a policy that fails its tests is refused | No | You build it | No | No | No |
| A web UI where a change needs a second person | Yes, with the admin role | No | No | No | No | No |

A cell of another project says what its open source edition documents. A
paid edition or a module of a third party can change the answer.

## Use which one

| Use | If |
| --- | --- |
| **Arkgate** | You want the inspection of requests and the gateway in one process, so that a blocked request never reaches the code that picks an upstream. You want to watch a rule in shadow mode before it blocks. You want a policy that is tested before it is active and a second person for every change that enforces. You run on Linux and can try a young project with synthetic traffic first |
| **NGINX** | You need a web server: files, a cache in front of a site, TLS for many names, and a reverse proxy that has run in production for many years. Add a WAF engine to it when you need one, or put Arkgate behind it |
| **Pingora** | You have Rust engineers and want to write your own proxy, with logic that no configuration file of a product expresses. You get the connections, HTTP and TLS, and everything on top is your code and your responsibility |
| **KrakenD** | Your problem is the shape of an API and not attacks: many backends behind one endpoint, merged and transformed answers, a gateway without state that is set up by one file. For inspection put a WAF in front of it |
| **Coraza** | You want the whole rule language of ModSecurity and the Core Rule Set at any paranoia level, inside a host that you already run, such as Caddy, Envoy through proxy-wasm, or a Go program of your own |
| **ModSecurity** | You already run it with NGINX or Apache and have years of rules and exclusions written for it. Staying is cheaper than a move, and its rule language is the one that the Core Rule Set is written in |
| **A WAF as a service** | You do not want to run servers for this, you need the network of a provider to take very large floods before they reach you, or you need support with a contract today |

## What is different in Arkgate

- **One decision path.** The firewall and the gateway are the same process.
  A request that a rule blocks gets a local answer before the proxy selects
  an upstream.
- **Shadow first.** Every rule and the imported rule set can record what
  they would do. The audit record names the rules that matched and why.
- **A policy is tested before it runs.** A policy has `test` blocks. A
  candidate that does not compile or fails one of them is refused, and the
  running one stays. The same policy in KDL, JSON or TOML has the same hash.
- **Two people for a change.** With the admin role an enforcing change needs
  an editor and an approver, proxies take only signed versions, and every
  step is in an audit log.
- **The order of a journey.** Experimental sequence flows hold the steps of
  a journey through an API, such as a checkout, and refuse a step out of
  order, a step that is tried too often and a path beside the steps.
- **The usual order of an application.** Experimental behavior analysis
  knows which route follows which, proposes that order from your own
  traffic, and sees a client that leaves it while every answer is a 200.
- **A fleet counts as one.** Experimental: several proxies behind a balancer
  can count a client together, so a threshold of the policy means what it
  says however the requests are spread, and a client that one proxy holds
  is held by the others.
- **A memory safe language.** The proxy and the detection are written in
  Rust. That removes one class of faults. It does not make a program correct.

## Measured

Two runs put numbers next to the words above. Both used synthetic requests,
the settings that the documentation of each program starts with, and the
OWASP Core Rule Set 4.25.2 at paranoia level 1 for the three rule engines.
**Read [what the numbers do not say](#what-the-numbers-do-not-say) before
you quote one.**

### As a plain proxy

One machine, loopback, 5000 requests per second, four CPUs for the program
under test. Median of three rounds, from the
[comparison report](docs/reports/2026-12-31-comparison.md):

| Program | p50 ms | p99 ms | CPU ms per request | Peak memory MiB |
| --- | ---: | ---: | ---: | ---: |
| Arkgate | 0.430 | 3.620 | 0.196 | 35.2 |
| NGINX 1.22.1 | 0.512 | 9.173 | 0.128 | 45.8 |
| Pingora 0.9.1, no filter | 0.551 | 5.991 | 0.186 | 16.1 |
| KrakenD CE 3.0.8 | 0.789 | 57.305 | 0.337 | 90.2 |
| Go standard reverse proxy | 0.894 | 28.684 | 0.326 | 50.6 |

Arkgate costs about one and a half times the CPU of NGINX for a request and
about the same as plain Pingora, which it is built on. In one of the three
rounds Arkgate had a p99 of 679 ms, and the cause is not known. The highest
rate that each program held does not separate them: the upstream alone moved
between 4000 and 16000 requests per second from round to round.

### With the Core Rule Set

What one request costs at 20 requests per second, where no engine falls
behind. p50 in ms, median of three rounds, same report:

| Kind of request | Arkgate | Coraza 3.8.1 | ModSecurity 3.0.19 |
| --- | ---: | ---: | ---: |
| GET | 2.45 | 4.86 | 8.90 |
| POST, 1 KiB of JSON | 2.68 | 26.84 | 39.69 |
| POST, 16 KiB of JSON | 5.22 | 289.88 | 533.80 |
| POST, 60 KiB of JSON | 12.50 | 416.19 | 2003.45 |
| SQL injection | 2.24 | 3.63 | 6.11 |
| Cross-site scripting | 2.05 | 4.16 | 7.17 |
| CPU ms per request of the mix | 2.275 | 45.475 | 102.700 |
| Peak memory MiB at 50 requests per second | 122.6 | 670.3 | 207.1 |
| Highest rate that held, whole mix | 2000 | 0 | 0 |
| Highest rate that held, GET only | 2000 | 500 | 200 |

Zero means that the first step of 25 requests per second did not hold with
a p99 of at most 50 ms, because a body of 16 KiB alone takes longer. The
three engines refused the same 13 attack steps of the test kit and passed
the same 6 harmless ones. ModSecurity was about 2.4 times faster in one
round than in the other two.

### Over the internet

One request at a time from a client in another country, about 36 ms away,
300 turns for each kind. What each program adds to a request, as the median
difference to no proxy at all in the same turn, from the
[report of that run](docs/reports/2027-01-01-over-the-internet.md):

| Program | GET, ms added | POST of 1 KiB, ms added |
| --- | ---: | ---: |
| Arkgate | +0.3 | +0.3 |
| NGINX | +0.5 | +0.5 |
| Pingora, no filter | -0.8 | -0.8 |
| KrakenD | -0.0 | -0.1 |
| Go standard reverse proxy | +0.2 | +0.2 |
| Arkgate with the rule set | +1.1 | +1.5 |
| Coraza with the rule set | +1.9 | +6.3 |
| ModSecurity with the rule set | +2.5 | +4.5 |

Each program had a tunnel of its own, and the tunnels differ by up to a
millisecond. So a difference under one millisecond is the way and says
nothing of a program, which is why two rows are below zero. What is larger
than that is the three programs with the rules. Over a second way of about
300 ms the network decided, and no order of the programs can be read there.

### What the numbers do not say

- **The engines do not run the same rules.** Arkgate runs the 206 rules of
  paranoia level 1 that its import translates and leaves out 49. Coraza and
  ModSecurity load every rule of the rule set. Arkgate does less work, and
  it sees less.
- **The bodies are the hard case.** An engine that runs every rule over
  every value pays for each of the 780 values of a 16 KiB body. A site whose
  requests are mostly GET or small forms sees the first rows, where the
  three are within a factor of four.
- **Nothing is tuned.** Somebody who knows one of these programs well can
  make it faster than it is here.
- **One machine, three rounds, rented hardware.** The numbers are not a
  sizing estimate. The [sizing guide](docs/sizing.md) is.
- **No detection comparison.** 19 requests of the test kit say nothing about
  what each engine finds in real traffic.

## What Arkgate does not do

- **It has no production history.** The others in this page have years of
  it. Arkgate has tests, drills and a release candidate.
- **It does not run the whole Core Rule Set.** The import covers a
  documented subset of version 4.25.2 at paranoia level 1.
  [docs/crs.md](docs/crs.md) lists what is skipped. Coraza and ModSecurity
  read the rule language itself, at every level.
- **It is no web server.** It serves no files and is no cache for a site.
- **It does not absorb a flood.** It limits rates and refuses under
  overload. A flood larger than your link or your machines needs a network
  in front of them.
- **It runs on Linux only**, as a container or as a process. There is no
  build for Windows or macOS.
- **It has no paid support.** It is a community project.

## Together, not instead

These tools are not rivals in every setup.

- **Pingora** is the foundation that Arkgate is built on, and it is named in
  [ATTRIBUTION.md](ATTRIBUTION.md).
- **The OWASP Core Rule Set** is where the imported rules come from. They
  are a project of their own and not part of this repository.
- **Coraza** is the reference that the tests of the rule import are compared
  with. Arkgate contains no code of it.
- **KrakenD** can stay behind Arkgate as the gateway.
  [docs/krakend.md](docs/krakend.md) describes an experimental command that
  translates a KrakenD file for those who want one process.
- **NGINX or a provider network** can stay in front of Arkgate for files,
  TLS for many names and floods, with Arkgate as the inspection step before
  the services.

## Sources

Checked on 2026-12-31.

- NGINX: [nginx.org](https://nginx.org/en/), its [license](https://nginx.org/LICENSE)
  and the note on the [JWT module](https://nginx.org/en/docs/http/ngx_http_auth_jwt_module.html)
- Pingora: [github.com/cloudflare/pingora](https://github.com/cloudflare/pingora)
- KrakenD: [krakend.io](https://www.krakend.io/) and
  [github.com/krakend/krakend-ce](https://github.com/krakend/krakend-ce)
- Coraza: [owasp.org/projects/coraza-web-application-firewall](https://owasp.org/projects/coraza-web-application-firewall)
  and [github.com/corazawaf/coraza](https://github.com/corazawaf/coraza)
- ModSecurity: [owasp.org/projects/modsecurity](https://owasp.org/projects/modsecurity)
  and its [connector for NGINX](https://github.com/owasp-modsecurity/ModSecurity-nginx)
- OWASP Core Rule Set: [coreruleset.org](https://coreruleset.org/)
