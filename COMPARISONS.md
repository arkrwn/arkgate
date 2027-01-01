# Arkgate next to other tools

This page is for somebody who has to choose. It says what Arkgate is, what
the tools around it are, and when each of them is the better choice. That is
often not Arkgate.

- What is said about other projects comes from their own public pages,
  listed under [Sources](#sources) and checked on 2026-12-31. Those projects
  change. If a line is wrong or old, open an issue or a pull request.
- Speed is not what this page compares. There is one measurement of Arkgate
  next to NGINX, Pingora, KrakenD, Coraza and ModSecurity, on one machine
  and with the limits that its
  [report](docs/reports/2026-12-31-comparison.md) names. In short: without
  rules Arkgate costs about one and a half times the CPU of NGINX for a
  request and about the same as plain Pingora, and with the Core Rule Set
  it costs far less than Coraza and ModSecurity on requests with large JSON
  bodies, while it runs fewer of the rules. Its own numbers and their
  limits are in the [sizing guide](docs/sizing.md) and the
  [benchmark notes](docs/benchmark.md).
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
