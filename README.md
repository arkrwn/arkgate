<p align="center">
  <a href="docs/assets/arkgate-logo.jpeg"><img src="docs/assets/arkgate-logo.jpeg" width="480" alt="Arkgate"></a>
</p>

<p align="center"><strong>Source-available HTTP firewall and gateway built with Rust and Pingora</strong></p>

<p align="center">
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.95%2B-1b2738" alt="Rust 1.95 or newer"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Arkgate%201.0-d94e3d" alt="Arkgate License 1.0"></a>
</p>

<p align="center">
  <a href="#what-it-does">What it does</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#set-up-the-configuration">Configuration</a> ·
  <a href="#test-it">Test kit</a> ·
  <a href="#features">Features</a> ·
  <a href="https://github.com/arkrwn/arkgate/wiki">Documentation</a> ·
  <a href="https://github.com/arkrwn/arkgate/wiki/Comparisons">Comparison</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="#support">Support</a>
</p>

Arkgate sits between an HTTP client and your services. Run it in front of an
existing gateway or let it select the upstream for each route. You can observe
a rule in shadow mode, inspect its matches in the audit log, then enforce it.
**A blocked request receives a local response before the proxy selects an upstream.**

> [!IMPORTANT]
> **Pre-release, still in development.** Version 0.1.0 is being tested as a
> release candidate. The policy format, the process files and the admin API
> can still change, and nothing in it is guaranteed to be stable in
> production yet. Try it with synthetic data before you put it in front of
> anything that matters. A production cutover has not been done yet.

## Contents

- [What it does](#what-it-does)
- [Quickstart](#quickstart)
  - [Try it with Docker Compose](#try-it-with-docker-compose) in six steps, also [on a Mac](https://github.com/arkrwn/arkgate/wiki/Docker-Compose#on-a-mac)
  - [Test it](#test-it), one feature at a time
  - [Build it from source](#build-it-from-source)
  - [Inspect a policy without starting a server](#inspect-a-policy-without-starting-a-server)
- [Set up the configuration](#set-up-the-configuration)
- [What it needs](#what-it-needs)
- [Write a policy](#write-a-policy)
- [Command reference](#command-reference)
- [Operating boundaries](#operating-boundaries)
- [When to use Arkgate](#when-to-use-arkgate)
- [CRS coverage and verification](#crs-coverage-and-verification)
- [Run the tests of the project](#run-the-tests-of-the-project)
- [Repository map](#repository-map) and [where to read what](#where-to-read-what)
- [Contributing and security](#contributing-and-security)
- [Support](#support)
- [License](#license): what you may do without asking, and what needs a permission
- [Features](#features): what is ready, what is experimental, what is planned

## What it does

A client connects to Arkgate, Arkgate decides, and only a request that it
lets through reaches your application or the gateway behind it. A refused
request gets its answer from Arkgate itself.

| Part | What you get |
| --- | --- |
| **Firewall** | Rules of your own on address, method, host, path, query, headers and JSON fields. The OWASP Core Rule Set, imported. Detection of SQL injection and XSS. Limits on bodies. Rule packs that ship with the build. Every rule can run in shadow mode first: it records what it would do and blocks nothing |
| **Gateway** | Routing by path, method and host to upstreams and pools, with health checks, retries and a circuit breaker. Rate limits, JWT checks, mutual TLS, and the client address only from the peers that you trust |
| **Sequence flows** (experimental) | The steps of a journey through your API, and the order they may happen in: a checkout is start, confirm, submit. A step out of order is refused, whatever its session and however well it is formed. The web UI draws a flow, suggests one from your traffic and tries it before anybody approves it |
| **Behavior analysis and the client score** (experimental) | What a client does over many requests: a walk over object numbers, a script outside the usual order of the routes, one program behind many addresses, a client that maps an API before it attacks anything. One score for each client adds it up, and a ladder of steps answers it: it can watch the client, slow it, ask it for work, answer it with an empty list in the place of the application, or refuse it |
| **Traps and lures** (experimental) | Paths, parameters, headers and cookies that nothing of your application uses, a decoy file with a key that opens nothing, and paths that the proxy plants where only a program looks |
| **Web UI** | Every request with the reason for its decision, analytics, a live map, the rules in the order that they run, and a policy editor in which a change needs a second person |
| **Operation** | One policy model in KDL, JSON or TOML with its own tests inside. A new policy takes effect in seconds without a restart, and a broken one is refused. Signed policy versions, JSON audit records, Prometheus metrics, Docker Compose and a Helm chart |

The [feature table](#features) says for each part whether it is ready,
tested or experimental. Experimental means off unless the policy turns it
on, and free to change.

## Quickstart

### Try it with Docker Compose

You need Docker with Compose, Git and Python 3.9 or later. Docker has to run
before you start: `docker info` shows no error then. On a Mac, open Docker
Desktop or run `colima start`, and read
[On a Mac](https://github.com/arkrwn/arkgate/wiki/Docker-Compose#on-a-mac) once. The
first build compiles Arkgate and takes some minutes.

#### 1. Start it

```sh
git clone https://github.com/arkrwn/arkgate.git
cd arkgate/deploy/compose
docker compose --profile dev up -d --build
```

This starts two proxies with the rules of the OWASP Core Rule Set in front
of a small sample application, a decoy, and the web UI. Everything listens
on loopback only, and everything in it is synthetic.

| Address | What it is | What happens to `GET /deny` |
| --- | --- | --- |
| `https://localhost/` | The web UI | |
| `http://127.0.0.1:18080` | Listener in mode `waf`: everything goes to one upstream | Local 403 |
| `http://127.0.0.1:18081` | Mode `waf+gateway`: the route selects the upstream | Local 403 |
| `http://127.0.0.1:18082` | Mode `gateway`: routing, with the WAF rules off | Reaches the sample application |
| `http://127.0.0.1:18090` | The second proxy, mode `waf`. The two count a client together | Local 403 |

If port 443 is in use, write `ARKGATE_ADMIN_PORT=9443` in front of
`docker compose` and open that port. If port 18080 is in use, set
`ARKGATE_PORT=18088` and pass `-port 18088` to `testkit/test.py`.

#### 2. Sign in

```sh
docker compose --profile dev logs accounts
```

The command prints four accounts with random passwords, made on the first
start. Open `https://localhost/` and sign in as `admin`. The certificate is
self-signed, so the browser warns once.

| Account | What it can do in this profile |
| --- | --- |
| `admin` | Opens every page, also Members, Settings and Integrations, and proposes a change of the policy |
| `editor` | Proposes a change |
| `approver` | Approves a change of somebody else. Nobody approves their own |
| `viewer` | Reads |

#### 3. Send requests

The pages are empty until something asks the proxy. The test kit sends
harmless requests and requests that look like attacks, and compares each
answer with what the case expects. It needs Python only:

```sh
cd ../..
python3 testkit/test.py -target 127.0.0.1 -port 18080
```

The requests of the kit come from this machine, which has no country. Demo
traffic with documentation addresses of 24 countries makes the map move:

```sh
python3 tools/demo/live-map-demo.py drive --port 18080 --seconds 120
```

#### 4. Look at what happened

<a href="docs/assets/web-ui.png"><img src="docs/assets/web-ui.png" alt="The overview page of the web UI: how many requests were allowed, blocked, answered by a rule or sent to the decoy in the last hour, with a chart of that hour"></a>

The overview page. The [admin guide](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#what-the-pages-show) says
what each page of the rail shows. Six of them:

| | |
| --- | --- |
| <a href="docs/assets/web-ui-events.png"><img src="docs/assets/web-ui-events.png" alt="The page Events with the details of a blocked request: the reason in words, the rule that matched, the route and the request"></a><br>**Events:** every request with the reason for its decision | <a href="docs/assets/web-ui-rules.png"><img src="docs/assets/web-ui-rules.png" alt="The page Rules: the rules of each route in the order that they run, each with a switch, its action and the requests that it acted on"></a><br>**Rules:** the rules in the order that they run |
| <a href="docs/assets/web-ui-flow.png"><img src="docs/assets/web-ui-flow.png" alt="The editor of a sequence flow: four steps of a checkout as cards with wires between them, and the settings of the flow next to it"></a><br>**Sequence flows:** the order of the steps of a journey, drawn | <a href="docs/assets/web-ui-scores.png"><img src="docs/assets/web-ui-scores.png" alt="The page Client scores: the clients with the highest scores, each with its stage, the inputs that made the score and what the stage does"></a><br>**Client scores:** who is held, why, and what the hold does |
| <a href="docs/assets/web-ui-map.png"><img src="docs/assets/web-ui-map.png" alt="The page Traffic map: a globe with the countries that requests come from, arcs to the protected site and a list of the source countries"></a><br>**Traffic map:** where requests come from, live | <a href="docs/assets/web-ui-analytics.png"><img src="docs/assets/web-ui-analytics.png" alt="The page Analytics: the requests of a period counted by decision, with filters and groups"></a><br>**Analytics:** the requests of a period, counted and grouped |

Everything in the pictures is synthetic: the requests of the test kit and demo
traffic with documentation addresses. `node tools/demo/readme-shots.mjs` takes
them again from the `dev` profile.

#### 5. Try one protection at a time

`-feature` runs one case: a short story that the kit plays against the
sample shop. The newer protections are experimental.

```sh
python3 testkit/test.py -list                                           # every feature and what it checks
python3 testkit/test.py -target 127.0.0.1 -port 18080 -feature flow     # a checkout in order, then every step out of order
python3 testkit/test.py -target 127.0.0.1 -port 18080 -feature ladder   # a client that is slowed, answered with nothing, then refused
python3 testkit/test.py -target 127.0.0.1 -port 18080 -port2 18090 -feature fleet   # two proxies that count as one
curl -si http://127.0.0.1:18080/welcome     # the planted path, in a comment behind the page
```

The [test kit guide](https://github.com/arkrwn/arkgate/wiki/Test-kit#one-protection-at-a-time) has all
fourteen stories, with what each one plays and the page of the web UI where
you see it afterwards.

#### 6. Stop it, or start again

| Step | Command, in `deploy/compose` |
| --- | --- |
| Start, and build when a file changed | `docker compose --profile dev up -d --build` |
| Show the accounts and their passwords again | `docker compose --profile dev logs accounts` |
| Follow the audit records of the proxy | `docker compose --profile dev logs -f proxy` |
| See what runs | `docker compose --profile dev ps` |
| Stop and keep accounts and policies | `docker compose --profile dev down` |
| Stop and start again from the files | `docker compose --profile dev down -v`, then `up -d --build` |

The [Compose guide](https://github.com/arkrwn/arkgate/wiki/Docker-Compose) has more: the two proxies
that count together, the demo traffic and the `prod` profile.

### Test it

The test kit needs Python only. It sends the requests of a case and compares
each answer with what the case expects:

```sh
python3 testkit/test.py -list                           # the features and what each one checks
python3 testkit/test.py -target 127.0.0.1 -port 18080   # all of them
python3 testkit/test.py -feature sqli                   # one
python3 testkit/test.py -case path/to/my-case.json      # a case file of your own
```

```text
case-sqli.json: SQL injection, blocked by the OWASP rules
  ok    always true condition  [403]
  ok    union select  [403]
  ok    always true condition in a form  [403]
  ok    always true condition in JSON  [403]

4 passed, 0 failed, target 127.0.0.1:18080
```

A wrong answer is marked `FAIL` with the expected one next to it, and the
page Events of the web UI shows the decision and the reason for each
request. The [test kit guide](https://github.com/arkrwn/arkgate/wiki/Test-kit) has every feature, how to
write a case, how to
[change the policy with two accounts and test the change](https://github.com/arkrwn/arkgate/wiki/Test-kit#change-the-policy-and-test-it),
and how to test a sequence flow of your own. Send the cases only to an
Arkgate that you run yourself.

### Build it from source

> [!NOTE]
> This is a release candidate, and no binary and no image of it is
> published yet. Build it from this repository, or use the image that the
> [Compose profile](#try-it-with-docker-compose) builds.

Arkgate is made for Linux: a container on Docker or Kubernetes, or a
process on a Linux host. There is no build for Windows or macOS, and
neither is tested or supported. On such a machine, run it in a container.

The build needs Rust 1.95 or later, a C toolchain, CMake, `pkg-config` and
the headers of OpenSSL. On Debian or Ubuntu those are the packages
`build-essential`, `cmake`, `pkg-config` and `libssl-dev`. The binary needs
glibc 2.34 or later where it runs, which Debian 12, Ubuntu 22.04, Rocky
Linux 9, Amazon Linux 2023 and Fedora have.

```sh
git clone https://github.com/arkrwn/arkgate.git
cd arkgate
cargo build --release --locked -p arkgate-cli
cp target/release/arkgate .
./arkgate --version
./arkgate check examples/search.kdl
```

Then start it in front of a small application. Both run in the background here:

```sh
python3 -m http.server 9000 --bind 127.0.0.1 &  # stands in for your application
./arkgate serve quickstart/arkgate.kdl &
```

The proxy listens on `127.0.0.1:8080`. [quickstart/policy.kdl](quickstart/policy.kdl)
lets a request pass and blocks one path:

```sh
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/       # 200
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/admin  # 403
```

The repository has no CRS rules, because they are a project of their own.
[docs/crs.md](https://github.com/arkrwn/arkgate/wiki/Core-Rule-Set#try-it-with-the-quickstart) shows how to download
and import them, and says what the importer covers and what it skips.
Stop both processes with `kill %1 %2`. To protect your own application, change
the address of `upstream` in [quickstart/arkgate.kdl](quickstart/arkgate.kdl).

The [Compose guide](https://github.com/arkrwn/arkgate/wiki/Docker-Compose) builds an image from this
repository, and the [Helm chart](https://github.com/arkrwn/arkgate/wiki/Kubernetes-with-Helm) runs such an
image on Kubernetes.

### Inspect a policy without starting a server

Use Rust stable 1.95 or newer, a C/C++ toolchain, CMake, pkg-config and OpenSSL
development files. The [container build](deploy/compose/Dockerfile) lists the
Debian packages.

```sh
cargo build --release --locked -p arkgate-cli
./target/release/arkgate check examples/search.kdl
./target/release/arkgate explain examples/search.kdl
```

`check` prints the policy path and content hash. `explain` prints the hash
and compiled policy as JSON. Compare the [KDL](examples/search.kdl),
[JSON](examples/search.json) and [TOML](examples/search.toml) versions of
the search policy. Equivalent inputs produce the same hash.

## Set up the configuration

Arkgate reads two files, and they change in different ways.

| File | What it holds | How a change takes effect |
| --- | --- | --- |
| Process file, `arkgate.kdl` | Where the proxy listens and in which mode, the upstreams, the metrics address, the state directory, and where the policy comes from | Restart the process |
| Policy, `policy.kdl` (or JSON or TOML) | Routes, rules, rate limits, body limits, the tests of the policy | Within seconds, without a restart. A policy that does not compile or fails its own tests is refused and the one before stays |

The smallest process file is the one of the [quickstart](quickstart/arkgate.kdl):

```kdl
state "state"
policy "policy.kdl"
metrics "127.0.0.1:9090"
listener bind="127.0.0.1:8080" mode="waf" fixed="app"
upstream name="app" address="127.0.0.1:9000"
```

1. **Choose a mode for each listener.** `waf` sends everything to one
   upstream. `waf+gateway` and `gateway` let a route choose the upstream, and
   `gateway` runs no WAF rules. The table in the
   [quickstart](#1-start-it) shows all three.
2. **Name the upstreams.** One address, or a pool of endpoints with limits.
   A pool also names the networks that its endpoints may be in, see
   [process listeners](https://github.com/arkrwn/arkgate/wiki/Configuration#process-listeners) and
   [upstream pools](https://github.com/arkrwn/arkgate/wiki/Configuration#upstream-pools).
3. **Say who may name the client address.** Without a `trust` block in the
   policy the client is the peer of the connection, and headers such as
   `X-Forwarded-For` count for nothing. Behind a load balancer, name its
   networks and the header it sets, see [trust](https://github.com/arkrwn/arkgate/wiki/Configuration#trust).
4. **Write the policy and check it** before the proxy sees it:

   ```sh
   arkgate check policy.kdl   # compiles it and prints its hash
   arkgate test policy.kdl    # runs the tests inside the policy
   ```

5. **Start in shadow mode.** A rule with `mode="shadow"` records what it
   would do and blocks nothing. Read the audit records, then enforce.
6. **Decide where the policy lives.** A `policy` line reads a file next to
   the process file, which fits one proxy. A `managed` line takes signed
   versions from the [admin role](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI), where one person proposes a
   change in the web UI and another approves it.

The [configuration reference](https://github.com/arkrwn/arkgate/wiki/Configuration) has every setting of both
files and says [where the files are](https://github.com/arkrwn/arkgate/wiki/Configuration#where-the-files-are)
in each way to run it. The [examples](https://github.com/arkrwn/arkgate/wiki/Examples) show policies in
KDL, JSON and TOML. Secrets such as keys of a certificate stay in files that
the process file names. They are never part of a policy.

## What it needs

For one proxy with the OWASP Core Rule Set, as a starting point:

| Where | Minimum | Recommended |
| --- | --- | --- |
| Kubernetes, each proxy pod | 500m CPU, 512Mi | 1 CPU and 512Mi requested, limit 1Gi, 2 or more replicas |
| VM, proxy and web UI | 2 vCPU, 2 GB RAM | 2 vCPU, 4 GB RAM |
| Docker Compose, `dev` profile | 2 vCPU, 4 GB RAM, 10 GB of free disk | 4 vCPU, 8 GB RAM, 20 GB of free disk |

In a synthetic test one proxy with 0.5 CPU held 500 requests per second, and
one with 2 CPUs held 1500 to 3000. The [sizing guide](https://github.com/arkrwn/arkgate/wiki/Sizing) has every
measurement, the admin role and the limits of these numbers.

## Write a policy

A policy defines request handling. A separate [process file](deploy/compose/dev/arkgate.kdl)
defines listener addresses, upstreams, metrics and state. This smaller version
of the fixture includes an assertion that must pass before activation.

```kdl
schema-version 1

route "local" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"

    rule "deny" {
        when { path exact="/deny" }
        action "block" status=403 reason="LOCAL_DENY"
    }
}

test "block locally" {
    request method="GET" path="/deny" host="example.com" ip="192.0.2.1"
    expect "block" reason="LOCAL_DENY"
}
```

The file watcher checks for changes every second. It validates the candidate,
compiles it and runs the embedded tests. A failed update leaves the active
generation in place. Requests already in flight finish with the generation
they started with. Process file changes require a restart.

The [examples](https://github.com/arkrwn/arkgate/wiki/Examples) show one policy for each protection, and
what to look for in each: rate limits, JSON schemas, rule packs, traps,
sequence flows, behavior analysis and the client score.

## Command reference

| Command | Result |
| --- | --- |
| `arkgate check <policy>` | Validate and compile the policy, then print its hash |
| `arkgate test <policy>` | Run embedded assertions against the compiled policy |
| `arkgate explain <policy>` | Print the compiled representation and hash |
| `arkgate serve <process-file>` | Start Pingora listeners and watch the referenced policy |
| `arkgate import-crs <files>...` | Translate local SecRule files into a JSON program and diagnostic report |
| `arkgate import-krakend <file> --out <dir>` | Experimental: translate a KrakenD version 3 JSON file into a policy, upstream lines and a [compatibility report](https://github.com/arkrwn/arkgate/wiki/KrakenD-translation) |

The offline policy evaluator has no shared counters. The proxy enforces rate
limits. Importing a CRS file does not activate it.

## Operating boundaries

- **Identity.** A forwarded address counts only from ingress peers that you
  trust, and a public listener requires mutual TLS. Applications remain
  responsible for authorization.
- **Bodies.** Inspection has explicit limits, and a route says what happens
  to a body that is too large or cannot be parsed.
- **Overload.** Past a limit on requests in inspection the proxy refuses new
  ones with 503 on a route that fails closed. Open connections have no limit
  of their own, so limit them in front of it.
- **HTTP/2 and WebSocket.** HTTP/2 to clients is experimental and off by
  default. Of a WebSocket the handshake is inspected, and the messages only
  on a route that asks for it.
- **Rate limits.** Enforced locally. Coordination through Redis is optional
  and asynchronous, and it can admit excess requests.
- **State.** The state directory holds signed snapshots and a signing key.
  Restrict access to it.

[Operating boundaries](https://github.com/arkrwn/arkgate/wiki/Operating-boundaries) has each of them in full.

## When to use Arkgate

Arkgate is a firewall for HTTP requests and a gateway in one process, with a
policy that carries its own tests and a web UI where a change needs a second
person. It is a pre-release that no production traffic has run through, and
it runs on Linux only.

- **It fits** when you want request inspection with the OWASP rules, rate
  limits, JWT checks and routing in one place, want to see what a rule would
  do before it blocks, and can try a young project with synthetic traffic first.
- **It does not fit** when you need a web server for files, a cache in front
  of a site, a product with years of production use behind it, support with
  a contract, or a host that is not Linux.

[COMPARISONS.md](https://github.com/arkrwn/arkgate/wiki/Comparisons) puts it next to NGINX, Pingora, KrakenD,
Coraza, ModSecurity and a WAF as a service, with what each one is the better
choice for, and with the [numbers](https://github.com/arkrwn/arkgate/wiki/Comparisons#measured) of two runs next
to five of them.

## CRS coverage and verification

Arkgate supports a documented subset of OWASP CRS 4.25.2 at paranoia
level 1. The [offline importer](https://github.com/arkrwn/arkgate/wiki/Core-Rule-Set) translates the rules, and a
route can [run them](https://github.com/arkrwn/arkgate/wiki/Configuration#crs-rules) on requests and
responses in enforce or shadow mode. A
[CI inventory](docs/reports/2026-12-26-evidence-from-github.md#run-49635957104-crs-inventory)
on the official fixtures recorded:

- 2,749 of 2,813 PL1 request cases passing, 0 failing, 64 skipped with a reason
- 72 of 77 PL1 response cases passing, 0 failing
- 2,821 of 2,821 messages with the same matched rules as Coraza 3.8.1
- 2,702 requests and 72 responses passing when replayed through a local
  listener, 0 failing. The strict HTTP validation answered 47 requests
  before the rules, and 5 were not fully inspected

The comparison uses the official test setup with stock Coraza, not a
production configuration. The
regression gate is closed for this
subset. A green inventory means that the report was generated: it does not
establish detection parity, and no production sizing or CRS compatibility
claim is made. A comparison with the configuration of an existing WAF is a
separate step before any cutover.

Automated checks run for every change with synthetic fixtures: formatting,
Clippy, workspace tests and documentation. The inventory, the
[bounded benchmark](https://github.com/arkrwn/arkgate/wiki/Benchmark) and the fuzz targets do not run by
themselves: their guides say how to run each of them on a machine of your
own. The inventory above ran on GitHub Actions in December 2026. The page of
that run no longer exists, so the
[evidence report](docs/reports/2026-12-26-evidence-from-github.md) holds its
numbers, and nothing was measured again since.

## Run the tests of the project

The steps above test a running Arkgate from outside. These test the code,
and they are what the pipeline of the project runs for every change. They run on
Linux. The pipeline uses Debian 12 with Rust 1.101.0 and the packages
`cmake`, `redis-server`, `openssl` and `procps`, and nothing in them touches
a network outside loopback.

| What | Command | Needs |
| --- | --- | --- |
| Format | `cargo fmt --all --check` | Rust |
| Lints | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Rust, a C toolchain, CMake |
| Every test of every crate | `cargo test --workspace --locked --no-fail-fast` | The same, and `redis-server` |
| One crate, or one test by a part of its name | `cargo test -p arkgate-engine`, `cargo test -p arkgate-cli --test proxy slow_head` | The same |
| Documentation: links and characters | `python3 scripts/check-docs.py` | Python, Git |
| The test kit itself | `python3 scripts/test_testkit.py` | Python |
| The web UI in a browser | `cargo build --locked -p arkgate-cli`, then `node tools/ui-test/ui-test.mjs` | Node 24, Chromium or Chrome |
| A policy | `arkgate test <policy>` | The binary |

The tests of `arkgate-cli` start the real binary with a process file and a
policy in a temporary directory and speak HTTP to it, so they are the place
for a new end to end test. The browser suites are in
[tools/ui-test](tools/ui-test/), and the
[admin guide](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#browser-test) says how to run them.

The longer runs are optional jobs of the pipeline of the project: the
CRS inventory, fuzzing, the failure drills, the soak test, the overload test
and the benchmark. Their guides are
[docs/crs.md](https://github.com/arkrwn/arkgate/wiki/Core-Rule-Set), [docs/drills.md](https://github.com/arkrwn/arkgate/wiki/Drills),
[docs/soak.md](https://github.com/arkrwn/arkgate/wiki/Soak-test) and [docs/benchmark.md](https://github.com/arkrwn/arkgate/wiki/Benchmark).

On a Mac or on Windows, run these inside a Linux container or a Linux
machine. A result from another system is not one that the project counts.

## Repository map

| Component | Responsibility |
| --- | --- |
| [arkgate-engine](crates/arkgate-engine/) | Pure policy evaluation, normalization, matchers and body parsers |
| [arkgate-config](crates/arkgate-config/) | Shared configuration model and format readers |
| [arkgate-policy](crates/arkgate-policy/) | Compilation, hashing, embedded assertions and offline CRS import |
| [arkgate-proxy](crates/arkgate-proxy/) | [Pingora](https://github.com/cloudflare/pingora) integration, enforcement, reload and telemetry |
| [arkgate-cli](crates/arkgate-cli/) | The `arkgate` binary |

### Where to read what

The documentation is on the [wiki](https://github.com/arkrwn/arkgate/wiki),
and the links of this page lead there. The same guides are files of this
repository, under `docs/` and next to what they describe, so each version
has its own.

| You want to | Read |
| --- | --- |
| Try it on one machine | [Quickstart](#quickstart) and the [Compose guide](https://github.com/arkrwn/arkgate/wiki/Docker-Compose) |
| Test a running Arkgate, one protection at a time | [Test kit guide](https://github.com/arkrwn/arkgate/wiki/Test-kit) |
| Write a policy or a process file | [Configuration reference](https://github.com/arkrwn/arkgate/wiki/Configuration) and the [examples](https://github.com/arkrwn/arkgate/wiki/Examples) |
| Use the web UI, accounts, tokens and integrations | [Admin guide](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI) |
| Run it on Kubernetes | [Helm chart](https://github.com/arkrwn/arkgate/wiki/Kubernetes-with-Helm) |
| Size a machine | [Sizing guide](https://github.com/arkrwn/arkgate/wiki/Sizing) |
| Know the limits before you rely on it | [Operating boundaries](https://github.com/arkrwn/arkgate/wiki/Operating-boundaries) |
| Know what the OWASP rule import covers | [docs/crs.md](https://github.com/arkrwn/arkgate/wiki/Core-Rule-Set) |
| Move from a KrakenD file | [docs/krakend.md](https://github.com/arkrwn/arkgate/wiki/KrakenD-translation) |
| Learn what experimental means and what is published | [Release guide](https://github.com/arkrwn/arkgate/wiki/Releases) |
| Compare it with other tools, with measured numbers | [COMPARISONS.md](https://github.com/arkrwn/arkgate/wiki/Comparisons) |
| See what changed | [CHANGELOG.md](CHANGELOG.md) |
| Report a vulnerability | [SECURITY.md](SECURITY.md) |

## Contributing and security

Start with the [contribution guide](CONTRIBUTING.md) and the
[open issues](https://github.com/arkrwn/arkgate/issues). The
[changelog](CHANGELOG.md) says what each version brought.

**Report vulnerabilities privately** using the [security policy](SECURITY.md).
Keep credentials, customer data and live traffic out of fixtures and issues.

## Support

<a href="https://trakteer.id/arkrwn/tip"><img src=".github/assets/trakteer-support.png" alt="Support on Trakteer" width="148" height="40"></a>
<a href="https://sociabuzz.com/arkrwn/give"><img src=".github/assets/sociabuzz-support.png" alt="Support on SociaBuzz" width="148" height="40"></a>

## Attribution

Arkgate is built on [Pingora](https://github.com/cloudflare/pingora) and
ports the detection of [libinjection](https://github.com/libinjection/libinjection).
It contains no code of Coraza or KrakenD.
[ATTRIBUTION.md](ATTRIBUTION.md) thanks all projects and names their licenses.

## License

Arkgate has a license of its own, the [Arkgate License 1.0](LICENSE). The
source is open to read, and it is not an open source license as the Open
Source Initiative defines one, because it limits commercial use.

| You may, free of charge and without asking | You need a written permission to |
| --- | --- |
| Use and run it for your own needs, as a person, an organization or a company, also in front of applications that earn money for you | Give it another name or offer it as your own product |
| Read, copy and change it for your own needs | Offer it to others as a hosted or managed service |
| Give copies to others, changed or not, with the license and the notices, and without payment | Sell it, or make it a part of a product or service that you sell |
| | Install, operate or support it for others for a fee, or earn money from it in another way |

The table is a summary, and the [license](LICENSE) decides. The components
of other people stay under their own licenses, which
[ATTRIBUTION.md](ATTRIBUTION.md) names. The rule packs in
[rules/community](rules/community/) are under Apache-2.0.

## Features

State of this version.

- **Ready:** built, documented and meant for use
- **Tested:** automated tests run it through a real process or container.
  "Unit tests" means that only its code is tested
- **Experimental:** off by default and can still change or go away, see the
  [rules](https://github.com/arkrwn/arkgate/wiki/Releases#experimental-features)
- **Upcoming:** planned, not built. Only the direction is named

No production traffic has run through any of it yet.

| Feature | Description | Ready | Tested | Experimental | Upcoming |
| --- | --- | --- | --- | --- | --- |
| **Traffic** | | | | | |
| Listener modes | `waf` in front of one upstream, `waf+gateway` and `gateway` that route by path, method or host | Yes | Yes | | |
| [Route CORS](https://github.com/arkrwn/arkgate/wiki/Configuration#experimental-cors) | Local preflight and browser response headers on gateway listeners, off by default | | Yes | Yes | |
| Strict HTTP validation | Refuses requests that two servers could read differently | Yes | Yes | | |
| [Traffic map](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#traffic-map) | A page of the admin web UI that draws where requests come from and where they go, from the stored requests: source, listener, domain, route and upstream, with the share that was blocked. Read only, built from the history and not tested together yet | No | | Yes | |
| [Live map](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#live-map) | The Traffic map opens on a globe or a flat map with the countries that requests come from and an arc for each group of requests to the place of the proxy, coloured by decision. Needs a country database of your own and a place for each proxy in the process file. No address of a client leaves the admin role. Sources from a threat list are not shown yet | No | Yes | Yes | |
| [Behavior analysis](https://github.com/arkrwn/arkgate/wiki/Configuration#behavior-analysis) | Failed logins, credential stuffing, path scans and the walk over object IDs across requests, counted for an address, for its network and for the signed-in subject, so a client that changes its address and an account that comes from many networks are seen too. It also knows [the usual order of the routes](https://github.com/arkrwn/arkgate/wiki/Configuration#the-usual-order-of-the-routes) of an application and sees a client that leaves it. The order is part of the policy: the web UI proposes it from your own traffic and shows what it would have seen before anybody approves it. Seeded [datasets](https://github.com/arkrwn/arkgate/wiki/Behavior-datasets) for fast replay. It records, and [combined scoring](https://github.com/arkrwn/arkgate/wiki/Configuration#combined-scoring) acts on what it sees. With `scope "global"` [several proxies](https://github.com/arkrwn/arkgate/wiki/Configuration#several-proxies) count a client together, so a threshold means what it says behind a balancer | No | Yes | Yes | |
| [Exploration signals](https://github.com/arkrwn/arkgate/wiki/Configuration#exploration) | Behavior analysis for a client that maps an application before it attacks anything, such as a program that plans each request from the last answer: most of the routes within minutes, input that the application refuses on several routes, many forbidden paths and many names of parameters. Every one of those requests can be well-formed and answered. Routes are counted exactly, names only as one bit of a keyed hash. Each signal is an input of the combined score. | No | | Yes | |
| [Campaigns](https://github.com/arkrwn/arkgate/wiki/Configuration#campaigns) | Sees one program that comes from many addresses, which no count for an address or a network adds up. A request gets a keyed signature of the program that sent it, from the order of its headers and what it says of itself. While most requests with one signature trip something, from enough addresses, a request of them that trips something counts for more in the combined score, so a new address is held at its first refused request. A request that trips nothing is never touched, and a browser that many people use is no campaign. A table of fixed size, 832 KiB. The Settings page has a form for the whole client score. | No | | Yes | |
| [Response ladder](https://github.com/arkrwn/arkgate/wiki/Configuration#the-ladder) | Steps between everything and a refusal for a client that the combined score holds. A stage can slow every request of the client by a wait that is drawn for each, with real answers after it, so nothing says that the client was seen. At most 4 requests of a client and 1024 of a proxy wait at a time, and one more is refused at once. A stage can also answer every request with a status and a body that the policy wrote, so nothing of the client reaches the application. An input counts the requests that a client sends while it is held, so one that goes on climbs to the refusal and one that stops falls off. The Settings page has the fields of each step. | No | | Yes | |
| [Rhythm](https://github.com/arkrwn/arkgate/wiki/Configuration#rhythm) | Sees how a client sends, where the other inputs see what it asks for. A program that plans each request from the last answer sends one request at a time and takes a while over each answer, never quite the same while. A browser asks for many things at once, a script asks again at once and a timer always waits as long. While a client sends in that way, a request of it that trips something counts for more in the combined score. A request that trips nothing is never touched, because a person who reads before the next click sends in the same way. 16,384 clients in 384 KiB. The Settings page has the fields. | No | | Yes | |
| [Work](https://github.com/arkrwn/arkgate/wiki/Configuration#work) | A step of the response ladder that makes a client pay before its requests go on: the proxy answers with a token, and the client has to find a value whose SHA-256 with it begins with as many zero bits as the stage asks for. A browser does that by itself on a page of the proxy, and a program has to be written for it. The token is a keyed hash of the client and a time, so the proxy stores nothing and a proof serves one client only. A step higher on the ladder asks for more on the same token. The Settings page has the fields. | No | | Yes | |
| [Signed agents](https://github.com/arkrwn/arkgate/wiki/Configuration#signed-agents) | Says who a request is from by a signature, where a `User-Agent` is a text that anybody writes. A policy lists the programs that sign their requests, as RFC 9421 says and with the tag `web-bot-auth`, each with its Ed25519 public keys. A request with a good signature is that agent whatever its address: it can be let through and kept out of the client score, or refused. A request that only has the name of an agent is an impostor, and an input of the combined score counts it. The upstream reads who signed in a header that no client can write. The proxy fetches no key and keeps no list of signatures. The Settings page has the form, and the Events page the verdict of each request. | No | | Yes | |
| [Given objects](https://github.com/arkrwn/arkgate/wiki/Configuration#given-objects) | Sees a client take an object of another account on a route where the application forgot to check the owner. Each such request has a good session and the answer 200, so no rule matches it. The proxy reads in the answers of the application which client was listed which object, as keyed hashes in a table of fixed size, and a request for an object that was listed for somebody else is a verdict in the record and an input of the combined score, once for each object. Nothing is refused by it alone, and an answer is read after the client has it. With `scope "global"` the proxies tell each other. The Settings page and the form of a route write it, and the Events page shows the verdict. | No | | Yes | |
| [Shapes](https://github.com/arkrwn/arkgate/wiki/Configuration#shapes) | Tells a program by its libraries, where a `User-Agent` is a line that anybody writes. The proxy hashes the ciphers that a client offers when it opens TLS, and the way in which it opens HTTP/2, into two shapes of 16 hex digits that name software and no person. It ships no list of known values: it learns which shapes the clients of each browser engine come with, and a request that names a browser and looks like none of them pays more for whatever else it does. A session that began in a browser and comes from a script is seen at its first request, and a shape that a record showed can be listed. Behind a trusted ingress the shape is the one that the ingress names in a header, which no client can write. The signature of a campaign has the shapes in it. The Settings page has the form, and the Events page shows the shape of each request. | No | | Yes | |
| [Prompts](https://github.com/arkrwn/arkgate/wiki/Configuration#prompts) | Guards an application that hands a part of its requests to a language model. A route says where its JSON body carries the text for the model, and the proxy reads it without keeping any of it. It tells text that no reader sees and the marks with which a model separates the turns of a conversation, and it sees one prompt that is sent again and again with a part of it changed, by a sketch of 32 bytes. Two budgets count the bytes that each client has the model read and write in a window, and a client over one can be refused with `429`. A mark that the operator wrote into the instructions of the model is searched for in every answer, also when a stream brings it in pieces, and such an answer can be ended before the client has the mark. It reads no meaning and asks no model. The Settings page and the form of a route write it, and the Events page shows what was found. | No | | Yes | |
| HTTP/2 to clients | Experimental opt-in ALPN `h2` and `http/1.1` on TLS listeners, with stream, reset, header and idle limits | No | Yes | Yes | |
| Mutual TLS and trusted ingress | Client certificates, and the client address only from peers you trust | Yes | Yes | | |
| WebSocket | Inspects the handshake. Messages after it pass without inspection, unless the route has `ws-message` | Yes | Unit tests | | |
| [WebSocket messages](https://github.com/arkrwn/arkgate/wiki/Configuration#websocket-message-inspection) | Bounded frames and messages from the client after the 101 go through the SQL injection and XSS detectors before the upstream gets them, off by default | No | | Yes | |
| [HTTP/2 to an upstream](https://github.com/arkrwn/arkgate/wiki/Configuration#http2-to-an-upstream) | `h2` by ALPN over verified TLS, or cleartext on loopback or a private network of the file, off by default | No | | Yes | |
| [gRPC routes](https://github.com/arkrwn/arkgate/wiki/Configuration#grpc-routes) | Calls over HTTP/2 with size and time limits, every head check, rate limit and JWT check, and a `grpc-status` when the proxy refuses. Messages are not read, off by default | No | | Yes | |
| [OpenTelemetry export](https://github.com/arkrwn/arkgate/wiki/Configuration#opentelemetry-export) | One span for each request to an OTLP/HTTP JSON endpoint from a bounded queue, never delaying a request, off by default | No | | Yes | |
| Overload protection | Limits inspections in progress and refuses the rest with 503 | Yes | Yes | | |
| [Route rewrite](https://github.com/arkrwn/arkgate/wiki/Configuration#request-rewrite) | Request header changes, an explicit Host and an upstream path prefix, after inspection, off by default | | Yes | Yes | |
| [Response transformation](https://github.com/arkrwn/arkgate/wiki/Configuration#response-transformation) | Removes, renames or keeps fields of a JSON answer by declaration, off by default | | Yes | Yes | |
| [Response cache](https://github.com/arkrwn/arkgate/wiki/Configuration#response-cache) | Keeps answers that are for everybody, in memory with a bound. A blocked request never reaches it, off by default | | Yes | Yes | |
| [Response aggregation](https://github.com/arkrwn/arkgate/wiki/Configuration#response-aggregation) | One JSON answer from 2 to 8 backends for one `GET`, with a timeout and a byte limit for each and a byte budget for all. On a `gateway` listener nothing but that budget limits the fan-outs, off by default | | Yes | Yes | |
| [Response compression](https://github.com/arkrwn/arkgate/wiki/Configuration#response-compression) | Gzip, brotli and zstd chosen by the `Accept-Encoding` of each client, for the media types of your list. Read the warning on BREACH first, off by default | | Yes | Yes | |
| [KrakenD translation](https://github.com/arkrwn/arkgate/wiki/KrakenD-translation) | Offline command that turns a KrakenD version 3 file into routes and a report of what is supported, translated, emulated, unsupported, unsafe or needs manual action. Not compared with a running KrakenD yet | No | Yes | Yes | |
| [Combined scoring](https://github.com/arkrwn/arkgate/wiki/Configuration#combined-scoring) | One score for each client from rule and CRS blocks, rate limits, flow refusals, honeypot visits, strict HTTP refusals and the behavior signals. Off unless the policy has a `scoring` block. Shadow by default, and `enforce` slows, answers, diverts or refuses a client for a bounded time, the steps of a [ladder](https://github.com/arkrwn/arkgate/wiki/Configuration#the-ladder). A network and a signed-in subject can have a score of their own, so a stage follows an account to another address and a scan to the next address of its network. With `scope "global"` a client has one score on [several proxies](https://github.com/arkrwn/arkgate/wiki/Configuration#several-proxies), and each of them holds it | No | Yes | Yes | |
| [Model judgment](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#model-judgment) | A model labels events from derived features only, asynchronously in the admin role, never for a decision. Off unless the process file has a `judgment` setting | No | Not yet | Yes | |
| [TLS to an upstream](https://github.com/arkrwn/arkgate/wiki/Configuration#tls-to-an-upstream) | TLS 1.2 or 1.3 to an upstream, always verified against the configured name and authorities, a failure is a 502 and never a request in plain. No HTTP/2 and no client certificate to an upstream, off by default | | Yes | Yes | |
| [Upstream pools](https://github.com/arkrwn/arkgate/wiki/Configuration#upstream-pools) | An upstream with 1 to 32 endpoints and weights, chosen by power of two choices, with limits on requests in progress per endpoint and per pool, and optional outlier ejection with a half-open trial. With experimental health checks, retries to another endpoint and a circuit breaker per pool (off unless the pool names them), see the rows below. Without `outlier` or `health` a dead endpoint keeps its share of requests | No | Yes | Yes | |
| [Endpoints from DNS](https://github.com/arkrwn/arkgate/wiki/Configuration#endpoints-from-dns) | A pool takes its endpoints from the addresses of one host name, asked every `refresh` seconds. Every address of every answer passes the rules of an endpoint, the last good answer is kept for a set time and then the pool answers `503`. The name of a headless Service gives the ready pods on Kubernetes. Tested with the resolver of the system, not in a cluster yet | No | Yes | Yes | |
| [Weighted traffic split](https://github.com/arkrwn/arkgate/wiki/Configuration#weighted-traffic-split) | A route names a `split` of 2 to 4 pools or upstreams with weights, for a canary or a migration, sticky by a keyed hash of the client address or the verified JWT subject. Chosen after every inspection and rule, recorded in the audit record and a metric | No | Yes | Yes | |
| [Health checks](https://github.com/arkrwn/arkgate/wiki/Configuration#health-checks-retries-and-circuit-breaker) | A `GET` from the proxy to each endpoint of a pool, over verified TLS when the pool has `tls`. A down endpoint gets no request, and a pool with none up answers `503` | No | Yes | Yes | |
| [Retries to another endpoint](https://github.com/arkrwn/arkgate/wiki/Configuration#health-checks-retries-and-circuit-breaker) | Only a request that was never written, or a safe method without a body, within a budget per pool. Never for a step of a sequence flow in `enforce` | No | Yes | Yes | |
| [Circuit breaker](https://github.com/arkrwn/arkgate/wiki/Configuration#health-checks-retries-and-circuit-breaker) | A pool opens on its failure rate over a window and answers `503` at once with a reason, then lets one trial through | No | Yes | Yes | |
| [Alt-Svc and HTTP/3](https://github.com/arkrwn/arkgate/wiki/Configuration#alt-svc-and-http3) | The `Alt-Svc` header of an upstream never reaches a client, so no answer moves a client past the proxy. A listener with TLS can send a value of the operator for a front that serves HTTP/3 on the same host | Yes | Yes | | |
| [Trace ID](https://github.com/arkrwn/arkgate/wiki/Configuration#trace-id) | 16 random hex digits per request, for the client, the upstream and the audit record | Yes | Yes | | |
| **Detection** | | | | | |
| Own rules | Conditions on address, method, host, path, query, headers and JSON fields | Yes | Yes | | |
| Actions | Block, own answer, or diversion to a honeypot | Yes | Yes | | |
| Shadow mode | Records what a rule would do without doing it | Yes | Yes | | |
| OWASP Core Rule Set | Import of CRS 4.25.2 at paranoia level 1, except the rules that the report lists as skipped | Yes | Yes | | |
| SQL injection and XSS | Port of the libinjection detection to Rust | Yes | Yes | | |
| Body inspection | JSON, forms, multipart and XML with limits on size and time. The content of uploaded files is not inspected | Yes | Yes | | |
| JSON Schema | Checks a body against a subset of JSON Schema | Yes | Unit tests | | |
| [Address lists](https://github.com/arkrwn/arkgate/wiki/Configuration#address-lists) | Up to 8 files of addresses and networks from the process file, reloaded when they change, tested with `address in-list`. The last good list stays when a file is refused, off by default | | | Yes | |
| [Lists that report and feeds](https://github.com/arkrwn/arkgate/wiki/Configuration#a-list-that-reports) | `report=#true` writes the lists that hold a client address into the audit record, the live map and Analytics count them, and `arkgate fetch-list` fetches a feed over verified HTTPS into a list file from a timer of the host. Off by default, and not tried with the feed of a provider yet | No | Yes | Yes | |
| [Rule packs](https://github.com/arkrwn/arkgate/wiki/Configuration#rule-packs) | Rules that ship with the build, in the folder [`rules`](https://github.com/arkrwn/arkgate/wiki/Rule-packs): `default` for almost every site (probes for files, scanners, protocol tricks, widely sent exploits, AI crawlers) and `community` for packs that people who run Arkgate share. A `packs` block turns packs on, `off` leaves one rule out, `mode="shadow"` makes a pack record, and `arkgate pack check` checks a pack that you write. Nothing runs unless the policy asks | | | Yes | |
| [Traps and canary credentials](https://github.com/arkrwn/arkgate/wiki/Configuration#traps) | A `traps` block names what no client of the application uses: paths, prefixes, query parameters, request headers and cookies. A `decoy` answers a path with a file that you wrote, and a `credential` is a canary that is found anywhere in a later request, from any address. Each kind is a rule of the policy, with exceptions, tests and three inputs for combined scoring. The compiler refuses a trap on the place of a route | | | Yes | |
| [Lures](https://github.com/arkrwn/arkgate/wiki/Configuration#lures) | Paths that the proxy plants where no person looks: in a header of every answer, in a comment behind a page and behind `robots.txt`. Whoever follows one is caught, and a word in the path that is made for each client tells when two addresses share what they find | | | Yes | |
| [One face for refusals](https://github.com/arkrwn/arkgate/wiki/Configuration#one-face-for-refusals) | An `answers` block gives every refusal one status, one body and the headers of the application, and holds it for a bounded random time, so that an answer does not say which protection refused. At most 1024 refusals are held at one time | | | Yes | |
| [Bot signals](https://github.com/arkrwn/arkgate/wiki/Configuration#bot-signals) | Rule conditions from the request head: no User-Agent, a tool User-Agent, a browser without its headers or without fetch metadata. Hints that a client can forge, off by default | | | Yes | |
| [SSRF targets](https://github.com/arkrwn/arkgate/wiki/Configuration#ssrf-targets) | A rule condition for a value that names a loopback, private, link-local or metadata address, also in encoded forms. No DNS lookup, off by default | | | Yes | |
| [Compressed request bodies](https://github.com/arkrwn/arkgate/wiki/Configuration#compressed-request-bodies) | Inflates gzip and deflate bodies for inspection with a cap on size and ratio, or passes them uninspected by choice. Refused by default | | | Yes | |
| [OpenAPI import](https://github.com/arkrwn/arkgate/wiki/Configuration#import-of-an-openapi-document) | Offline command that turns the JSON form of OpenAPI 3.0 and 3.1 into routes, body schemas and a report of what is not checked | | | Yes | |
| Response inspection | Holds a response back until the CRS response rules have seen it, per route | Yes | Yes | | |
| Country and network rules | Lookups in MMDB files that you supply | Yes | Yes | | |
| **Access** | | | | | |
| Local rate limits | Per client or other key, with bursts and `Retry-After` | Yes | Yes | | |
| [Rate limits for some requests and for each user](https://github.com/arkrwn/arkgate/wiki/Configuration#rate-limit-for-some-requests-of-a-route) | A `when` block on a rate limit counts only the requests that match, and the key `jwt-subject` counts by the verified user of a token | No | Yes | Yes | |
| Shared rate limits | Replicas share counters through Redis and go on without it. Can admit some requests too many | Yes | Yes | | |
| JWT check | RS256 tokens per route with rotating local keys | Yes | Yes | | |
| [Sequence flows](https://github.com/arkrwn/arkgate/wiki/Configuration#sequence-flows) | The steps of a journey through an API and the order they may happen in, carried in a signed ticket, with a pin to the client, times between steps, values that must stay the same and strikes. A step can count its tries and a journey its requests, a guard closes the paths beside the steps, and replicas can share a journey through the store. The web UI [draws a flow](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#sequence-flows), suggests one from traffic, tries it and counts what it did | No | Yes | Yes | |
| **Policy and operation** | | | | | |
| KDL, JSON and TOML | One policy model, the same hash in every format, with tests inside the policy | Yes | Yes | | |
| Reload and recovery | Replaces a policy without a restart and starts from the last good one when the new one is broken | Yes | Yes | | |
| Signed snapshots | Proxies accept only signed policies, from a shared directory or over HTTPS | Yes | Yes | | |
| MCP server | [Read requests and propose policies](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#mcp) over HTTPS | Yes | Yes | | |
| API page | [Read examples and send requests](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#openapi) in the web UI | Yes | Yes | | |
| OpenAPI 3.1 | [Admin API description](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#openapi) with examples and errors | Yes | Yes | | |
| Personal access tokens | [Read or propose changes](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#access-tokens) with expiry and a rate limit | Yes | Yes | | |
| [More than one admin process](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#more-than-one-admin-process) | Two or more admin processes on one state directory of a file system with working locks, with a leader for the background work. Off by default, not tested together yet, no replication of the directory | No | | Yes | |
| Web UI and admin API | Overview, analytics and events with a history of 31 days and filters, policy editor, versions and audit log, over TLS | Yes | Yes | | |
| Roles and approval | Editor, approver and viewer. An enforcing change needs a second person | Yes | Yes | | |
| [Domains](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#domains) | Every host name of the policy with its traffic, routes, protection and flows. Adds a domain from a preset and edits routes, compression and what behavior analysis watches, with the policy text shown before each change | Yes | Yes | | |
| [Members, groups and permissions](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#members) | Accounts with roles and groups of your own making, a page for each member with sessions, tokens and what gives each permission, and groups from a claim of the sign-in provider | No | Yes | Yes | |
| [Client scores](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#client-scores) | The clients with the highest combined scores, with stage, inputs and what the stage does | No | Yes | Yes | |
| [ClickHouse](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#clickhouse) | Optional: the admin role also writes the stored requests into a ClickHouse table of yours, and Analytics asks it first. The files stay and answer when it does not. Off by default | Yes | Unit tests | | |
| [Rules page](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#rules) | Every rule in the order that it runs, with a switch for each, reordering by drag or keyboard, a place for a new rule, copy and bulk actions. A change goes into a draft and is proposed like any other, off the page nothing is published. A tab lists the rate limits by route with a form for every part of one, and a tab lists the rule packs with a switch for each pack and each rule | No | Yes | Yes | |
| [Integrations](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#integrations) | Sends changes, proxy states, account events and alerts to a webhook, a chat message, a collector over HTTPS or a syslog receiver (RFC 5424 over UDP, TCP or TLS, as JSON, CEF or LEEF, declared in the process file only). A chat or a collector has a service form: Slack and look-alikes, Discord, Microsoft Teams, Telegram, Splunk HEC, Elasticsearch and OpenSearch bulk, Datadog, Loki, New Relic, PagerDuty and Opsgenie. Not tried against a product of a vendor yet | No | Yes | Yes | |
| [Audit log stream and export](https://github.com/arkrwn/arkgate/wiki/Admin-role-and-web-UI#audit-log-stream) | Every entry of the audit log goes to chosen destinations, in order and from where each destination stopped, and the page exports the filtered log as CSV or JSON lines | No | Yes | Yes | |
| OpenID Connect | Sign-in for the web UI with PKCE and roles from a claim | Yes | Yes | | |
| Audit log and metrics | JSON records on stdout and Prometheus metrics | Yes | Yes | | |
| Docker Compose | Profiles `dev` and `prod`, with or without the web UI | Yes | Yes | | |
| Helm chart | Proxy and admin role on Kubernetes | Yes | Yes | | |
| Binaries and image | Linux on amd64 and arm64 with build provenance. The first one is the release candidate | Partly | Yes | | |
| **Upcoming** | | | | | |
| HTTP/3 to clients | A listener of its own for HTTP/3 | | | | Yes |
| Finer permissions | Permissions for a part of a policy | | | | Yes |
| Threat sources on the live map | More of where a request comes from | | | | Yes |
| Analytics at a higher volume | Storage and queries for more requests | | | | Yes |
| Experimental features that become normal | Each one after its end to end tests, drill, soak test and benchmark, see the [rules](https://github.com/arkrwn/arkgate/wiki/Releases#experimental-features) | | | | Yes |

An upcoming row names a direction and no design. It is no promise of a
date or of a shape, and a feature is described in full when it is built.

<p align="center">
  <a href="docs/assets/arkgate-mark.jpeg"><img src="docs/assets/arkgate-mark.jpeg" width="40" alt="Arkgate gate icon"></a><br>
  <a href="LICENSE">Arkgate License 1.0</a> · <a href="docs/assets/arkgate-logo.jpeg">Logo</a> · <a href="docs/assets/arkgate-mark.jpeg">Icon</a>
</p>
