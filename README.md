<p align="center">
  <a href="docs/assets/arkgate-logo.jpeg"><img src="docs/assets/arkgate-logo.jpeg" width="480" alt="Arkgate"></a>
</p>

<p align="center"><strong>Open source HTTP firewall and gateway built with Rust and Pingora</strong></p>

<p align="center">
  <a href="https://github.com/arkrwn/arkgate/actions/workflows/ci.yml"><img src="https://github.com/arkrwn/arkgate/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI on main"></a>
  <a href="https://github.com/arkrwn/arkgate/actions/workflows/fuzz.yml"><img src="https://github.com/arkrwn/arkgate/actions/workflows/fuzz.yml/badge.svg" alt="Fuzz checks"></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-1.95%2B-1b2738" alt="Rust 1.95 or newer"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-d94e3d" alt="Apache License 2.0"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#write-a-policy">Policy example</a> ·
  <a href="docs/config-kdl.md">Configuration</a> ·
  <a href="BUILD.md">Roadmap</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

Arkgate sits between an HTTP client and your services. Run it in front of an
existing gateway or let it select the upstream for each route. You can observe
a rule in shadow mode, inspect its matches in the audit log, then enforce it.
**A blocked request receives a local response before the proxy selects an upstream.**

> [!IMPORTANT]
> **Pre-release.** Version 0.1.0 is being tested as a release candidate. The
> policy format, the process files and the admin API can still change. Try it
> with synthetic data before you put it in front of anything that matters. A
> production cutover has not been done yet.
> See the [build plan](BUILD.md) for acceptance criteria and open work.

## Quickstart

### Try it with Docker Compose

You need Docker with Compose, Git and Python 3.9 or later. Docker has to run
before you start: `docker info` shows no error then. On a Mac, open Docker
Desktop or run `colima start`. The first build compiles Arkgate and takes some
minutes.

```sh
git clone https://github.com/arkrwn/arkgate.git
cd arkgate/deploy/compose
docker compose --profile dev up -d --build
docker compose --profile dev logs accounts
cd ../..
python3 testkit/test.py -target 127.0.0.1 -port 18080
```

<a href="docs/assets/web-ui.png"><img src="docs/assets/web-ui.png" alt="The overview page of the web UI with synthetic requests: numbers of allowed and blocked requests, a chart of the last hour and the latest blocked requests"></a>

The overview page of the web UI, here with synthetic numbers.

This starts a proxy with the rules of the OWASP Core Rule Set in front of a
small sample application, and the web UI. Everything listens on loopback only.

- **Web UI:** `https://localhost/`. The `logs accounts` command shows the
  accounts and their random passwords. The certificate is self-signed, so the
  browser warns. If port 443 is in use, start with `ARKGATE_ADMIN_PORT=9443`
  in front of `docker compose` and open that port. If port 18080 is in use,
  set `ARKGATE_PORT=18088` and pass `-port 18088` to `testkit/test.py`.
- **In the web UI:** Events shows each request of the test cases with the
  reason why it was blocked or allowed. When a request has a behavior
  analysis record, its details show the mode, stage, scores and fired
  signals. Analytics counts them. Both refresh by themselves and filter by
  period, path, client, header and more.
- **Test cases:** the last command sends harmless requests and requests that
  look like attacks, and compares the answers. The steps are below.

| Listener | Loopback port | Routing | What happens to `GET /deny` |
| --- | --- | --- | --- |
| `waf` | 18080 | Fixed application upstream | Local 403 |
| `waf+gateway` | 18081 | Route selects the upstream | Local 403 |
| `gateway` | 18082 | Route selects the upstream, WAF rules off | Reaches the sample application |

Stop it with `docker compose --profile dev down` in `deploy/compose`. Add `-v`
to remove the accounts and policies too. See the
[Compose guide](deploy/compose/README.md) for more.

### Test it

The script needs Python only. Run every case, or one of them:

```sh
python3 testkit/test.py -target 127.0.0.1 -port 18080
python3 testkit/test.py -target 127.0.0.1 -port 18080 -case testkit/cases/case-sqli.json
```

`-target` is the address of Arkgate and `-port` the port of its listener. Each
line shows what was sent and the status that came back. A wrong answer is
marked `FAIL` with the expected one next to it:

```text
case-sqli.json: SQL injection, blocked by the OWASP rules
  ok    always true condition  [403]
  ok    union select  [403]
  ok    always true condition in a form  [403]
  ok    always true condition in JSON  [403]

4 passed, 0 failed, target 127.0.0.1:18080
```

| Case | What it checks |
| --- | --- |
| `case-basics.json` | Allow, block, shadow, local answer and honeypot |
| `case-harmless.json` | Text that looks suspicious and must pass |
| `case-xss.json`, `case-sqli.json`, `case-other-attacks.json` | The OWASP rules, in the address, in forms and in JSON |
| `case-json-body.json` | Limits on a JSON body |
| `case-rate-limit.json` | Slowing down repeated sign-ins |
| `case-strict-http.json` | Requests that two servers could read differently |
| `case-pool-limit.json` | Two parallel requests on a pool with one place: one gets 503 |
| `case-my-change.json` | The rule of the next section |

The page Events of the web UI shows the decision and the reason for each
request. The [testkit guide](testkit/README.md) explains how to write your own
cases. Send them only to an Arkgate that you run yourself.

### Change the policy and test it

1. Run the case for the new rule. It fails, because the rule is not there yet:

   ```sh
   python3 testkit/test.py -case testkit/cases/case-my-change.json
   ```

2. Open `https://localhost/` and sign in as `editor`.
3. Choose Policy, then Change the policy. Add this rule inside
   `route "local"`, above `rule "deny"`:

   ```kdl
   rule "mine" {
       when { path exact="/blocked-by-me" }
       action "block" status=403 reason="MY_RULE"
   }
   ```

4. Choose Check, write a summary, and choose Propose change. You cannot
   approve it yourself.
5. Sign out, sign in as `approver`, open the change under Changes and approve
   it. Overview shows when the proxy runs version 2.
6. Run the case again. It passes now.

To go back, open version 1 under Policy and choose Propose this version again.

### Install a release

The [releases](https://github.com/arkrwn/arkgate/releases) have a binary for
Linux on `amd64` and `arm64`. It needs glibc 2.34 or later, which
Debian 12, Ubuntu 22.04, Rocky Linux 9, Amazon Linux 2023 and Fedora have.
Alpine has musl in place of glibc, so use the image there.

```sh
VERSION=0.1.0-rc.3
ARCH=amd64
NAME=arkgate-$VERSION-linux-$ARCH
URL=https://github.com/arkrwn/arkgate/releases/download/v$VERSION
curl -fLO "$URL/$NAME.tar.gz"
curl -fLO "$URL/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "$NAME.tar.gz"
cd "$NAME"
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

The archive has no CRS rules, because they are a project of their own. Download
and import them, then use the policy that has them. The running proxy takes it
over within seconds:

```sh
curl -fLO https://github.com/coreruleset/coreruleset/releases/download/v4.25.2/coreruleset-4.25.2-minimal.tar.gz
echo "a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e  coreruleset-4.25.2-minimal.tar.gz" | sha256sum --check
tar -xzf coreruleset-4.25.2-minimal.tar.gz
./arkgate import-crs coreruleset-4.25.2/rules/*.conf > quickstart/crs.json
cp quickstart/policy-crs.kdl quickstart/policy.kdl
sleep 5
curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/?q=hello'                       # 200
curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/?q=%3Cscript%3Ealert(1)%3C/script%3E'  # 403
```

[docs/crs.md](docs/crs.md) says what the importer covers and what it skips.
Stop both processes with `kill %1 %2`. To protect your own application, change
the address of `upstream` in [quickstart/arkgate.kdl](quickstart/arkgate.kdl).

The image is `ghcr.io/arkrwn/arkgate` with the version as tag. The
[release guide](docs/release.md#verify) shows how to verify where both come
from. The [Compose guide](deploy/compose/README.md) and the
[Helm chart](deploy/helm/arkgate/README.md) show how to run it.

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

## What it needs

For one proxy with the OWASP Core Rule Set, as a starting point:

| Where | Minimum | Recommended |
| --- | --- | --- |
| Kubernetes, each proxy pod | 500m CPU, 512Mi | 1 CPU and 512Mi requested, limit 1Gi, 2 or more replicas |
| VM, proxy and web UI | 2 vCPU, 2 GB RAM | 2 vCPU, 4 GB RAM |
| Docker Compose, `dev` profile | 2 vCPU, 4 GB RAM, 10 GB of free disk | 4 vCPU, 8 GB RAM, 20 GB of free disk |

In a synthetic test one proxy with 0.5 CPU held 500 requests per second, and
one with 2 CPUs held 1500 to 3000. The [sizing guide](docs/sizing.md) has every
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

| Example | What to look for |
| --- | --- |
| [Login](examples/auth-login.kdl) | Client IP rate limit, burst allowance and store failure policy |
| [Search](examples/search.kdl) | JSON schema, query allowlist, nested key checks and six embedded tests |
| [Admin](examples/admin-geo-ua.kdl) | Country, ASN, User-Agent and diversion |

## Command reference

| Command | Result |
| --- | --- |
| `arkgate check <policy>` | Validate and compile the policy, then print its hash |
| `arkgate test <policy>` | Run embedded assertions against the compiled policy |
| `arkgate explain <policy>` | Print the compiled representation and hash |
| `arkgate serve <process-file>` | Start Pingora listeners and watch the referenced policy |
| `arkgate import-crs <files>...` | Translate local SecRule files into a JSON program and diagnostic report |
| `arkgate import-krakend <file> --out <dir>` | Experimental: translate a KrakenD version 3 JSON file into a policy, upstream lines and a [compatibility report](docs/krakend.md) |

The offline policy evaluator has no shared counters. The proxy enforces rate
limits. Importing a CRS file does not activate it.

## Operating boundaries

- **Identity.** Configure trusted ingress peers before relying on forwarded
  addresses. Public listeners require mutual TLS. Route JWT checks use
  RS256 and a local JWKS refreshed in the background. Applications remain
  responsible for authorization.
- **Bodies.** JSON and URL-encoded form inspection support explicit limits.
  Set route behavior for oversized and unparseable bodies. The current
  proxy replay buffer is 64 KiB. A diversion with a body falls back to a block.
- **Overload.** Past a limit on requests in inspection the proxy refuses new
  ones with 503 and `INSPECT_OVERLOAD` on a route that fails closed. A short
  stall of the machine can be enough for that. A fail-open route forwards them
  without inspection instead. Size it for half the held rate and limit
  connections in front of it, because open connections have no limit of their own.
- **HTTP/2.** Experimental and off by default. A TLS listener can set
  `http2=#true` to offer `h2` and `http/1.1` through ALPN, with bounds on
  concurrent streams, pending resets, header size and idle time. Cleartext
  listeners remain HTTP/1.1. See [ADR 0034](docs/adr/0034-experimental-http2-to-clients.md)
  and [listener settings](docs/config-kdl.md#process-listeners). Each stream
  has its own head deadline. An incomplete head receives GOAWAY with
  `ENHANCE_YOUR_CALM` before the connection closes, while new connections and
  responses that already completed are unaffected.
- **WebSocket.** The handshake is inspected, the messages after it are not.
  Other protocol upgrades are not forwarded. A route that inspects responses
  forwards no upgrade.
- **Rate limits.** Local GCRA enforcement supports bursts and a retry delay.
  Optional Redis coordination is asynchronous and can admit excess requests.
  Read the [store failure semantics](docs/config-kdl.md#global-limit-synchronization).
- **Recovery.** The file-mode proxy retains signed snapshots and a local
  signing key in its state directory. Restrict access to that directory.
  Geographic rules require matching operator-supplied MMDB files.
- **Observability.** JSON audit records on stdout include the request ID,
  the trace ID that the client got in `x-arkgate-trace`, policy generation, decision, matched rules, reasons and timing. The
  Prometheus listener binds to loopback. The dev container uses port 9090.

## CRS coverage and verification

Arkgate supports a documented subset of OWASP CRS 4.25.2 at paranoia
level 1. The [offline importer](docs/crs.md) translates the rules, and a
route can [run them](docs/config-kdl.md#crs-rules) on requests and
responses in enforce or shadow mode. A
[CI inventory](https://github.com/arkrwn/arkgate/actions/runs/49635957104)
on the official fixtures recorded:

- 2,749 of 2,813 PL1 request cases passing, 0 failing, 64 skipped with a reason
- 72 of 77 PL1 response cases passing, 0 failing
- 2,821 of 2,821 messages with the same matched rules as Coraza 3.8.1
- 2,702 requests and 72 responses passing when replayed through a local
  listener, 0 failing. The strict HTTP validation answered 47 requests
  before the rules, and 5 were not fully inspected

The comparison uses the official test setup with stock Coraza, not a
production configuration. The
[regression gate](docs/adr/0017-crs-gate-closed.md) is closed for this
subset. A comparison with the configuration of an existing WAF is a
separate step before any cutover.

A [bounded benchmark](docs/benchmark.md) runs in CI and publishes its
report and raw data. It is a short run on a shared runner. It makes no
claim about production capacity or about speed relative to another
engine.

Read the [latest inventory](https://github.com/arkrwn/arkgate/actions/workflows/crs.yml)
and download `crs-coverage` for individual outcomes. A green inventory job
means the report was generated. It does not establish detection parity.
No production sizing or CRS compatibility claim is made.

Automated checks run in [GitHub Actions](.github/workflows/ci.yml) with
synthetic fixtures. They cover formatting, Clippy, workspace tests and
documentation. [Fuzz jobs](.github/workflows/fuzz.yml) exercise parsers
and normalization. See [verification policy](docs/adr/0009-ci-only-verification.md).

## Repository map

| Component | Responsibility |
| --- | --- |
| [arkgate-engine](crates/arkgate-engine/) | Pure policy evaluation, normalization, matchers and body parsers |
| [arkgate-config](crates/arkgate-config/) | Shared configuration model and format readers |
| [arkgate-policy](crates/arkgate-policy/) | Compilation, hashing, embedded assertions and offline CRS import |
| [arkgate-proxy](crates/arkgate-proxy/) | [Pingora](https://github.com/cloudflare/pingora) integration, enforcement, reload and telemetry |
| [arkgate-cli](crates/arkgate-cli/) | The `arkgate` binary |
| [Design](DESIGN.md) and [decision records](docs/adr/) | Architecture, trade-offs and failure behavior. The design is in Indonesian. |

## Contributing and security

Start with the [contribution guide](CONTRIBUTING.md), [open tasks](https://github.com/arkrwn/arkgate/issues)
and [maintainers](MAINTAINERS.md). Automated contributors should follow
[AGENTS.md](AGENTS.md). See the [changelog](CHANGELOG.md) for unreleased work.

**Report vulnerabilities privately** using the [security policy](SECURITY.md).
Keep credentials, customer data and live traffic out of fixtures and issues.

## Attribution

Arkgate is built on [Pingora](https://github.com/cloudflare/pingora) and
ports the detection of [libinjection](https://github.com/libinjection/libinjection).
It contains no code of Coraza or KrakenD.
[ATTRIBUTION.md](ATTRIBUTION.md) thanks all projects and names their licenses.

## Features

State of version 0.1.0-rc.3 plus unreleased features on this branch.

- **Ready:** built, documented and meant for use
- **Tested:** automated tests run it through a real process or container.
  "Unit tests" means that only its code is tested
- **Experimental:** off by default and can still change or go away, see the
  [rules](docs/release.md#experimental-features)
- **Upcoming:** planned, not built

No production traffic has run through any of it yet.

| Feature | Description | Ready | Tested | Experimental | Upcoming |
| --- | --- | --- | --- | --- | --- |
| **Traffic** | | | | | |
| Listener modes | `waf` in front of one upstream, `waf+gateway` and `gateway` that route by path, method or host | Yes | Yes | | |
| [Route CORS](docs/config-kdl.md#experimental-cors) | Local preflight and browser response headers on gateway listeners, off by default | | Yes | Yes | |
| Strict HTTP validation | Refuses requests that two servers could read differently | Yes | Yes | | |
| [Behavior analysis](docs/config-kdl.md#behavior-analysis) | Failed logins, credential stuffing and path scans per client across requests, with seeded [datasets](docs/behavior-dataset.md) for fast replay. Shadow only: it records and enforces nothing | No | Yes | Yes | |
| HTTP/2 to clients | Experimental opt-in ALPN `h2` and `http/1.1` on TLS listeners, with stream, reset, header and idle limits | No | Yes | Yes | |
| Mutual TLS and trusted ingress | Client certificates, and the client address only from peers you trust | Yes | Yes | | |
| WebSocket | Inspects the handshake. Messages after it pass without inspection | Yes | Unit tests | | |
| Overload protection | Limits inspections in progress and refuses the rest with 503 | Yes | Yes | | |
| [Route rewrite](docs/config-kdl.md#request-rewrite) | Request header changes, an explicit Host and an upstream path prefix, after inspection, off by default | | Yes | Yes | |
| [Response transformation](docs/config-kdl.md#response-transformation) | Removes, renames or keeps fields of a JSON answer by declaration, off by default | | Yes | Yes | |
| [Response cache](docs/config-kdl.md#response-cache) | Keeps answers that are for everybody, in memory with a bound. A blocked request never reaches it, off by default | | Yes | Yes | |
| [Response aggregation](docs/config-kdl.md#response-aggregation) | One JSON answer from 2 to 8 backends for one `GET`, with a timeout and a byte limit for each and a byte budget for all. On a `gateway` listener nothing but that budget limits the fan-outs, off by default | | Yes | Yes | |
| [KrakenD translation](docs/krakend.md) | Offline command that turns a KrakenD version 3 file into routes and a report of what is supported, translated, emulated, unsupported, unsafe or needs manual action. Not compared with a running KrakenD yet | No | Yes | Yes | |
| [TLS to an upstream](docs/config-kdl.md#tls-to-an-upstream) | TLS 1.2 or 1.3 to an upstream, always verified against the configured name and authorities, a failure is a 502 and never a request in plain. No HTTP/2 and no client certificate to an upstream, off by default | | Yes | Yes | |
| [Upstream pools](docs/config-kdl.md#upstream-pools) | An upstream with 1 to 32 endpoints and weights, chosen by power of two choices, with limits on requests in progress per endpoint and per pool, and optional outlier ejection with a half-open trial. No health checks, no retries to another endpoint and no circuit breaker yet: without `outlier` a dead endpoint keeps its share of requests | No | Yes | Yes | |
| [Trace ID](docs/config-kdl.md#trace-id) | 16 random hex digits per request, for the client, the upstream and the audit record | Yes | Yes | | |
| **Detection** | | | | | |
| Own rules | Conditions on address, method, host, path, query, headers and JSON fields | Yes | Yes | | |
| Actions | Block, own answer, or diversion to a honeypot | Yes | Yes | | |
| Shadow mode | Records what a rule would do without doing it | Yes | Yes | | |
| OWASP Core Rule Set | Import of CRS 4.25.2 at paranoia level 1, except the rules that the report lists as skipped | Yes | Yes | | |
| SQL injection and XSS | Port of the libinjection detection to Rust | Yes | Yes | | |
| Body inspection | JSON, forms, multipart and XML with limits on size and time. The content of uploaded files is not inspected | Yes | Yes | | |
| JSON Schema | Checks a body against a subset of JSON Schema | Yes | Unit tests | | |
| Response inspection | Holds a response back until the CRS response rules have seen it, per route | Yes | Yes | | |
| Country and network rules | Lookups in MMDB files that you supply | Yes | Yes | | |
| **Access** | | | | | |
| Local rate limits | Per client or other key, with bursts and `Retry-After` | Yes | Yes | | |
| Shared rate limits | Replicas share counters through Redis and go on without it. Can admit some requests too many | Yes | Yes | | |
| JWT check | RS256 tokens per route with rotating local keys | Yes | Yes | | |
| **Policy and operation** | | | | | |
| KDL, JSON and TOML | One policy model, the same hash in every format, with tests inside the policy | Yes | Yes | | |
| Reload and recovery | Replaces a policy without a restart and starts from the last good one when the new one is broken | Yes | Yes | | |
| Signed snapshots | Proxies accept only signed policies, from a shared directory or over HTTPS | Yes | Yes | | |
| MCP server | [Read requests and propose policies](docs/admin.md#mcp) over HTTPS | Yes | Yes | | |
| API page | [Read examples and send requests](docs/admin.md#openapi) in the web UI | Yes | Yes | | |
| OpenAPI 3.1 | [Admin API description](docs/admin.md#openapi) with examples and errors | Yes | Yes | | |
| Personal access tokens | [Read or propose changes](docs/admin.md#access-tokens) with expiry and a rate limit | Yes | Yes | | |
| Web UI and admin API | Overview, analytics and events with a history of 31 days and filters, policy editor, versions and audit log, over TLS | Yes | Yes | | |
| Roles and approval | Editor, approver and viewer. An enforcing change needs a second person | Yes | Yes | | |
| OpenID Connect | Sign-in for the web UI with PKCE and roles from a claim | Yes | Yes | | |
| Audit log and metrics | JSON records on stdout and Prometheus metrics | Yes | Yes | | |
| Docker Compose | Profiles `dev` and `prod`, with or without the web UI | Yes | Yes | | |
| Helm chart | Proxy and admin role on Kubernetes | Yes | Yes | | |
| Binaries and image | Linux on amd64 and arm64 with build provenance. The first one is the release candidate | Partly | Yes | | |
| **Planned** | | | | | |
| More than one admin process | For the same state | | | | Yes |
| Combined scoring | One score from several signals | | | | Yes |
| AI scoring | Asynchronous and in shadow mode only | | | | Yes |
| Weighted traffic split | Planned, see [ADR 0052](docs/adr/0052-upstream-pools.md) | | | | Yes |
| Response compression | Planned in detail later | | | | Yes |

<p align="center">
  <a href="docs/assets/arkgate-mark.jpeg"><img src="docs/assets/arkgate-mark.jpeg" width="40" alt="Arkgate gate icon"></a><br>
  <a href="LICENSE">Apache License 2.0</a> · <a href="docs/assets/arkgate-logo.jpeg">Logo</a> · <a href="docs/assets/arkgate-mark.jpeg">Icon</a>
</p>
