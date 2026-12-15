# Arkgate

Arkgate is an open source web application firewall and gateway written in Rust on top of [Pingora](https://github.com/cloudflare/pingora). It is designed to run as a standalone middleware in front of any HTTP backend, with or without a CDN or another gateway around it.

> **Project status: early development.** The policy tooling works: you can write a policy, validate it, and run its embedded tests. There is no proxy yet, so Arkgate cannot filter traffic. Do not plan a deployment around this repository until a release exists. Progress is tracked in [BUILD.md](BUILD.md).

## Try the policy tooling

You need a recent stable Rust toolchain.

```bash
git clone https://github.com/arkrwn/arkgate.git
cd arkgate
cargo build --release

# Validate a policy and print its hash
./target/release/arkgate check examples/search.kdl

# Run the tests embedded in the policy
./target/release/arkgate test examples/search.kdl

# Print the compiled policy as JSON
./target/release/arkgate explain examples/search.kdl
```

The same policy can be written in KDL, JSON, or TOML and compiles to the same hash. See [examples/](examples/) and [docs/config-kdl.md](docs/config-kdl.md).

## Why Arkgate

- **One process, three roles.** Each listener runs as a WAF in front of an existing gateway, as a WAF and gateway combined, or as a gateway only.
- **Decisions that can be explained.** Every allow, block, or divert carries reason codes and the policy version that produced it.
- **Policy is compiled, not interpreted per request.** Configuration is validated, compiled, and tested before it becomes active. A broken policy never replaces a working one.
- **No hard dependency on a CDN.** Client identity comes from verified ingress peers, never from headers a client can set.
- **Built to scale out.** Proxy replicas are identical and keep serving when the admin service or the shared state store is unavailable.

## Features and capabilities

This section lists what Arkgate is being built to do. Most of it is not implemented yet. [BUILD.md](BUILD.md) shows what exists today and which milestone delivers each group.

### Inline decisions

- Allow, shadow (log only), block, custom status or response, and divert to an isolated honeypot
- A blocked request is never forwarded to an upstream
- Credentials are stripped before a request is diverted to a honeypot
- Reason codes and the policy version on every decision
- Failure policy per route: fail open or fail closed

### Rate limiting

- Limits per host, method, route, IP or CIDR, IPv6 prefix, verified account, tenant, and keys taken from the request body
- GCRA with burst support and a separate counter per rule
- Local enforcement with asynchronous sync across replicas
- Cached verdicts that propagate to other replicas ahead of counters
- Defined behavior when the shared store is unavailable
- Handling for shared NAT, legitimate traffic spikes, and key cardinality attacks
- Hot reload and rollback of limits without resetting counters

### Custom rules

- Match on source IP and CIDR, country, ASN, host, path, method, any header including User-Agent, cookies, query, and body
- Combine conditions with all, any, and not
- Regular expressions with linear time matching, checked at compile time
- Shadow mode per rule
- Narrow exceptions with a required owner and expiry
- Tests embedded in the policy that must pass before it activates

### Request and response inspection

- One documented normalization pass for path, headers, and query
- JSON and form body parsing with limits on size, depth, key count, and inspection time
- Schema validation and field allowlists for JSON bodies
- Explicit behavior for oversized and unparseable bodies
- Query allowlists for APIs in front of search backends such as Elasticsearch
- Response header and body inspection, enabled per route
- Strict HTTP validation that rejects ambiguous requests

### Client identity and trust

- Identity taken only from verified ingress peers, by CIDR and mutual TLS
- Support for `CF-Connecting-IP`, hop based `X-Forwarded-For`, and direct connections
- Client supplied identity headers are stripped and overwritten
- Rejection of direct access that bypasses the ingress
- JWT verification through JWKS with an algorithm allowlist
- An audit trail of the proxy chain for every request

### Adaptive detection

- Brute force detection on authentication routes
- Probing and scanning detection
- Cross request anomaly signals
- Signals of possible object access abuse, with clear limits on what a WAF can know
- Scoring with decay, reason codes, graduated actions, and automatic expiry

### OWASP CRS

- A compile time importer for a documented subset of CRS 4.25 LTS at paranoia level 1
- Request and response phases
- SQL injection and XSS tokenizers written in Rust
- An importer report that lists translated and skipped rules
- Published regression results before any compatibility claim

### Optional AI scoring

- Asynchronous scoring of ambiguous cases, in shadow mode first
- Local detection keeps working when the provider is slow or down
- AI can raise a score but can never turn a block into an allow
- Only derived features are sent, never tokens, secrets, or raw customer data
- Pluggable providers behind one interface

### Gateway

- Routing by host, path, method, and header
- Load balancing, health checks, retries, failover, circuit breakers, and outlier ejection
- TLS termination, mutual TLS, HTTP/1.1, HTTP/2, gRPC, and WebSocket passthrough
- Header and path rewrite, and CORS
- Aggregation of several backends into one response
- Declarative response transformation
- Response cache, enabled per route and always behind the WAF decision
- Zero downtime upgrades

### Configuration and policy lifecycle

- KDL 2.0.0, JSON, or TOML from a single schema
- Validation, compilation, and embedded tests before a policy becomes active
- Atomic hot reload, policy versioning, and last known good fallback
- Canary rollout and one step rollback
- Admin API and web UI with OIDC or local accounts, roles, and two person approval
- Signed policy snapshots distributed to every replica
- A command line tool with `check`, `test`, `explain`, and `import-crs`

### Operations

- Audit log with secrets redacted at the source
- Separate audit log for admin actions
- Prometheus metrics for decisions, latency, reloads, and state sync
- Overload protection with staged load shedding
- Graceful shutdown with connection draining
- Stateless proxy replicas that scale horizontally
- Docker Compose profiles for development and production
- Helm chart for Kubernetes with autoscaling and disruption budgets

## Deployment modes

| Mode | WAF engine | Routing | Typical placement |
| --- | --- | --- | --- |
| `waf` | On | Single upstream plus honeypot | In front of KrakenD, Envoy, Istio, or NGINX |
| `waf+gateway` | On | Full | Directly in front of services |
| `gateway` | Off, except strict HTTP validation and identity resolution | Full | Internal paths that need no inspection |

## Configuration preview

This is part of [examples/auth-login.kdl](examples/auth-login.kdl). The syntax may still change before the first release.

```kdl
route "auth-login" {
    match host="api.example.com" method="POST" path="/v1/auth/login"
    upstream "krakend"
    on-engine-error "fail-closed"

    body content-type="application/json" {
        max-bytes 8192
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }

    rate-limit "login-per-ip" {
        key "client-ip"
        limit 10 per="1m" burst=5
        scope "global"
        on-store-error "local"
        action "block" status=429 reason="RL_LOGIN_IP"
    }
}
```

## What Arkgate does not do

- It does not replace authorization in your application. A WAF cannot know who owns an object.
- It does not replace query and privilege limits in backends such as Elasticsearch.
- It does not absorb volumetric network layer attacks. Keep a CDN or a load balancer in front for that.
- It does not run scripts or plugins in the request path.

## Performance and compatibility claims

This project makes no performance claim and no OWASP CRS compatibility claim until the benchmark and regression reports described in [DESIGN.md](DESIGN.md) are published in this repository. Any figure in the design document is a target or an assumption.

## Documentation

| Document | Purpose |
| --- | --- |
| [DESIGN.md](DESIGN.md) | Architecture, trade-offs, failure matrix, and decision log (written in Indonesian) |
| [BUILD.md](BUILD.md) | Milestones and acceptance criteria |
| [docs/config-kdl.md](docs/config-kdl.md) | Policy configuration reference for KDL |
| [examples/](examples/) | Example policies in KDL, JSON, and TOML |
| [docs/adr/](docs/adr/) | Architecture decision records |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Branching, commits, pull requests, and release rules |
| [AGENTS.md](AGENTS.md) | Task workflow for automated contributors and the captain's merge rules |
| [MAINTAINERS.md](MAINTAINERS.md) | Who owns the project and who merges |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Design changes go through an architecture decision record.

## Security

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md).

## License

Arkgate is licensed under the [Apache License 2.0](LICENSE).
