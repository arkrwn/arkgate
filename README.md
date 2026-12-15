# Arkgate

Arkgate is an open source web application firewall and gateway written in Rust on top of [Pingora](https://github.com/cloudflare/pingora). It is designed to run as a standalone middleware in front of any HTTP backend, with or without a CDN or another gateway around it.

> **Project status: design phase.** There is no runnable code yet. The architecture is described in [DESIGN.md](DESIGN.md) and the work is tracked in [BUILD.md](BUILD.md). Do not plan a deployment around this repository until a release exists.

## Why Arkgate

- **One process, three roles.** Each listener runs as a WAF in front of an existing gateway, as a WAF and gateway combined, or as a gateway only.
- **Decisions that can be explained.** Every allow, block, or divert carries reason codes and the policy version that produced it.
- **Policy is compiled, not interpreted per request.** Configuration is validated, compiled, and tested before it becomes active. A broken policy never replaces a working one.
- **No hard dependency on a CDN.** Client identity comes from verified ingress peers, never from headers a client can set.
- **Built to scale out.** Proxy replicas are identical and keep serving when the admin service or the shared state store is unavailable.

## Planned capabilities

| Area | Scope |
| --- | --- |
| Inline decisions | Allow, shadow, block, custom response, divert to an isolated honeypot |
| Rate limiting | Per host, method, route, IP or prefix, verified account, and tenant, across replicas |
| Custom rules | IP and CIDR, country, ASN, host, path, method, any header, query, and body |
| Body inspection | JSON and form bodies with size, depth, and time limits, plus schema validation |
| Client identity | Trusted ingress with mTLS, hop-based forwarded headers, JWT verification |
| Adaptive detection | Brute force and probing signals with scoring, reason codes, and expiring exceptions |
| OWASP CRS | A documented subset through a compile-time importer |
| Gateway | Routing, load balancing, health checks, aggregation, transformation, cache |
| Configuration | KDL, JSON, or TOML from one schema, plus an admin API and web UI |
| Deployment | Docker Compose for development and production, Helm chart for Kubernetes |

All of the above is planned work. See the milestone list in [BUILD.md](BUILD.md) for what exists today.

## Deployment modes

| Mode | WAF engine | Routing | Typical placement |
| --- | --- | --- | --- |
| `waf` | On | Single upstream plus honeypot | In front of KrakenD, Envoy, Istio, or NGINX |
| `waf+gateway` | On | Full | Directly in front of services |
| `gateway` | Off, except strict HTTP validation and identity resolution | Full | Internal paths that need no inspection |

## Configuration preview

The syntax below is a proposal from the design document and may change before the first release.

```kdl
route "auth-login" {
    match host="api.example.com" method="POST" path="/v1/auth/login"
    upstream "krakend"
    on-engine-error "fail-closed"

    rate-limit "login-per-ip" mode="enforce" {
        key "client.ip"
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
| [docs/adr/](docs/adr/) | Architecture decision records |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Branching, commits, pull requests, and release rules |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |

## Contributing

Contributions are welcome once the first milestone lands. Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Design changes go through an architecture decision record.

## Security

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md).

## License

Arkgate is licensed under the [Apache License 2.0](LICENSE).
