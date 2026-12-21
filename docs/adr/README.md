# Architecture Decision Records

Each record captures one decision that is expensive to reverse. An accepted record is not edited. A later decision supersedes it with a new record.

| Record | Title | Status |
| --- | --- | --- |
| [0001](0001-deployment-modes.md) | Deployment modes per listener | Accepted |
| [0002](0002-engine-independent-of-proxy.md) | WAF engine independent of the proxy framework | Accepted |
| [0003](0003-single-config-model.md) | One configuration model, three formats, one active write source | Accepted |
| [0004](0004-proxy-and-admin-roles.md) | Proxy and admin roles in one binary | Accepted |
| [0005](0005-crs-compile-time-importer.md) | OWASP CRS support through a compile time importer | Accepted |
| [0006](0006-local-first-rate-limit-state.md) | Local first rate limit state with asynchronous sync | Accepted |
| [0007](0007-failure-policy-per-route.md) | Failure policy per route | Accepted |
| [0008](0008-rust-sqli-xss-tokenizers.md) | SQL injection and XSS tokenizers written in Rust | Accepted |
| [0009](0009-ci-only-verification.md) | GitHub CI verification and bounded benchmarks | Accepted |
| [0010](0010-crs-gate-and-pilot.md) | CRS regression gate and browser pilot sequence | Accepted |
| [0011](0011-crs-mixed-targets.md) | Bounded XML before mixed CRS targets | Accepted |
| [0012](0012-bounded-multipart.md) | Bounded multipart parsing for CRS upload rules | Accepted |
| [0013](0013-crs-request-enforcement.md) | Imported CRS rules run per route on requests | Accepted |
| [0014](0014-crs-response-inspection.md) | Response rules hold the response body back | Accepted |
| [0015](0015-refused-responses-get-a-status.md) | A refused response gets a status of its own | Accepted |
| [0016](0016-crs-default-for-every-route.md) | A policy wide CRS setting with a per route override | Accepted |
| [0017](0017-crs-gate-closed.md) | The CRS regression gate is closed for the documented subset | Accepted |
| [0018](0018-inspection-workers.md) | Large requests are inspected on bounded worker threads | Accepted |
| [0019](0019-admission-limit.md) | A limit on inspections in progress | Accepted |
| [0020](0020-overload-refusal-keeps-connection.md) | An overload refusal keeps the connection | Accepted |
| [0021](0021-managed-policy-distribution.md) | Signed snapshots in a shared directory | Accepted |
| [0022](0022-admin-role.md) | Admin API and web UI in one binary, with local accounts | Accepted |
| [0023](0023-admin-in-compose.md) | Admin role in Compose, and metrics on a private address | Accepted |
| [0024](0024-snapshots-over-https.md) | Proxies fetch snapshots over HTTPS | Accepted |
| [0025](0025-oidc-sign-in.md) | OpenID Connect sign-in for the admin role | Accepted |
| [0026](0026-rollback-of-the-store.md) | An older store is noticed, not repaired | Accepted |
| [0028](0028-route-cors.md) | Experimental CORS on a gateway route | Accepted |
| [0030](0030-request-details-in-the-audit-log.md) | Audit records name the request | Accepted |
| [0031](0031-request-history-of-the-admin-role.md) | The admin role keeps a history of requests | Accepted |
| [0032](0032-access-tokens.md) | Personal access tokens and API compatibility | Accepted |
| [0033](0033-admin-mcp.md) | MCP on the admin HTTPS listener | Accepted |
| [0034](0034-experimental-http2-to-clients.md) | Experimental HTTP/2 to clients | Accepted |
| [0035](0035-accounts-in-the-web-ui.md) | Accounts are managed in the web UI by a role of its own | Accepted |
| [0036](0036-webhooks.md) | Webhooks are signed and sent at least once from a queue on disk | Accepted |
| [0037](0037-proxy-settings-in-the-snapshot.md) | Upstreams of the proxies come with the signed snapshot | Accepted |
| [0038](0038-alerts-on-request-counts.md) | Alerts count requests in the history and tell the webhooks | Accepted |
| [0039](0039-optional-clickhouse-analytics.md) | Optional ClickHouse storage for analytics | Accepted |
| [0040](0040-route-rewrite.md) | Request header and path rewrite on a gateway route | Accepted |
| [0041](0041-body-transformation.md) | Declarative JSON transformation of a response | Accepted |
| [0042](0042-groups-and-permissions.md) | Groups of the operator's own making, from a fixed list of permissions | Accepted |
| [0043](0043-refused-transformation-on-a-running-request.md) | A refused transformation cuts a response whose header is already out | Accepted |
| [0044](0044-settings-changed-at-run-time.md) | Settings of the admin role that change at run time | Accepted |
| [0045](0045-response-cache.md) | Response cache | Accepted |
| [0046](0046-places-are-matched-leniently.md) | A place is matched as a lenient upstream reads it | Accepted |
| [0047](0047-ambiguous-dot-segments-are-refused.md) | A dot segment that upstreams read differently is refused | Accepted |
| [0048](0048-the-cache-takes-requests-with-known-headers.md) | The cache takes only requests whose headers it knows | Accepted |
| [0049](0049-aggregation-of-several-backends.md) | Aggregation of several backends into one answer | Accepted |
| [0050](0050-websocket-message-inspection.md) | Inspection of WebSocket messages | Accepted |
| [0051](0051-behavior-analysis.md) | Behavior analysis across requests | Accepted |
| [0052](0052-upstream-pools.md) | An upstream can be a pool of endpoints | Accepted |
| [0053](0053-tls-to-an-upstream.md) | TLS to an upstream | Accepted |
| [0054](0054-crs-all-paranoia-levels.md) | CRS at every paranoia level | Accepted |
| [0055](0055-krakend-translation.md) | A KrakenD configuration is translated with a compatibility report | Proposed |
| [0056](0056-aggregation-as-executed.md) | Aggregation as the execution decided it | Accepted |
| [0057](0057-receivers-of-webhooks.md) | The receivers of webhooks follow the shared address rule (amends 0036) | Accepted |
| [0058](0058-behavior-analysis-stage-1-as-executed.md) | Behavior analysis stage 1 as executed (amends 0051) | Accepted |

## Template

```markdown
# NNNN. Title

- Status: Proposed | Accepted | Superseded by NNNN
- Date: YYYY-MM-DD

## Context

## Decision

## Consequences
```
