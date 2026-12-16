# 0024. Proxies fetch snapshots over HTTPS

- Status: Accepted
- Date: 2026-12-16

## Context

[ADR 0021](0021-managed-policy-distribution.md) publishes snapshots into a
directory. On Kubernetes the replicas run on several nodes, so that needs a
volume that many nodes can mount. The owner was asked to choose between
such a volume and fetching over HTTPS, and chose HTTPS.

## Decision

The admin role serves the active snapshot at `/snapshot` on its TLS
listener. The endpoint exists only if `snapshot-token` names a file with a
token of at least 32 characters. A request without that token gets status
401. A snapshot cannot be forged, but it shows every rule, so it is not
for everyone who can reach the port.

A proxy with `managed url=...` asks every 2 seconds and sends the tag of
what it has, so an unchanged snapshot is not sent again. After a failure it
waits longer, up to 30 seconds. What it gets goes into a local directory,
and from there the path is the one of ADR 0021: size, signature, hash,
sequence number. The fetching code decides nothing about a policy.

The proxy trusts only the authority in `ca`, and the certificate has to
match the host in `url`. The host may be a name. An address changes when a
Kubernetes service is created again, and the certificate check makes a
wrong answer of the name service harmless.

Both sides read the token again for each use, so a new one needs no
restart.

Asking was chosen over a pushed change. The admin role would have to know
every replica, and a replica would need one more listener.

## Consequences

- A change arrives up to 2 seconds and one transfer later than with a
  shared directory
- A proxy keeps its policy while the admin role is away, also across a
  restart with the same `state`. A new replica without any state does not
  start until the admin role answers
- Whoever has the token can read the policy. They cannot change it
- `arkgate_reload_total{result="unreachable"}` counts failed
  questions. The log has the reason once per series of failures
- The dashboard still needs a fixed address for each proxy
