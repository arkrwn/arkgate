# 0023. Admin role in Compose, and metrics on a private address

- Status: Accepted
- Date: 2026-12-16

## Context

[ADR 0022](0022-admin-role.md) has the admin role read the metrics listener
of each proxy. That listener accepted loopback addresses only, so the two
roles had to share a host and a network namespace. A proxy also needs the
public key of the admin role, which lies in a directory next to the
private key.

## Decision

The metrics listener accepts a private address as well. An unspecified or
public address is still refused. The listener has no authentication, and
`/events` holds client addresses. A private address is therefore a choice
of the operator, who has to limit who can reach it.

The admin role can write a copy of its public key to a second place with
`public-key`. The copy must not lie in the store. Otherwise whoever can
write the store could replace the key and the snapshot together.

In Compose the admin role is an extra file, `admin.yaml`, on top of the
`prod` profile. Three volumes keep the roles apart. The state of the admin
role is mounted in its container only. The store and the key are mounted
read only in the proxy. A network without a route to the outside, which
only the two roles join, carries the metrics.

The host publishes the web UI on port 443 of loopback by default.

## Consequences

- The `prod` profile without the extra file works as before
- The proxy waits for the admin role at `docker compose up`. After that it
  does not depend on it
- The control network has fixed addresses, because the process files take
  no host names. They have to be changed if the subnet is taken
- Kubernetes is not covered. There the replicas have changing addresses and
  run on several nodes, so a shared directory needs a volume that many
  nodes can mount
