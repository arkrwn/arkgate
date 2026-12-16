# 0026. An older store is noticed, not repaired

- Status: Accepted
- Date: 2026-12-16

## Context

[ADR 0021](0021-managed-policy-distribution.md) says that write access to
the store cannot bring an old policy back. A review showed two gaps. An old
snapshot keeps a valid signature, so a proxy without a cache loads it. And
an admin role that started with an old snapshot in its store took the newer
version for a publication that never finished, removed it and later gave its
number to another policy.

## Decision

The admin role keeps the number of the last published version in its own
state directory, which the store does not share. It does not start when the
store holds an older one, and names both numbers. It does not publish the
newer version again by itself, because an older store is either an attack or
a wrong backup, and a person should see it.

While it runs, the admin role verifies a snapshot before it serves it to
proxies and refuses one that is older than the active version. A proxy that
fetches over HTTPS therefore gets no old policy, also with an empty cache.

A proxy refuses another policy that has the number of the one it runs.

## Consequences

- A proxy that reads the store as a directory and has lost its state still
  loads any snapshot with a valid signature, because it has nothing to
  compare it with. Keep `state` on storage that survives a restart, or use
  HTTPS. The Compose files do the first and the Helm chart the second
- After a restored backup the store and the state directory must be of the
  same time. Otherwise the admin role says which version is missing
- The proxies keep running while the admin role refuses to start
