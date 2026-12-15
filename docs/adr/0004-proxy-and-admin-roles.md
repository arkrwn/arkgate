# 0004. Proxy and admin roles in one binary

- Status: Accepted
- Date: 2026-12-15

## Context

A web UI that can change policy, combined with many proxy replicas, needs a place to store policy versions and a way to distribute them. A separate control plane product would add services, protocols, and operational cost that a small team cannot carry.

## Decision

Arkgate ships as one binary with two roles.

- `proxy`: the data plane. It serves traffic, holds the active and last known good snapshots, and never accepts writes from the network.
- `admin`: the admin API and web UI. It compiles policy, stores versions, signs snapshots, and moves the active version pointer.

The admin role writes signed snapshots to a `SnapshotStore`. Each proxy watches the active pointer, fetches the snapshot, verifies its signature and hash, and swaps it in atomically. Store implementations are a directory and a Redis compatible store.

The admin API listens on a separate listener that is never public. It requires authentication through OIDC or local accounts, has `viewer`, `editor`, and `approver` roles, and requires an approver other than the author for enforcing changes.

## Consequences

- A proxy keeps serving with its last snapshot when the admin role or the store is down.
- On one machine both roles can run in one process. On Kubernetes they are separate workloads.
- The admin plane is the most valuable target in the system and needs its own audit log and tests.
- Snapshot signing keys must be managed and rotated.
