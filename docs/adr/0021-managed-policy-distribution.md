# 0021. Signed snapshots in a shared directory

- Status: Accepted
- Date: 2026-12-16

## Context

[ADR 0004](0004-proxy-and-admin-roles.md) has the admin role sign policy
snapshots and proxies verify them. It leaves open what a snapshot store
looks like, what exactly is signed, and how a proxy treats an old snapshot
that still has a valid signature.

[ADR 0010](0010-crs-gate-and-pilot.md) puts the synthetic M5 drills before
the browser pilot. On 2026-12-16 the owner asked for a web UI that can be
tried first. The rest of that record stands: production evidence is tracked
on its own, and neither the pilot nor a green workflow authorizes a traffic
switch.

## Decision

The first store is a directory. It holds one file, `active.json`, with the
sequence number, the policy hash, the compiled policy and an Ed25519
signature over the number and the hash. Publishing writes a new file,
syncs it and renames it over the old one. The file is the snapshot and the
pointer to the active version at the same time, so the two cannot disagree.
Earlier versions stay with the admin role and not in the store.

The admin role owns the private key. It creates the key on first start and
refuses to use one that others can read. A proxy is configured with the
public key, at a path of its own choice outside the store.

A proxy checks the size, the signature and the hash, and then its own
conditions, such as the upstream names that the policy uses. It refuses a
snapshot whose sequence number is lower than the one it runs. Going back to
an earlier policy is a new publication with a higher number.

A proxy has one policy source, `policy` or `managed`. Each source has its
own cache, because each counts its own sequence numbers.

The metrics listener of a proxy, which is loopback only, also answers
`/events` with the latest 500 audit lines that were not a plain allow. The
admin role reads both to show what each replica does.

## Consequences

- Write access to the store can stop updates. It cannot change a policy or
  bring an old one back.
- A proxy that loses the store keeps its policy, also across a restart.
- A proxy that has never seen a snapshot does not start.
- Whoever has the private key decides the policy of every replica. Key
  rotation means a new key pair and a restart of the proxies, because a
  proxy knows one key.
- Several hosts need a shared or synchronized directory. The store
  compatible with Redis that the design names is still open.
- Any local process on a proxy host can read `/events`, including client
  addresses. The same lines are on the standard output of the proxy.
