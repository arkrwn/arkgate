# 0037. Upstreams of the proxies come with the signed snapshot

- Status: Accepted
- Date: 2026-12-19

## Context

A proxy reads its listeners, its upstreams and its limits from its process
file on the host. A new address for an upstream means an edit on every host
and a restart. Such a change has no version, no approval by a second person
and no way back, while the policy has all three through the admin role of
[ADR 0022](0022-admin-role.md) and the signed snapshots of
[ADR 0021](0021-managed-policy-distribution.md).

Issue 220 asks that these settings become part of the signed snapshot. The
settings are not all of one kind:

- An **upstream** is a name with an address. The proxy looks the address up
  for every request, so a new one can count from the next request on
- A **limit of a listener**, such as `head-timeout` or `max-connections`, is
  given to the listener when the process starts
- The **address, the mode and the certificate of a listener**, the metrics
  address, the state directory and the files with keys are sockets and files
  of the host. The process cannot start without them, and the admin role
  cannot know what a host has

There is also a risk that the policy does not have. Whoever can change the
address of an upstream decides where the requests of the clients go. A
wrong address can send them to a metadata service, to the admin port of
another system or out of the network.

## Decision

### What moves

The snapshot can carry the **upstreams**: name, address and whether it is a
honeypot. Nothing else moves in this version.

Limits of a listener can follow in a later version. This record decides for
them only that they would count for new connections and that they keep the
ranges of the process file. They need a listener that reads its limits from
a place that can change, and that is work of its own.

What a process needs to start stays in its file for good: the addresses, the
modes and the certificates of the listeners, the metrics address, the state
directory, the number of threads, the files for JWT keys and for the country
lookup, and how the proxy finds the admin role.

### One snapshot, one version

The snapshot gets a second part named `settings` beside the policy. Both
have one sequence number, one hash and one signature, and a proposal changes
both at once. A policy that names a new upstream and the address of that
upstream can therefore not arrive apart.

A snapshot without `settings` is written and signed exactly as today, so the
snapshots of today stay valid. One with `settings` is signed with a new
first line in the signed message, so that the two forms cannot be taken for
each other. A proxy of an older release refuses a snapshot with a part that
it does not know and keeps its last good one. Proxies are therefore updated
before the first proposal with settings is approved, and the page of the
proxies shows which of them is behind.

A version in the history is the policy and the settings together. Going
back to an older version publishes both again with a higher sequence number.

### The file stays the floor

The upstreams of the process file stay. An upstream of the snapshot with the
same name and the same kind replaces the address of the file, and one with a
new name is added. The snapshot cannot take an upstream of the file away.
A proxy without a snapshot, or one that never saw settings, works as today.

The check of a policy against the upstreams, which exists today, runs
against the joined list. A snapshot whose policy names an upstream that
neither the file nor the settings have is refused as a whole.

### The host decides where traffic may go

The process file of a proxy gets `upstream-networks`, a list of networks.
An address from the snapshot must be inside one of them. Without the
setting, a proxy refuses every snapshot that carries upstreams. An
installation that does not set it therefore sees no change, and nobody can
move traffic from the web UI before somebody with access to the host
allowed a network.

These addresses are refused also inside an allowed network: the unspecified
address, port 0, and the addresses that the proxy itself listens on,
its metrics address included. The file of the admin role has the same
setting, and a proposal with an address outside of it is refused with `422`
before anybody can approve it. The check in the proxy stays the one that
counts, since each host knows its own network.

A proxy that refuses a snapshot keeps its last good one, policy and
settings, as it does today with a policy that it cannot use. The refusal is
counted and written to its log, and the admin role shows the proxy as
behind.

### Who may change them

No new permission. The settings change through a proposal, so `propose`
makes the change and `approve` of another person makes it active, with an
entry in the audit log that names the old and the new address. The settings
have no secret in them.

### Requests on the way

A request that already has its upstream finishes there. Connections to the
old address that wait for reuse are not used again, because the proxy keeps
them by address, and they close when their idle time ends.

## Alternatives

- The address inside the policy document, on the route: rejected. A policy
  is tested and moved between environments as it is, and an address is a
  fact of one environment. The guard of the host would also have to read
  into the policy
- A second snapshot with its own sequence for the settings: rejected. A
  policy and the upstream that it names would arrive at different times,
  and a proxy would refuse the first of the two
- Everything of the process file in the snapshot, listeners included:
  rejected. A listener is a socket and a certificate file, and a mistake
  there takes the proxy off the network with no way to send the correction
- No guard on the host, since the snapshot is signed: rejected. The
  signature says that the admin role sent it. It does not say that the two
  people who approved it knew the network of every host
- Names from DNS in place of addresses: not in this version. The process
  file takes addresses only today, and a name adds the questions of when it
  is looked up and what an answer may be

## Consequences

- An account that can approve a policy can also move traffic, inside the
  networks that the host allows. The docs say so where `upstream-networks`
  is described
- A change of an address needs no restart and no access to a host, and it
  has a version, an approval and a way back
- The snapshot format grows by one optional part. Admin and proxies of
  different releases work together as long as no settings are published
- It comes in steps, each one a pull request: the snapshot format with the
  settings in the hash, then the proxy with the joined list and the guard,
  then proposals and the API in the admin role, then the pages of the web
  UI. Until the third step no snapshot with settings exists outside of tests
- Limits of listeners and the rest of the Settings page of issue 220 are
  not done by this record
