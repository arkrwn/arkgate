# 0022. Admin API and web UI in one binary, with local accounts

- Status: Accepted
- Date: 2026-12-16

## Context

[ADR 0004](0004-proxy-and-admin-roles.md) separates the admin role from the
proxy, and [ADR 0021](0021-managed-policy-distribution.md) defines what the
two share. Open were the HTTP server, the accounts, the approval rule and
the form of the web UI. The owner asked for TLS only on port 443, with a
self-signed certificate out of the box and a supplied one as the choice of
the operator.

Whoever controls the admin role controls what the WAF blocks, so it is the
most sensitive listener of the system.

## Decision

The admin role is a crate, `arkgate-admin`, in the same binary. It serves
the API and the UI with the HTTP and TLS server of Pingora that the proxy
already uses. The UI is plain HTML, CSS and JavaScript without a build
step, compiled into the binary. This adds no dependency to the supply chain
and no second server to keep up to date.

The listener needs a loopback or private address. An unspecified address
has to be allowed in the process file, for containers. There is no plain
HTTP port, also not for a redirect.

Accounts are local. They are created on the host with `arkgate account`,
which reads the password from standard input. The API cannot create an
account or change a role, so a stolen session cannot either. Passwords are
hashed with scrypt. The account file is read on every request, and a
change of the account ends its sessions at the next one. OIDC comes later
and does not change the roles.

Every account reads. An editor proposes. An approver approves or rejects.
One person can hold both roles and still cannot approve their own change.
The rule holds for every change, not only for enforcing ones, because it
is not possible to tell in general which change weakens protection. A
return to an older version is a new proposal.

A proposal names the version that it was written for. If another version
became active since, or a referenced file changed, the approval is refused.
The policy is compiled and tested again at the approval.

The audit entry is written and synced before the action. If that fails, the
action does not happen.

The dashboard reads the metrics listener of each proxy. The admin role
sends nothing to a proxy and holds about one hour of counts in memory. It
is not a metrics store.

## Consequences

- The admin role can stop without an effect on traffic. Proxies keep their
  active version
- A lost password is reset on the host. A person with write access to the
  state directory can do anything the admin role can, and is trusted
- At least two people are needed for a change. An emergency change by one
  person has no path in the UI
- Sessions and the counts of the dashboard are lost on a restart
- One admin process owns a state directory, and a lock enforces it. A
  second one for availability is not possible yet
- A self-signed certificate protects against a listener on the wire only if
  the person compares its fingerprint, which the process prints at start
