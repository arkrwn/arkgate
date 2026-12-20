# 0057. The receivers of webhooks follow the shared address rule

- Status: Accepted
- Date: 2026-12-20

## Context

[ADR 0036](0036-webhooks.md) lets an admin name the receiver of a webhook
and has the admin role refuse loopback, private, link-local, shared,
multicast and reserved addresses after the name is looked up.
`webhook-private #true` in the process file then allowed every address,
because a receiver inside the organisation was the only case in mind.

Since then the roles have one module that says what kind of place an
address is, `arkgate_state::address`, which the check of upstreams uses,
see [ADR 0052](0052-upstream-pools.md), section 2. The check of receivers
was a second list of ranges in the webhook module. Two lists drift apart.

A setting that means "inside the organisation" should not also mean the
host of the admin role, the link-local range or the address where a
provider serves the credentials of a machine. Whoever sets the address of
a webhook is an admin of the web UI, and the process file belongs to
whoever runs the host. What the first may reach is the choice of the
second, and the choice should be as narrow as its name.

## Decision

This record amends the paragraph **Receivers** of ADR 0036. The rest of
that record stays: HTTPS only, a verified certificate, no redirect, one
lookup for each attempt and a connection to the address that was checked.

1. The check is `arkgate_state::address::receiver`. The webhook module has
   no list of ranges of its own.
2. Without a setting only an address of the internet is a receiver,
   written plainly or as `::ffff:a.b.c.d`.
3. `webhook-private #true` adds the private ranges, the unique local range
   and the range of carrier NAT `100.64.0.0/10`. Mesh networks place hosts
   in that range, and a receiver there is inside the organisation.
4. A new setting `webhook-network` names a network whose addresses are
   receivers, with at most 64 lines. It is the only way to a receiver on
   loopback or in the link-local range, and only a network that lies wholly
   inside such a range allows it, as for an upstream.
5. An address where a provider serves the credentials or the settings of a
   machine needs a `webhook-network` of its own with `/32` or `/128`. For a
   receiver that also holds for the one in the link-local range.
6. Never a receiver, whatever the settings say: a socket that the admin
   role uses itself, which is where it listens and the `metrics` address of
   each `proxy` line, the unspecified address, multicast and broadcast.
7. The account that set the address sees one text when the name was not
   found and when no address of the answer is allowed. The log of the
   admin role keeps the difference for the operator.

Not chosen:

- **`webhook-private` keeps its old meaning.** It would stay the one
  setting of the admin role that is wider than its name.
- **A second boolean for loopback.** A list of networks says which relay is
  meant and does the same for link-local without a third setting.
- **Carrier NAT only through `webhook-network`.** It would make the common
  mesh setup a matter of two settings, and the range holds no service of
  the host itself. The one provider address in it is refused by point 5.

## Consequences

- A process file with `webhook-private #true` and a receiver on loopback
  needs `webhook-network "127.0.0.1/32"` or the like after the upgrade.
  Until then its deliveries fail, are tried again for a day as every
  failure, and the page shows the reason.
- A receiver whose address is written in a form that carries another
  address, or that is in a reserved range of IPv6, needs a
  `webhook-network` too. Before, some of these counted as the internet.
- The list of provider addresses is what is known and is not complete. A
  network that holds such a service should not be a `webhook-network`.
- The admin role knows the sockets of its own file. It does not know the
  other addresses of its host, so a listener on a second address of the
  host is not recognised as its own.
- The check is tested as a table through the same function that a
  delivery calls, with a lookup that changes its answer between two calls
  and with a receiver that answers with a redirect.
