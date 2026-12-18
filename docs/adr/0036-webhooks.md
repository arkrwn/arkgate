# 0036. Webhooks are signed and sent at least once from a queue on disk

- Status: Accepted
- Date: 2026-12-18

## Context

People do not watch the web UI. A change that waits for approval, a proxy
that stopped answering or a new account should reach a chat, a SIEM or an
on-call service. The admin role is the only place that knows all of it.

A sender of HTTP requests inside the most sensitive process of the system
is a risk of its own. Whoever sets the address could make the admin role
call a service next to it that trusts the network, and whoever reads the
messages learns what happens in the WAF.

## Decision

The admin role sends webhooks. A proxy never does and never waits for one.

**Events.** There are three kinds that a webhook can ask for:

- `change`: a change of the policy was proposed, approved, rejected or
  withdrawn, a version was published, and a version runs on every proxy
- `proxy`: a proxy did not answer for 30 seconds, answers again, or refused
  a new policy and kept the one it had
- `account`: an account or a webhook was created, changed or removed, and
  five wrong passwords came for one name in a quarter of an hour

The events of the first and third kind are read from the audit log of the
admin role, so nothing that is logged can be missed by a webhook and no
second list of events has to be kept in step. The address of the person is
left out of the message, since it can be personal data. An alert for many
requests that match a filter needs rules of its own and comes later.

**Message.** One JSON object with `id`, `time`, `event`, `kind`, `webhook`
and, where they apply, `who`, `target` and `detail`. Fields can be added.

**Signature.** Each webhook has a secret of 256 random bits. The header
`Arkgate-Signature` is `t=<seconds>,v1=<hex>`, where the second part is
HMAC-SHA-256 over `<id>.<seconds>.<body>`. The time is the one of the
attempt, so a receiver can refuse a message that is older than a few
minutes, and it remembers the ids of that time to refuse a repeat. The
secret is shown once when it is made. It can be replaced and not read.

**Delivery.** At least once. Messages wait in a file in the state
directory, at most 1,000 for all webhooks, and the oldest goes first when
it is full. A thread of its own sends, one message per webhook at a time
and in order. Success is an answer from 200 to 299 within 5 seconds.
Anything else is tried again after 10 and 30 seconds, 2, 10 and 30 minutes
and then every hour, and given up after a day. A redirect is a failure and
is not followed. A test message is sent once.

**Receivers.** HTTPS only, with a certificate that the system trusts or
that `webhook-ca` in the process file adds. No name and password in the
address. The name is looked up for each attempt, and loopback, private,
link-local, shared, multicast and reserved addresses are refused, also in
the forms that stand for an IPv4 address. The connection goes to the
address that was checked. `webhook-private #true` in the process file
allows private receivers, for a SIEM in the same network.

**Who.** Only an account with the role admin manages webhooks, and each
change takes its password, as for accounts in
[ADR 0035](0035-accounts-in-the-web-ui.md). The audit log has every change
with the name of the host of the receiver and without its path, which is
often a key.

## Consequences

- A receiver can get a message twice and has to look at the id
- The secrets are in `webhooks.json` in the state directory in a readable
  form, since a signature needs them. The file has the same protection as
  the signing key of the snapshots
- Events between two starts are not lost: the place in the audit log is
  kept with the queue. Events of the proxies are, since they are states in
  memory. What the log held before the first start is not sent
- A receiver that is down for more than a day loses messages, and so does a
  queue that is full. The web UI shows the last 20 attempts of each webhook
  with the answer, until the next start
- A receiver that answers slowly holds up the other webhooks for at most 5
  seconds in a round
- The admin role makes outgoing connections for the first time apart from
  the sign-in provider. A network policy has to allow them
