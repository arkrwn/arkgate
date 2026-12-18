# 0030. Audit records name the request

- Status: Accepted
- Date: 2026-12-17

## Context

An audit record held the decision, the route, the rules and the addresses,
and nothing that says which request it was. Somebody who looked at a blocked
request in the web UI could not tell what was asked for, and so could not
tell an attack from a false positive. The web UI also showed only requests
that a rule acted on, so nobody could see that normal traffic passed.

Paths, queries and headers can carry personal data and secrets. Queries,
cookies and authorization headers often do. Paths do so less often, for
example in links that reset a password.

## Decision

Each record also has the method, the protocol, the host name, the path
without its query and the user agent. The host name, the path and the user
agent are cut after 256 bytes. With an operator database for countries or
networks, the record has those two as well, when the inspection looked them
up.

The query, all other headers, bodies and response content stay out.

`log_details #false` in the process file leaves out the host name, the path
and the user agent.

The metrics listener keeps two lists for the admin role: the latest 500
requests that a rule acted on, and the latest 500 that were allowed. They are
separate, so normal traffic never pushes an attack out. This replaces the
single list of [ADR 0021](0021-managed-policy-distribution.md).

The admin role counts every request by route, reason and decision from the
metrics, per minute for an hour and per 15 minutes for a day. It keeps them
in memory.

## Consequences

- A log line is longer, so a log needs more space
- Whoever reads the log or the metrics listener learns which paths a client
  address asked for. Both were to be protected as personal data before, and
  that matters more now
- An application that puts secrets into paths needs `log_details #false`
- Addresses, hosts and paths in the statistics come from the two lists. Under
  heavy traffic they are a sample. The counts of requests are complete
- The statistics start again when the admin role restarts. Longer periods
  belong in a monitoring system that reads the metrics
