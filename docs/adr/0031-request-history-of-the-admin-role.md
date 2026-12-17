# 0031. The admin role keeps a history of requests

- Status: Accepted
- Date: 2026-12-17

## Context

The analytics of [ADR 0030](0030-request-details-in-the-audit-log.md) kept
counters in memory, for an hour and for a day. They started again with the
admin role, had only route, reason and decision, and could not answer
questions such as which clients asked for a path last week. The lists of
paths and addresses came from the latest requests only.

Somebody who investigates an attack needs any period, filters on every field
of a request and a way to leave out what is known. Keeping every request
needs a database, which a small installation should not have to run.

## Decision

The admin role stores requests that it reads from the proxies in
`history` inside its `state` directory. There is one file per hour with one
JSON line per request: the audit record, the name of the proxy and a weight.

The weight is the number of requests that a line stands for. The proxies give
out their latest 500 allowed and 500 other requests, so under load the admin
role does not see all of them. It compares the growth of the counters for a
route, reason and decision with the requests it got, and spreads the
difference over them. Sums therefore follow the counters, while values such
as paths are estimates from a sample. The pages say from how many stored
requests an estimate comes.

The size is limited:

- At most 10,000 allowed and 10,000 other requests per hour. A fuller file is
  thinned out, and the weights of what stays grow
- After 25 hours about 200 of each kind per hour stay
- Files are deleted after `history-days`, 31 by default and 366 at most
- Above 512 MiB the oldest files are deleted first

`POST /api/v1/analytics` takes a period, a group and filters. It replaces the
endpoints `statistics/hour` and `statistics/day`. It is a `POST` although it
changes nothing, so that addresses and paths do not end up in the access log
of a proxy in front. The web UI keeps the question behind the `#` of its
address for the same reason.

Audit records also have the `Origin` header, the `Referer` header without
credentials, query and fragment, and up to eight headers that the operator
names with `log_header`. Headers that usually carry secrets are refused.
`log_details #false` leaves all of these out.

This replaces what ADR 0030 says about statistics in memory and about headers
that stay out. The rest of it stays valid.

## Alternatives

- **A database such as ClickHouse or PostgreSQL:** answers more questions
  over more requests, but every installation would have to run it. It stays
  possible as an option for large installations
- **SQLite:** a C library of considerable size for data that is only appended
  and read in the order of time
- **Counters for every field:** paths and addresses have no limit, so their
  number has none either, and filters cannot be combined afterwards

## Consequences

- Client addresses and paths are on disk for a month. They are personal data
  in many places, so the directory is as private as the rest of `state`, and
  `history-days` can shorten the time
- Rare values can be missing when the numbers are estimates. The log of the
  proxies stays the complete record
- A search reads the files of its period, so a month takes longer than an
  hour. Only one search runs at a time
- Two admin roles do not share a history
