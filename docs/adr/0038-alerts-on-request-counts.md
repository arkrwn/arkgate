# 0038. Alerts count requests in the history and tell the webhooks

- Status: Accepted
- Date: 2026-12-18

## Context

Webhooks ([ADR 0036](0036-webhooks.md)) tell about changes, proxies and
accounts. They say nothing about traffic. An attack that the policy blocks
is visible in Analytics only to a person who looks there.

The proxies have counters for Prometheus, and an operator with Alertmanager
can alert on them. Many do not run one. The counters also know only a route,
a decision and a reason, not a path, a client or a header.

The admin role keeps a history of requests
([ADR 0031](0031-request-history-of-the-admin-role.md)) that Analytics
questions with filters. The same question can be asked by a timer.

## Decision

An alert is a name, the filters of an Analytics question, a limit and a
period of 1 to 60 minutes. Twice a minute the admin role counts the
requests of the period that match the filters.

- When the count reaches the limit, the event `alert.fired` goes to every
  webhook that asked for the kind `alert`
- When the count is under the limit again, `alert.ended` goes out
- Between the two nothing is sent, so an attack of an hour is two messages

The messages carry the count, the limit and the minutes. They do not carry
requests, clients or paths: a webhook leaves the system, and the history
holds addresses of people.

Alerts are kept with the webhooks in `webhooks.json`, with the state
"over the limit" of each, so a start of the admin role in the middle of an
attack does not tell about it a second time. At most 16 alerts exist, since
each one reads the files of the history twice a minute.

An admin creates, changes and removes alerts with their own password, like
webhooks. The audit log has an entry for each change.

There is no language for conditions and no chart of an alert. The filters
are those of Analytics, and an alert is made there from the filters that
show the traffic in question.

## Consequences

- The count is that of Analytics. Under load the history is a sample, and
  the count is then an estimate. A limit near the usual traffic of a busy
  site starts and ends often
- The history follows the proxies by 5 seconds and the count by up to 30
  more, so an alert tells after about half a minute at the earliest
- Requests that pass while the admin role does not run are not counted. An
  alert is no replacement for the counters of the proxies where an
  Alertmanager exists
- An alert without a webhook of the kind `alert` tells nobody. The page
  says so
- A period is at most 60 minutes. Longer trends belong to Analytics
