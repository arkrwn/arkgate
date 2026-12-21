# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Versioning starts with the first release that contains code.

## [Unreleased]

### Added

- A request that the WAF or another part of the proxy blocked is observed by the behavior layer as no failed sign-in, while an answer from the upstream with a failure status still counts. See [Behavior analysis](docs/config-kdl.md#behavior-analysis)
- The policy compiler reports a warning when a route has a `login` behavior node without an `account` node, because `credential-stuffing` can never fire there. The warning does not change the compiled policy or its hash. See [Behavior analysis](docs/config-kdl.md#behavior-analysis)
- Experimental: `arkgate import-krakend` reads `https://` backend hosts and `client_tls`: a host name or an IP literal produces a commented `upstream` with a `tls` block for the operator to complete, a simple `ca_certs` path maps to the `ca` of that block, and TLS settings that weaken verification are unsafe and never written. See [KrakenD translation](docs/krakend.md)
- Experimental: the proxy counts failed logins, account names and missing paths per client on the routes with a `behavior` node and records the stage of a client as a reason in `shadow_reasons` and in the new optional field `behavior` of the audit record, with metrics `arkgate_behavior_*`. **It only records:** no verdict changes an answer and `mode "enforce"` is refused. A route with the role `login` needs a `method`. `behavior-cells` in the process file sets the size of the table, which exists only when the policy has the block. See [Behavior analysis](docs/config-kdl.md#behavior-analysis)
- A policy can carry a `behavior` block and a route a `behavior` node, as [ADR 0051](docs/adr/0051-behavior-analysis.md) plans them: three signals, their scores and stages that only record. The compiler checks every bound and the block is part of the policy hash. A policy without the block keeps its hash. See [Behavior analysis](docs/config-kdl.md#behavior-analysis)
- Experimental: a pool of 1 to 32 `endpoint` lines is served. Each request goes to one endpoint by power of two choices over the weights and the requests in progress, with `tls` of the pool on every endpoint, for passed on, held and aggregate requests alike. A pool of one endpoint connects exactly as a single upstream with that address. An endpoint takes at most 1024 requests in progress by default, or the values of its `limit` line; `limit requests=N` caps the pool as a whole. When no place is free the request gets `503` with `Retry-After: 1` and the reason `UPSTREAM_OVERLOAD`, and the client connection stays open when the request was read to its end. With an `outlier` line, failures in a row eject an endpoint for a growing time up to `max-eject`, with the share cap and one half-open trial; `outlier-status` and `timeouts=#true` add the statuses and read timeouts that count. **There are still no health checks, no retries to another endpoint and no circuit breaker, so without an `outlier` line a dead endpoint keeps receiving its share of requests, which fail with 502.** The audit record of such a request has the new optional fields `upstream` and `endpoint`, a keyed hash and never an address, and the metrics `arkgate_upstream_in_flight`, `arkgate_upstream_endpoints`, `arkgate_upstream_refused_total` and `arkgate_upstream_ejections_total` show each pool. A pool with a `dns`, `health`, `breaker` or `retry` line, and a split, still stop the start. See [Upstream pools](docs/config-kdl.md#upstream-pools)
- The process file can describe an upstream as a pool of endpoints with weights, a `dns` source and the lines `health`, `outlier`, `breaker`, `retry` and `limit`, and a `split` between upstreams with a `split-key`, as [ADR 0052](docs/adr/0052-upstream-pools.md) plans them. The file is read and every bound is checked. **Nothing acts on `dns`, `health`, `breaker`, `retry` or a `split` yet**, and a proxy does not start with a file that asks for one. A file without these blocks is read and written as before. See [Upstream pools](docs/config-kdl.md#upstream-pools)
- A policy can carry a `behavior` block and a route a `behavior` node, as [ADR 0051](docs/adr/0051-behavior-analysis.md) plans them: three signals, their scores and stages that only record. The compiler checks every bound and the block is part of the policy hash, but **the proxy does not read it yet**, so it protects nothing. A policy without the block keeps its hash. See [Behavior analysis](docs/config-kdl.md#behavior-analysis)
- Experimental: `arkgate import-krakend <file> --out <dir>` reads a KrakenD version 3 configuration in JSON and writes a policy, upstream lines and a compatibility report with the classes supported, translated, emulated, unsupported, unsafe and manual action. An endpoint with a setting that cannot be carried over safely gets no route unless each unsafe kind it has is named in `--allow-unsafe <kinds>`, see [the guide](docs/krakend.md) and [ADR 0055](docs/adr/0055-krakend-translation.md)
- Experimental: `arkgate import-crs --paranoia-level N` translates the CRS rules up to paranoia level N and each rule carries its level, and `detection-level` and `blocking-level` in a `crs` setting choose the rules that run and the scores that can block, per route. Both default to 1, so a policy that names neither keeps its behaviour and its hash, and level 1 is the way back. See [paranoia levels](docs/crs.md#paranoia-levels) and [ADR 0054](docs/adr/0054-crs-all-paranoia-levels.md)
- Experimental: an `upstream` of the process file can have a `tls` block with `server-name` and an optional `ca` file. The proxy then speaks TLS 1.2 or 1.3 to it and always verifies the chain and that name, a failure is a 502 with `UPSTREAM_TLS_ERROR`, and a CA file that cannot be read keeps the last good one, see [ADR 0053](docs/adr/0053-tls-to-an-upstream.md) and [TLS to an upstream](docs/config-kdl.md#tls-to-an-upstream)
- A release also has a CycloneDX list of the packages of the image for each architecture and `release-metadata.json` with the commit, the compiler, the hash of `Cargo.lock` and the digest of the base image. The image is signed with cosign without a stored key, and the release is built with a pinned compiler. Nothing claims that a build can be reproduced bit for bit, see [the release guide](docs/release.md#verify)
- A W3C `traceparent` of the caller is checked, goes on to the upstream as it is, and its trace ID is in the audit record as `trace_context`. One in another form is removed together with `tracestate`, see [the configuration reference](docs/config-kdl.md#w3c-trace-context)
- The ClickHouse guide documents the `cache` column of the audit table, next to `transform` and `trace`
- The web UI and the analytics API find a request by its trace ID: the filter field `trace` with the operator `is`, and the details of an event show the ID. A ClickHouse table needs the new column `trace`, see [the admin guide](docs/admin.md#find-a-request-by-its-trace-id)
- The Events page offers **Search the whole history** when a trace ID is not found in the chosen period, and names the likely causes when no stored request has the ID
- Every request has a trace ID of 16 hex digits. The client gets it in `x-arkgate-trace` on every answer, also on a block, the upstream gets it on the request, and the audit record has it as `trace`. It is random and says nothing about the request, the time or the proxy, see [the configuration reference](docs/config-kdl.md#trace-id)
- Experimental: `cache-response` on a route keeps answers of the upstream in the memory of the proxy and gives them again, under the rules of [ADR 0045](docs/adr/0045-response-cache.md) and [ADR 0048](docs/adr/0048-the-cache-takes-requests-with-known-headers.md). `cache-memory` in the process file bounds it, the audit record gets a field `cache`, and `arkgate_cache_total` counts the results
- `hsts=#true` on the `tls` setting of the admin role sends `Strict-Transport-Security` for a year
- Experimental: the admin role can also write its request history to a ClickHouse table of the operator, and Analytics then asks ClickHouse first and falls back to the files. Off by default, see [ClickHouse](docs/admin.md#clickhouse)
- The Helm chart has `admin.upstreamNetworks`, the networks in which an approved change may place an upstream
- The editor of the web UI writes the upstreams of the proxies, inside the networks that the admin role allows
- An admin changes the days of history on the Settings page, with their password and an entry in the audit log. See [ADR 0044](docs/adr/0044-settings-changed-at-run-time.md)
- The pages show the upstreams of a version and what a change does to them, and going back to an older version brings its upstreams back
- Experimental response transformation now runs in the proxy on gateway routes: JSON bodies are reshaped by declarative operations after the WAF decision, with fixed limits and a refusal that never passes the upstream body through. See [ADR 0041](docs/adr/0041-body-transformation.md)
- A proposal can carry upstreams of the proxies, inside the networks that `upstream-network` in the file of the admin role allows. They are published with the policy as one version
- A proxy uses the upstreams of a snapshot inside the networks that `upstream_network` in its process file allows, and refuses such a snapshot without that setting, see [ADR 0037](docs/adr/0037-proxy-settings-in-the-snapshot.md)
- The signed snapshot can carry upstreams of the proxies beside the policy, see [ADR 0037](docs/adr/0037-proxy-settings-in-the-snapshot.md). Nothing publishes them yet
- `oidc-group` in the file of the admin role maps a value of the claim of a sign-in provider to a group. A mapping to `admin` is refused
- An admin makes groups from the permissions `propose`, `approve`, `notify` and `settings` over the API and puts accounts into them, see [ADR 0042](docs/adr/0042-groups-and-permissions.md). The Settings page has a panel for the groups, and the web UI shows each account what its permissions allow
- An admin makes groups from the permissions `propose`, `approve`, `notify` and `settings` over the API and puts accounts into them, see [ADR 0042](docs/adr/0042-groups-and-permissions.md). The Settings page for it follows
- The answer of `GET /api/v1/session` and of a sign-in lists the permissions of the account next to its roles. The admin API checks these permissions, with the same result as the roles gave
- Experimental request rewrite per route: set or remove request headers, change Host explicitly, and strip or prepend an upstream path prefix. The WAF, JWT check and route selection see the original request, and the audit record keeps it. See ADR 0040
- Experimental HTTP/2 can be enabled per TLS listener with ALPN and bounds on streams, pending resets, header size and idle time, see [ADR 0034](docs/adr/0034-experimental-http2-to-clients.md)
- HTTP/2 request heads have independent deadlines. An incomplete head receives GOAWAY with `ENHANCE_YOUR_CALM` before the connection closes, and `arkgate_head_timeout_total` counts it
- Experimental request header rewrite per route: set or remove request headers and change Host explicitly. The WAF, JWT check and route selection see the original request, and the audit record keeps it. See ADR 0040
- The Settings page shows what the process file of the admin role says, for an admin. A file with a secret shows its path only
- [Experimental CORS](docs/config-kdl.md#experimental-cors) per gateway route, off by default
- The admin role offers [MCP tools](docs/admin.md#mcp) for reading and proposing changes over HTTPS
- The API page shows the OpenAPI examples and sends requests with the current session
- The admin API serves its OpenAPI 3.1 description at `/api/v1/openapi.json`
- Local accounts can issue and revoke scoped [access tokens](docs/admin.md#access-tokens) for the admin API
- Alerts on traffic. An admin makes an alert from the filters of Analytics with a limit and a period. The admin role counts the matching requests twice a minute and tells the webhooks of the new kind `alert` when the count reaches the limit and when it is under it again
- A form for rules in the policy editor of the web UI. It builds conditions from field, comparison and value with all, one of and not, writes the rule into the policy text, reads existing rules back, starts from the filters of Analytics, and counts the stored requests that match
- Webhooks. The admin role tells other systems about changes of the policy, the state of the proxies and changes of accounts, with a signature, a queue on disk and new attempts for a day. An admin manages them on the Settings page
- Accounts can be managed in the web UI. The new role `admin` creates accounts, changes roles, sets passwords and removes accounts on a Settings page, and each change asks for the password of the admin
- The web UI has a profile page. A person changes their own password there, sees and ends their own sessions, and chooses a light or dark look and UTC for the times
- `head-timeout` per listener: a deadline for a whole request head, counted from its first byte, with `408 Request Timeout` for a late one. `max-connections` per listener limits the connections served at once. New metrics: `arkgate_downstream_connections`, `arkgate_downstream_refused_total` and `arkgate_head_timeout_total`. See ADR 0029
- The web UI has an analytics page that counts every request by decision, protection, path, client, host, header and more. It covers any period up to `history-days`, 31 by default, with filters that include or exclude values, and refreshes by itself. The admin role stores the requests for it, see [ADR 0031](docs/adr/0031-request-history-of-the-admin-role.md)
- Events also show requests that were allowed. They have the same periods and filters as the analytics, and the details say in words what happened, what each reason means and what each rule looks for
- The proxy has the metric `process_start_time_seconds`. The admin role sees by it that a proxy started again and counts its requests from zero
- Audit events include Origin and the HTTP or HTTPS Referer without credentials, query or fragment. Operators can select up to eight extra request headers with `log_header`. All require request details to be enabled.
- Audit records have the method, protocol, host, path without its query and user agent, and the country and network when the operator databases are there. `log_details #false` leaves out host, path and user agent, see [ADR 0030](docs/adr/0030-request-details-in-the-audit-log.md)
- The policy page lists each rule and rate limit with the requests that it acted on in the last day

### Security

- The `split-key` file must be owned by the user that runs the proxy, readable by that owner and by nobody else, with no set-id, sticky or symlink, and a `split-key` without a split or a pool stops the proxy. An error about a line of a pool or a split names only the pool or the split and never the child of the file, and the start error of a file that asks for an unserved part of a pool or split is one line with that name and a fixed sentence
- The admin role reads a proxy behind a `find` name only at an address that a `metrics` address of the file may have. The two pages of a proxy have one time limit together and a size limit each, and one round over all proxies has a time limit. A page counts only when it is the page of a proxy: the series that the admin role reads hold whole numbers that a proxy can count, and a page gives no more events than a proxy serves. The proxy that waits the longest is read first, what a proxy said counts for a limited time, and all `proxy` lines together have at most 200 proxies, see [How the proxies are read](docs/admin.md#how-the-proxies-are-read)
- The receiver of a webhook is checked with the address rule that upstreams use. `webhook-private` stands for the private ranges of a network, and a new setting `webhook-network` names every other receiver by network and, with `port=`, by port. The port in the address of a webhook is a number from 1 to 65535. See [Receivers of webhooks](docs/admin.md#receivers-of-webhooks) and [ADR 0057](docs/adr/0057-receivers-of-webhooks.md)
- The admin role and the proxies check the address of an upstream of a snapshot with one rule, which reads every way of writing an address and treats the special address ranges apart from the allowed networks, see [Upstreams from a snapshot](docs/config-kdl.md#upstreams-from-a-snapshot)
- A request that Arkgate sends to another host has one time limit for the whole exchange, which starts before the connection is made and also covers the TLS handshake: 60 seconds for a snapshot that a proxy fetches, 5 seconds for a webhook, for a request to the OpenID provider and for a question to ClickHouse, and 30 seconds for a batch that is written to ClickHouse. Before, each wait had its own timeout, so a host that sent one byte at a time, also inside the handshake, kept a thread for as long as it liked, and one slow receiver of a webhook delayed the others. See [the limits](docs/admin.md#time-limits-of-requests-to-other-hosts)
- A response transformation could write a decimal with another last digit than the upstream sent, as in `626626662666363.3` that went out as `626626662666363.2`. Such a number is now refused like every other number that would change
- A `request-header` edit of a name that Arkgate writes itself, or of `Content-Length` and the other refused names, is now also refused when the name is written with underscores, as in `x_arkgate_client_ip`
- A path that upstreams read in more than one way is refused with `400`: with a backslash, also as `%5C`, with a dot segment written as `%2E`, and with `..` together with `%2F`, or with an empty segment or a segment of path parameters alone before it. Before, the proxy took one reading, and a route or rule for a place could miss a request that an upstream with the other reading serves there. See [ADR 0047](docs/adr/0047-ambiguous-dot-segments-are-refused.md)
- At most 8 Analytics questions run or wait at the same time. One more gets a `503`. Before, somebody who may only read could pile them up until no thread was left
- Only the newest 50 withdrawn proposals of an author are kept. Before, whoever may propose could fill the disk with proposals that they withdrew again. The audit log keeps the record of every one
- A full table of OpenID Connect sign-ins that are under way drops the one that ends soonest and holds 4096 in place of 256. Before, a few addresses could keep everybody else from starting one
- The web UI closes its dialogs when the session ends, so that a secret or a password prompt does not stay on the screen
- A `Host` with a dot at its end, as in `example.com.`, is the same host to a route and a rule. Before, it missed a route for that host. A `Host` with a port that is empty or not a number is refused with `400`
- A request header that spells a header which the route sets or removes with `request-header` in underscores, such as `X_User_Role`, is removed as well
- A request header that spells an identity header with underscores, such as `X_Forwarded_For`, is removed. Servers that hand headers to an application as CGI variables read it as the real name
- A number from an upstream with an exponent at the edge of 64 bits is refused by the response transformation without an overflow
- The proxy says at start when a listener in `gateway` mode serves a policy with rules, rate limits, body checks or CRS, which that mode does not apply
- A route or rule for a place also takes the spellings of it that common upstreams accept: with a slash at the end, with path parameters and in another case of ASCII letters. Before, `/admin/`, `/admin;x` and `/Admin` missed a route or rule for `/admin`. A request with a segment such as `..;x` is refused with `400` ([ADR 0046](docs/adr/0046-places-are-matched-leniently.md))
- One address can no longer keep everybody else from signing in to the admin role. Wrong passwords are also counted per address, with an IPv6 /64 as one address, a full table drops its oldest entry in place of making newcomers wait, an account has at most 16 sessions, and a session of an account that is gone gives its place back
- The limits of the sign-in to the admin role hold in three more cases. Attempts at the same moment, also from many addresses, count before their passwords are checked, so they no longer pass a limit together. One account that signs in from many addresses keeps eight known ones and no longer pushes out those of other accounts. A right password that confirms a change clears the count of wrong ones as a sign-in does, and an account of a sign-in provider that is asked for a password is not counted
- CRS rules see the content of a multipart part with an empty file name as a field. Before, `filename=""` alone made the part a file, whose content is not inspected, while many applications read such a part as a field
- Changes of accounts and groups happen one at a time. Before, a change of the own password that ran while an admin took roles away or removed the account could write the old roles back
- A request over HTTP/2 on a route that holds the answer whole, for response rules or a transformation, reached the upstream with a request line of HTTP/2 and without a Host field. It now goes out as HTTP/1.1 with the host of the request. Such an answer also has 60 seconds and at most 16 interim answers
- A policy with a character that hides a line break or reorders text is refused, also in a comment, and so is such a note on a proposal. Before, a proposal could show a rule to its approver as a part of a comment line. Found in a review of the code, not reported from use

### Changed

- Upgrade note: a proxy behind `find` is read only at a loopback, private, unique local or carrier NAT (`100.64.0.0/10`) address. An address of the internet or a link-local address behind the name is left out, the Overview does not show that proxy, and the log of the admin role names the proxy line. A `metrics` address in the file of the admin role may be in `100.64.0.0/10` too. Neither is an address where a provider serves the credentials or the settings of a machine. A proxy has 3 seconds for `/events` and `/metrics` together
- Upgrade note: a receiver of webhooks on loopback, for example a relay on the host of the admin role, needs a line like `webhook-network "127.0.0.1/32" port=8443` in the process file. `webhook-private #true` does not stand for it. Without the line the deliveries to that receiver fail and the page shows why. A saved webhook whose address has a port outside 1 to 65535 fails in the same way until its address is corrected. The page shows one text for a name that was not found and for an address that is not allowed, and the log of the admin role says which
- Upgrade note: the rule for the address of an upstream of a snapshot is stricter, and a proxy checks its cached snapshot again when it starts. A proxy whose snapshot holds an upstream that the rule now refuses does not start, and the error names the upstream and the rule. Before the upgrade, read the list in [Upstreams from a snapshot](docs/config-kdl.md#upstreams-from-a-snapshot) and publish a version without such upstreams or allow the network that the rule asks for. Two upstreams of the process file at one IPv4 address, one of them written as IPv6, are refused at the start
- New design of the web UI with a navigation at the side, on small screens as a drawer
- `/events` on the metrics listener also returns the latest 500 allowed requests

## [0.1.0-rc.3] - 2026-12-17

The third release candidate. It is for tests, not for production.

### Added

- The release archive has a process file and two policies in `quickstart`, and the README goes from the download to requests that pass and requests that are blocked, also with the OWASP Core Rule Set. Each build of the archives follows these steps

### Fixed

- A KDL policy with many paths such as `/group/app/-/jobs`, which GitLab uses, was refused as a document with too many hidden blocks. `/-` in strings and comment lines no longer counts
- An inspection that waited for a worker until its `max-inspect-time` was over could still start when the proxy was very busy. It is now dropped and counts as a timeout
- A proxy that refuses a changed policy file says so in its log, and it also names each new version that becomes active. Only the metric `arkgate_reload_total` showed it before

## [0.1.0-rc.2] - 2026-12-17

The second release candidate. It is for tests, not for production.

### Fixed

- Refusals under overload waited behind the inspection of other requests on the same thread. Small requests on routes with CRS now have their own inspection threads, see [ADR 0027](docs/adr/0027-small-crs-workers.md)
- A rolling update of the Helm chart lost single requests, because a pod closed its listener before the cluster had stopped sending connections to it. The chart now needs a `terminationGracePeriodSeconds` of at least 30
- Reloading the page lost the policy draft in the web UI. The draft now stays in the tab until it is proposed, discarded, or its author signs out. The next person in the same tab no longer sees it
- A short policy text with many blocks behind `/-` inside each other kept the parser busy without end, also in the policy check of the admin role. The number of such blocks is now limited by the size of the document, to 8 at 16 KiB. Found by fuzzing
- A proxy that is asked to stop finishes its open requests, writes its audit records and leaves at once. It waited five minutes even without a request, so Kubernetes and Docker always killed it. Requests that need more than 20 seconds are cut off
- The documents said that the binaries use the OpenSSL of the system. It is built into them, so a fix of OpenSSL needs a new release of Arkgate. Advisories are now checked every day, and the images no longer install a second OpenSSL that nothing used
- The binaries run with glibc 2.34, not only from 2.35

## [0.1.0-rc.1] - 2026-12-16

The first release candidate. It is for tests, not for production.

### Fixed

- The Compose files build their image once. With the image store of new Docker installations the first start failed, because several services stored the same name at the same time
- A connection to the upstream that nobody uses is closed after 60 seconds. It stayed open without a limit, and a firewall or load balancer that had dropped it made the next request fail
- An older snapshot that somebody puts back into the store is noticed. The admin role refuses to start with it, in place of removing the newer version, and does not hand it to proxies. A proxy refuses another policy with the number of the one it runs
- The admin role reads a snapshot up to 64 MiB and only from a regular file
- The summary of a change cannot contain characters that change the direction of its text
- A `Connection` header that names another field of the request, or one that Arkgate adds, is refused. The next hop would drop that field, such as the client address. On routes that inspect responses, fields that concern one connection are no longer forwarded
- The proxy pods of the Helm chart did not start, because the entry point of the image was not replaced
- A proxy rebuilt an unchanged policy every second. With the CRS imported an idle process used about a quarter of a core for it
- A request whose client has already closed the connection is dropped before inspection (Linux), counted in `arkgate_abandoned_requests_total`
- An overload refusal reads a small request body first and keeps the connection. Before, the refusal closed the connection while the client was still writing, the client saw a reset and connected again, and throughput collapsed
- The memory of remembered clean values was bounded per selector only, and small values were counted too cheaply. One program now keeps at most about 64 MiB, and learning never waits for a lock
- Inspections in progress are limited per worker thread. A request past the limit is refused with `INSPECT_OVERLOAD` before its body is read. Overload behaviour as a whole is still open work
- An expression on `REQUEST_BODY` did not see a body that an earlier rule had forced open
- A listener ran on one worker thread whatever the machine had. It now uses one thread per available CPU, or the `threads` setting of the process file
- A request target with a scheme and host is rejected by the strict HTTP check. It was accepted and its original form was lost
- Responses to requests with shadow matches are inspected when the route inspects responses
- `@detectXSS` compares event handler and namespace attribute names exactly, as Coraza does, so XML namespace declarations no longer match rule 941100

### Changed

- The Helm chart starts the proxy with 2 worker threads and requests 512 MiB of memory. `threads: 0` brings back one thread per CPU
- The CRS evaluator remembers values that no rule matched, per selector, and skips them in later messages. The set holds the values themselves and is bounded
- Large request bodies are inspected on bounded worker threads. A request is answered at its inspection time limit, and a full queue is refused at once with `INSPECT_OVERLOAD`
- The importer records for each expression which bytes a matching value must contain, and the evaluator skips rules, and the XSS tokenizer, when no value holds such a byte
- A response refused by the response rules is replaced by an empty 502. It was cut off after the upstream status line
- CRS evaluation computes each transformed value once per message, skips transformations that cannot change a value, and rules out most rules with one pass over all values of a target list

### Added

- A sizing guide for Kubernetes, VMs and Docker Compose, with the script that measured it
- `testkit/test.py` sends the requests of case files to a running Arkgate and compares the answers
- The Compose `dev` profile starts the web UI with accounts and a policy with the OWASP Core Rule Set
- The Helm chart can run the admin role with `admin.enabled`, and opens the metrics port behind a network policy
- Optional OpenID Connect sign-in for the admin UI with PKCE and roles from a signed claim
- The dashboard can find replicas by a service name with `proxy name="..." find="name:port"`, and a proxy can serve metrics on every address with `any_metrics_address #true`
- A proxy on another host can fetch policy snapshots from the admin role over HTTPS with `managed url=...`
- A browser test of the admin web UI in headless Chrome, run in CI for changes of the admin crate
- `deploy/compose/admin.yaml` adds the admin role and its web UI to the Compose `prod` profile
- The metrics listener can use a private address, and the admin role can write a copy of its public key with `public-key`
- Admin role with an admin API and a web UI over TLS: overview, events, policy editor, changes that need a second person, versions and an audit log. `arkgate account` manages its local accounts
- A proxy can take its policy from signed snapshots with `managed store="..." key="..."` in the process file, in place of a policy file
- The metrics listener answers `/events` with the latest audit lines that were not a plain allow
- A policy wide CRS setting that covers every route, with a per route override and `crs "off"`. A route can now combine a body policy with CRS
- Bounded benchmark workflow with an open loop load generator, a Coraza reverse proxy as reference and a published report
- Helm chart for the proxy role with a values schema, and a Compose `prod` profile, both validated in CI
- CI replay of every CRS fixture request through a local listener, with matches read from the audit log
- Opt-in response inspection per route: the body is held back until the imported response rules have seen it
- Imported CRS rules enforced per route on requests, in enforce or shadow mode, with the anomaly score and matched rule numbers in the audit record
- SQL injection and XSS tokenizers ported from libinjection 4.0.3 to Rust, verified with the upstream corpus and used by `@detectSQLi` and `@detectXSS`
- Offline differential against Coraza 3.8.1 on every CRS fixture message, and evaluation of response fixtures, in the CI inventory
- Strict bounded `multipart/form-data` parsing for CRS upload rules, with file names, part headers and fields exposed to rules
- CRS chains that read matched values, captures, setup defaults and request headers, with rules evaluated in phase order
- CRS import of mixed target rules, chains, phrase files and control rules that skip rules or remove targets, with an opt-in for XML attribute inspection
- CRS rule evaluation over request collections with SecLang transformations, chained conditions, exclusions and counts
- Offline `arkgate import-crs` for a documented CRS subset, bounded XML collections and a per-family regression inventory in CI
- Local GCRA rate limits, automatic Retry-After on throttling, asynchronous Redis synchronization and local fallback
- Bounded form inspection and configurable key limits for JSON and form data
- Route JWT verification with rotating local JWKS and issuer-specific RS256 validation
- Country and ASN lookups from operator MMDB files bound to signed snapshots
- `arkgate serve` with Pingora listeners in `waf`, `waf+gateway` and `gateway` modes
- Strict request validation, trusted ingress resolution, shared CIDR lists and controlled upstream identity headers
- Early body inspection, local block and custom responses, shadow decisions and isolated diversion
- JSON audit events, Prometheus metrics, file policy reload and signed local recovery snapshots
- [Local Docker Compose pilot](deploy/compose/README.md) and loopback tests for non-forwarding, redaction, reload and recovery
- Six fuzz targets with bounded pull request and scheduled runs
- Engine: path and query normalization, linear time string matching, bounded JSON body parsing with duplicate key rejection, JSON Schema subset validation, and policy evaluation with shadow mode and expiring exceptions
- Configuration: one model serialized as KDL 2.0.0, JSON, or TOML, with strict parsing and line and column on errors
- Policy compiler: validation that reports every problem with its location, compilation to the engine representation, and a content hash that is identical across formats
- Embedded policy tests that run through the same normalization as real requests
- `arkgate` command line tool with `check`, `test`, and `explain`
- Example policies for login rate limiting, admin geo and header filtering, and search body validation
- Architecture design, decision records, build plan, and contributor workflow
- A release workflow with binaries and an image for amd64 and arm64, checksums, component lists and build provenance. Dependencies are checked for advisories and licences
- `ATTRIBUTION.md` names the projects that Arkgate builds on and their licenses
