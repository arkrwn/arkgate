# 0055. A KrakenD configuration is translated with a compatibility report

- Status: Proposed
- Date: 2026-12-20

## Context

[DESIGN.md](../../DESIGN.md) places Arkgate in front of KrakenD and, since the
second review, also lets the `gateway` mode take its place. An operator who
wants that has a running KrakenD configuration and no way to learn which of
its settings Arkgate keeps, which it approximates and which it would drop.
Dropping a setting without a word is the dangerous case: KrakenD forwards no
client header and no query parameter to a backend unless the endpoint lists
it, hides the headers of a backend, and carries the token check, the rate
limits and the body filters of an endpoint. A route that reaches the same
backend without them is more open than the one it replaces.

The owner asks for three things: a translation of the active configuration,
a machine readable compatibility report with the classes supported,
translated, emulated, unsupported, unsafe and manual action, and a
deterministic comparison of the two gateways for status, headers, body,
routing, authentication, time limits, limits and errors.

Arkgate contains no code of KrakenD and that stays so. The input of this
record is the public configuration format, described here in our own words.
No code and no text of KrakenD is copied, and no example file of its
documentation becomes a fixture.

What exists on `main` to translate into:

- A route matches a host, a list of methods, and either an exact `path` or a
  `path-prefix`. There is no matcher with a placeholder. Both are matched
  leniently ([ADR 0046](0046-places-are-matched-leniently.md)), and the first
  route in the order of the file wins.
- An upstream is one name with one socket address, cleartext HTTP/1.1, with
  a connect limit of 3 seconds and a read limit of 30 seconds that no setting
  changes ([ADR 0052](0052-upstream-pools.md), context).
- `rewrite` sets or removes named request headers and swaps a path prefix
  ([ADR 0040](0040-route-rewrite.md)). It cannot keep a list of headers and
  drop the rest, and it does not touch the query string.
- Rate limits and rules per route, CORS per route
  ([ADR 0028](0028-route-cors.md)), a JWT check per route from a line in the
  process file with a local key file, `transform-response`
  ([ADR 0041](0041-body-transformation.md)), `cache-response`
  ([ADR 0045](0045-response-cache.md)), and the policy model of
  `aggregate-response` ([ADR 0049](0049-aggregation-of-several-backends.md)),
  whose execution is still in review.
- Rules and rate limits do not run on a listener in `gateway` mode. They run
  in `waf+gateway`.
- Accepted and not built: pools of endpoints, health checks, circuit
  breakers and names resolved through DNS ([ADR 0052](0052-upstream-pools.md)),
  and TLS to an upstream (ADR 0053, on its branch).

The pattern to follow is `arkgate import-crs`
([ADR 0005](0005-crs-compile-time-importer.md)): an offline command, a
translation that is conservative, and a JSON report with one entry per item
and a reason.

## Decision

Everything below is experimental under [release.md](../release.md).

### 1. The command

```text
arkgate import-krakend <krakend.json> --out <dir> [--allow-unsafe <kind>,<kind>...]
```

It reads one file, never the network, and writes three files with fixed
names into `<dir>`:

| File | Content |
| --- | --- |
| `policy.json` | A policy in the single model ([ADR 0003](0003-single-config-model.md)) that `arkgate check` accepts |
| `upstreams.kdl` | `upstream` lines for the process file, one per distinct backend address |
| `report.json` | The compatibility report of section 4 |

The translation lives in `arkgate-policy`, next to the CRS importer, as a
pure function from bytes to these three values. The command only reads and
writes files. No new dependency is needed.

The translator does not run in the proxy and adds nothing to the request
path. A policy that it wrote goes through the compiler, the tests and the
approval of every other policy.

### 2. What is read

The JSON form of a version 3 configuration: an object whose `version` is the
number 3. Any other value is refused. YAML and TOML forms are not read: the
operator converts them first.

The parts this record relies on, from general knowledge of the public
documentation. Each line marked **to verify** is an assumption that has to be
checked against the documentation before this record is accepted, and the
report marks every entry that rests on one with `unverified: true`.

- Root: `version`, `name`, `port`, `host` (a list of backend addresses used by
  every backend without its own), `timeout`, `cache_ttl`, `output_encoding`,
  `tls`, `plugin`, `extra_config`, `endpoints`.
- An endpoint: `endpoint` (a path, with `{name}` for a variable segment),
  `method` (one method, `GET` when absent), `backend` (a list),
  `output_encoding`, `input_headers`, `input_query_strings`, `timeout`,
  `cache_ttl`, `concurrent_calls`, `extra_config`.
- A backend: `host`, `url_pattern`, `method` (that of the endpoint when
  absent), `encoding`, `sd`, `allow`, `deny`, `mapping`, `group`, `target`,
  `is_collection`, `extra_config`.
- `input_headers` and `input_query_strings` are allow lists. Absent or empty
  means that nothing of the client is forwarded, and `["*"]` means
  everything. **To verify:** which headers KrakenD writes itself when the
  list is empty, whether a name is compared without regard to case, and
  whether a backend can carry its own lists.
- With an `output_encoding` other than `no-op`, KrakenD decodes the answer of
  the backend and writes its own: the status and the headers of the backend
  do not reach the client, and the body filters `allow`, `deny`, `mapping`,
  `group` and `target` apply. With `no-op` on the endpoint and on its one
  backend the answer passes as it is. **To verify:** the exact status a
  client gets for a backend error, the default of `output_encoding`, and
  that `no-op` needs both settings.
- **To verify:** the default `timeout` of 2 seconds, whether it covers the
  whole exchange, and the status a client gets when it ends.
- **To verify:** how an endpoint path is compared (case, a slash at the
  end), that `{name}` takes exactly one segment, that a fixed segment wins
  over a variable one, and what an unknown path and a known path with
  another method are answered with.
- **To verify:** the `Host` header a backend receives.
- `extra_config` holds objects under namespace names, at the root, on an
  endpoint and on a backend. The names this record knows: `auth/validator`
  (JWT), `auth/signer`, `qos/ratelimit/router`, `qos/ratelimit/proxy`,
  `qos/circuit-breaker`, `qos/http-cache`, `security/cors`, `security/http`,
  `security/bot-detector`, `validation/cel`, `validation/json-schema`,
  `modifier/*`, `plugin/*`, `backend/*`, `proxy`, `router`, `telemetry/*`,
  `documentation/*`. **To verify:** the fields inside each of them. The
  first slice reads none of them.

Out of scope: flexible configuration templates and plugins. A template is
never rendered and a script or plugin is never loaded or run. A string that
carries the marker `{{` is reported as manual action, and the endpoint it
belongs to gets no route.

### 3. The six classes

Every setting gets exactly one class. When more than one could apply, the
later one in this list wins.

| Class | Exact meaning |
| --- | --- |
| `supported` | Arkgate does the same natively. Nothing was changed and nothing is lost |
| `translated` | Expressed with other syntax, with equal behavior |
| `emulated` | Approximated. The entry states the difference |
| `unsupported` | No equivalent today. The entry names the record of a planned one, if any |
| `manual-action` | Needs a decision of the operator, a file or a secret that the translator must not make up or read |
| `unsafe` | A translation without this setting would weaken security or change who can reach what |

Two rules bind the classes to what is written:

- A setting that restricts or hides something and is not carried over
  exactly is `unsafe`, whatever else is true of it. A token check whose keys
  the operator must supply is `unsafe` with the action in its text, not
  `manual-action`.
- An endpoint with an `unsafe` entry gets **no route**, unless the operator
  names every unsafe kind of that endpoint in `--allow-unsafe`. A kind is
  the `code` of an unsafe entry. The flag without a kind is refused and
  names the kinds of the file. Then the route is written, the entry stays
  `unsafe`, and the endpoint is listed as `emitted-unsafe`. An `unsafe`
  entry at the root counts for every endpoint.

Apart from the class, an entry can be `blocking`: the route could not be made
to reach the right place at all (several backends, a backend named by a
host name, a script). Such an endpoint gets no route with or without the
flag. A blocking entry at the root, such as a plugin of the server or a
template marker, counts for every endpoint. A setting that is neither is
reported and the route is written.

### 4. The report

`report.json` is one object with stable field names. A field is added with
a new `schema`, never renamed.

```json
{
  "format": "arkgate-krakend-report",
  "schema": 1,
  "source-sha256": "<hex>",
  "allow-unsafe": [],
  "summary": {
    "supported": 0, "translated": 0, "emulated": 0,
    "unsupported": 0, "manual-action": 0, "unsafe": 0,
    "endpoints": 0, "routes": 0
  },
  "upstreams": [{ "name": "kd-u0", "address": "10.0.0.5:8080" }],
  "endpoints": [{
    "pointer": "/endpoints/0",
    "status": "emitted | emitted-unsafe | withheld-unsafe | not-translatable",
    "route": "kd-e0",
    "because": ["/endpoints/0/input_headers"],
    "allowed": []
  }],
  "entries": [{
    "pointer": "/endpoints/0/input_headers",
    "setting": "input_headers",
    "implied": false,
    "class": "unsafe",
    "code": "header-allow-list",
    "detail": "one sentence for a person",
    "blocking": false,
    "unverified": true
  }]
}
```

- There is one entry per setting: each member of the root, of an endpoint
  and of a backend, and each namespace of an `extra_config`. `pointer` is an
  RFC 6901 JSON pointer into the source.
- A default that matters is an entry too, with `implied: true` and the
  pointer of the object that lacks the member: an endpoint without
  `input_headers` forwards nothing, and that is a setting.
- `because` names the entries that caused the status of an endpoint, at
  most the first eight and none whose pointer is longer than 256 bytes.
  `allowed` names the unsafe kinds that a written route used.
- `code` is a fixed word from the code of the translator. `detail` is a fixed
  sentence. Neither carries text of the source.
- The report repeats no value of the source, except member names inside a
  pointer. A backend address appears only after it was parsed as an address.
  So a credential in a host, a key or a header value in the source cannot
  reach the report.
- The order is fixed: members in the order of their names, lists in their
  own order. The same input gives the same bytes in all three files.

### 5. The mapping

"First slice" is what the first implementation does. "Later" is a mapping
that this record decides and a later change builds. Until then the setting
has the class in the last column.

| KrakenD | Arkgate today | First slice | Until built |
| --- | --- | --- | --- |
| `endpoint` without a variable | `match path` | `emulated`: matched leniently | |
| `endpoint` with `{name}` | `match path-prefix` and a route rule that refuses with `404` what an anchored pattern does not take | `unsafe`: the rule does not run on a `gateway` listener | |
| `method` | `match methods` | `supported` | |
| One `backend` | `upstream` of the route | `supported` | |
| Several `backend` | `aggregate-response`, model on `main`, execution in review | later | `unsupported`, blocking, [ADR 0049](0049-aggregation-of-several-backends.md) |
| `host` with `http://` and an IP address | `upstream name address` | `translated` | |
| `host` with a name | DNS source of a pool | no | `manual-action`, blocking, [ADR 0052](0052-upstream-pools.md) |
| `host` with `https://` | TLS to an upstream | no | `unsupported`, blocking, ADR 0053 |
| Several entries in `host`, `sd` | Pool of endpoints | no | `unsupported`, blocking, [ADR 0052](0052-upstream-pools.md) |
| `url_pattern` that changes a leading part of the path | `rewrite` with `strip-prefix` and `prepend-prefix` | `translated` | |
| `url_pattern` of another shape, or with a query | none | no | `unsupported`, blocking |
| Backend `method` other than that of the endpoint | none | no | `unsupported`, blocking |
| `input_headers` `["*"]` | All headers are forwarded | `supported` | |
| `input_headers` as a list, or absent | No allow list. `rewrite` can only remove names | `unsafe`. With `header-allow-list` allowed, `Authorization` and `Cookie` are removed when not listed | needs an allow list in `rewrite` |
| `input_query_strings` `["*"]` | The query is forwarded | `supported` | |
| `input_query_strings` as a list, or absent | None | `unsafe` | needs a query allow list |
| `output_encoding` and `encoding` `no-op` | The answer passes | `supported` | |
| Any other encoding | The answer passes, with the status and headers of the backend | `unsafe` | |
| `allow`, `deny` | `transform-response` `keep`, `remove` | later | `unsafe` |
| `mapping`, `group`, `target`, `is_collection` | `transform-response` `rename`, none for the rest | later | `unsupported` |
| `timeout` | Fixed 3 seconds to connect, 30 to read | no | `unsupported`, no record plans a limit per route |
| `cache_ttl`, `qos/http-cache` | `cache-response` | later | `unsupported` |
| `qos/ratelimit/router`, `qos/ratelimit/proxy` | `rate-limit` of the route | later | `unsafe` |
| `auth/validator` | `jwt` line in the process file with a local JWKS file | later, as a line to complete | `unsafe`: the key URL is never fetched |
| `security/cors` | `cors` of the route | later | `unsupported`: without it a browser is refused, which is stricter |
| `security/http`, `security/bot-detector`, `validation/*` | Rules, partly | later | `unsafe` |
| `qos/circuit-breaker` | Circuit breaker of a pool | no | `unsupported`, [ADR 0052](0052-upstream-pools.md) |
| `modifier/*`, `plugin/*`, root `plugin` | None, never run | no | `manual-action`, blocking inside an endpoint |
| `backend/*`, `proxy` | None | no | `unsupported`, blocking |
| `port`, `tls` | `listener` of the process file | no | `manual-action` |
| `telemetry/*`, `router`, `documentation/*`, `name` | Own metrics and audit log | no | `unsupported`, or `supported` where nothing runs |
| A namespace this record does not name | Unknown | no | `unsafe` |
| Any other member | Unknown | no | `unsupported` |

Names in the output never come from the source. A route is `kd-e<n>` with
the index of its endpoint and an upstream is `kd-u<n>` in the order of first
use. Routes with an exact path are written first, since the first match
wins, and two endpoints whose matchers would overlap both get no route.

### 6. Failure behavior

| Case | Result |
| --- | --- |
| The file cannot be read, is larger than the bound, is not JSON, repeats a member name, nests too deep, is not version 3, has more endpoints than the bound, gives more than 65536 entries, or `--allow-unsafe` has no kind or an unknown one | Exit 2, one line on standard error without text of the source, nothing written |
| `<dir>` cannot be created or one of the three files exists | Exit 2. An existing file is never replaced |
| A member has the wrong type | The setting is `unsupported` and blocking, the endpoint gets no route |
| Every endpoint became a route | Exit 0 |
| At least one endpoint got no route | Exit 1. The files are written and the report says why |

The emitted routes are `fail-closed`.

### 7. Bounds

| What | Bound |
| --- | --- |
| Size of the source | 1 MiB, read with a limit and not after a size check |
| Nesting | 32 levels |
| Endpoints | 1024 |
| Report entries | 65536, a source with more is refused. One template-marker entry per root member or endpoint |
| Network, subprocess, template, plugin | None |
| Paths written | The three fixed names inside `<dir>`, created new |

### 8. The comparison harness

A later change adds a test tool, not a part of the proxy:

```text
arkgate-compare --left <base URL> --right <base URL> --requests <file> --accept <file>
```

- `--requests` is a redacted set: method, path, query, chosen headers and a
  body, with no credential of a real system. Tokens for the authentication
  cases are made for the test with a test key.
- Each request goes to both base URLs, in order, one at a time, with a
  deadline. The tool compares the status, a named list of headers and the
  body, as bytes or as parsed JSON, and prints one record per request.
- `--accept` lists differences that are known and wanted, each with the
  pointer of the report entry that explains it. A difference that is not
  listed fails the run. So the report and the comparison check each other.
- The areas are those the owner names: status, headers, body, routing,
  authentication, time limits, limits and errors. Time limits and rate
  limits are compared by outcome within a tolerance, not by a clock.
- It refuses a base URL that is not loopback or a private address unless a
  flag allows it, so that it sends no traffic outside a test setup.

KrakenD is not vendored and is not run in CI. The harness takes two base
URLs and the owner supplies a running KrakenD, or an image and the
permission to start it in CI. Without one, the following stays unverified:
every line marked "to verify" in section 2, and therefore whether an
`emulated` entry states the real difference. Until then the tests of the
translator prove what Arkgate does with the output, not that KrakenD does
the same with the input.

## Consequences

- An operator learns before a migration what would be lost, as data that a
  pipeline can read.
- The first slice gives few routes with no kind allowed: only endpoints
  with `no-op` encoding that forward every header and the whole query are
  expressible exactly. This is the honest state of the gateway, and each
  `unsafe` code names a feature that would lift it: an allow list for
  headers and for the query, and a matcher with a placeholder.
- A route with a variable segment relies on a rule, and rules do not run on
  a `gateway` listener. The report says so and the class is `unsafe`.
- The translator is one more reader of an outside format. It gets hostile
  input tests and its bounds are tested at the bound and one above.
- Compatibility is a claim only where the harness has run against a real
  KrakenD. No document may state more than the report does.
