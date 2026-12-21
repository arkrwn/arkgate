# KrakenD translation

Experimental, see the [rules](release.md#experimental-features) and
[ADR 0055](adr/0055-krakend-translation.md). The command reads a KrakenD
version 3 configuration in JSON and writes what Arkgate can do with it, and a
report of everything it cannot. It does not prove that the two gateways
answer alike: no part of this was compared with a running KrakenD yet, see
[What is not verified](#what-is-not-verified).

Arkgate contains no code of KrakenD. The translator reads its public
configuration format and nothing else.

## Run it

```bash
arkgate import-krakend krakend.json --out translated
arkgate check translated/policy.json
```

| File in `--out` | Content |
| --- | --- |
| `policy.json` | A policy with one route per endpoint that could be translated |
| `upstreams.kdl` | `upstream` lines to copy into the process file, and commented `upstream` templates to complete for TLS hosts |
| `report.json` | One entry per setting of the source, with its class |

| Exit code | Meaning |
| --- | --- |
| 0 | Every endpoint became a route |
| 1 | The files are written and at least one endpoint has no route. Read the report |
| 2 | Nothing is written: the file cannot be read, is too large, is not JSON, repeats a member name, nests too deep, is not version 3, has too many settings, a result is already in `--out`, or `--allow-unsafe` has no kind or a word that is no kind |

- The source is at most 1 MiB, 32 levels deep, has at most 1024 endpoints
  and gives at most 65536 report entries.
- Only the JSON form is read. Convert YAML or TOML first, and render a
  flexible configuration template first. A string with `{{` is reported and
  its endpoint gets no route.
- Nothing is fetched, resolved or run: no key URL, no host name, no plugin,
  no script. The command opens no socket, also for an `https://` host name;
  the tests use a name under `.invalid` to show that it is never resolved.
  The command writes the three files and no other.
- A result that exists is never replaced. Use a new directory.
- The same input gives the same bytes.
- Names in the output do not come from the source: a route is `kd-e<n>` with
  the index of its endpoint, an upstream is `kd-u<n>`.
- Importing does not activate anything. The policy goes through `arkgate
  check`, the tests and the approval of every other policy.

## The classes

Every setting has one entry in `report.json` and one class.

| Class | Meaning |
| --- | --- |
| `supported` | Arkgate does the same natively |
| `translated` | Written with other syntax, with equal behavior |
| `emulated` | Approximated. The entry says how it differs |
| `unsupported` | No equivalent today |
| `manual-action` | Needs your decision, a file or a secret |
| `unsafe` | Without this setting the route would be more open than the endpoint was |

An endpoint with an `unsafe` entry gets no route. Each `unsafe` entry has a
kind, which is its `code`, and you accept kinds one by one:

```bash
arkgate import-krakend krakend.json --out translated --allow-unsafe path-variable,header-allow-list
```

| Kind | What you accept |
| --- | --- |
| `header-allow-list` | Every request header reaches the backend, except `Authorization` and `Cookie` when the list did not name them |
| `tls-verification-off` | `client_tls.allow_insecure_connections` skips certificate verification. Arkgate keeps the chain and name check on, also with this kind allowed, and never writes a `tls` block without verification |
| `tls-host-check-off` | `client_tls.disable_host_checking` skips the name check. Arkgate keeps the name check on, also with this kind allowed |
| `tls-setting-not-translated` | Another `client_tls` setting is not carried over. Arkgate keeps verification on with TLS 1.2 or 1.3 and its own cipher settings |
| `query-allow-list` | The whole query string reaches the backend |
| `path-variable` | A prefix route with a rule that answers `404` outside the pattern. The rule does not run on a `gateway` listener |
| `answer-not-rewritten` | The client sees the status, the headers and the body of the backend as they are |
| `body-filter-not-translated` | Members that `allow` or `deny` removed reach the client |
| `jwt-needs-the-operator` | The route has no token check unless you add a `jwt` line for it |
| `restriction-not-translated` | A rate limit, a validation or a security setting is dropped |
| `unknown-namespace` | A namespace the translator does not know is dropped |

- An endpoint gets its route only when every unsafe kind it has was named.
  One kind that is missing holds the route back. A kind at the root, such as
  `security/http`, is a kind of every endpoint.
- The entries stay `unsafe`. The endpoint is listed as `emitted-unsafe` and
  its `allowed` names the kinds that its route used. `allow-unsafe` at the
  top of the report names what the command was given.
- `--allow-unsafe` without a value is refused, names the kinds that the file
  has and writes nothing. There is no word for all kinds, so that one flag
  cannot hide what is given up. A word that is no kind is refused too.
- Allowing a kind makes nothing safe. It records that you decided.

The TLS report lines:

| Code | Class | Blocking | Meaning |
| --- | --- | --- | --- |
| `tls-host-name` | `manual-action` | yes | A `https://` host by name has no address here and is never resolved. Complete the commented `upstream` in `upstreams.kdl`: its `tls` block carries the server name of the host and its `address` is left to you |
| `tls-server-name` | `manual-action` | yes | An IP literal is no certificate name. Complete the `server-name` of the commented `upstream` in `upstreams.kdl`. No KrakenD setting read here carries a separate name for an IP host |
| `tls-ca-file` | `translated` | no | One `client_tls.ca_certs` path with a simple form is written as the `ca` of each `tls` block. Arkgate trusts only that file, not the system roots |
| `tls-ca-default` | `supported` | no | An empty `ca_certs` list names no private authority, so the system roots are used |
| `tls-ca-manual` | `manual-action` | no | The CA paths need one PEM file per `tls` block. Combine them and complete the `ca` path in `upstreams.kdl` |
| `tls-verification-off` | `unsafe` | no | `allow_insecure_connections` would skip verification. Nothing that weakens verification is written, also not with this kind allowed |
| `tls-host-check-off` | `unsafe` | no | `disable_host_checking` would skip the name check. Nothing that weakens verification is written, also not with this kind allowed |
| `tls-setting-not-translated` | `unsafe` | no | Another `client_tls` setting is not carried over. Verification stays on with TLS 1.2 or 1.3 and the Arkgate defaults |

An entry can also be `blocking`: the route could not reach the right place
at all. No flag writes such a route.

```json
{
  "pointer": "/endpoints/2/input_headers",
  "setting": "input_headers",
  "implied": false,
  "class": "unsafe",
  "code": "header-allow-list",
  "detail": "KrakenD forwards only the listed request headers ...",
  "blocking": false,
  "unverified": true
}
```

- `pointer` is a JSON pointer into the source. With `implied: true` the
  member is absent, its default is what was classified, and the pointer names
  the object that lacks it.
- `code` is stable and meant for a script. `detail` is for a person.
- `unverified: true` marks an entry that rests on a KrakenD behavior nobody
  has checked against a running KrakenD.
- `endpoints` lists each endpoint with `emitted`, `emitted-unsafe`,
  `withheld-unsafe` or `not-translatable`, the kinds its route used in
  `allowed`, and in `because` up to eight pointers that caused the status. A
  pointer longer than 256 bytes is left out there and is still in its entry.
- A member with a template marker gets one entry, for the first marker in it.
- The report repeats no value of the source, so a credential in the source
  does not end up in it.

## What is translated today

| KrakenD | Result | Class |
| --- | --- | --- |
| `endpoint` of plain segments | `match path`, which also takes another case, a slash at the end and path parameters | `emulated` |
| `endpoint` with `{name}` | With `path-variable` allowed: `match path-prefix` and a rule that answers `404` outside the pattern. The rule needs a `waf+gateway` listener | `unsafe` |
| `method`, or `GET` without one | `match methods` | `supported` |
| One backend with `host` as `http://` and an IP address | `upstream` line | `translated` |
| `client_tls.ca_certs` as one simple path | `ca` of each `tls` block in `upstreams.kdl` | `translated` |
| `client_tls.allow_insecure_connections` and `disable_host_checking` as `false` | Read as written, no verification is switched off | `supported` |
| `url_pattern` equal to the endpoint | Nothing to do | `supported` |
| `url_pattern` that changes a leading part of the path | `rewrite` with `strip-prefix` and `prepend-prefix` | `translated` |
| `input_headers` and `input_query_strings` as `["*"]` | Arkgate forwards everything | `supported` |
| `output_encoding` and `encoding` as `no-op` | The answer passes | `supported` |

## What is reported and not translated

| KrakenD | Class | Route |
| --- | --- | --- |
| `input_headers` as a list or absent | `unsafe`. With `header-allow-list` allowed the route removes `Authorization` and `Cookie` unless listed, every other header passes | Held back |
| `input_query_strings` as a list or absent | `unsafe` | Held back |
| Any encoding other than `no-op` | `unsafe`: the client would see the status and headers of the backend | Held back |
| `allow`, `deny` | `unsafe` | Held back |
| `auth/validator` | `unsafe`. Add a [`jwt` line](config-kdl.md#route-jwt-authentication) with a local key file first | Held back |
| `auth/*`, `qos/ratelimit/*`, `security/*` except CORS, `validation/*` | `unsafe` | Held back |
| A namespace the translator does not know | `unsafe` | Held back |
| Several backends | `unsupported`, see [ADR 0049](adr/0049-aggregation-of-several-backends.md) | None |
| `host` with `http://` and a name | `manual-action`: give an address | None |
| `host` with `https://` and a name | `manual-action` (`tls-host-name`): no name is resolved. The commented `upstream` in `upstreams.kdl` has the `tls` block with `server-name` from the host and leaves `address` to you | None |
| `host` with `https://` and an IP literal | `manual-action` (`tls-server-name`): the `tls` block needs a certificate name. The commented `upstream` has the address and leaves `server-name` to you | None |
| Several hosts including `https://`, or several `https://` hosts, `sd` | `unsupported`, planned in [ADR 0052](adr/0052-upstream-pools.md) | None |
| `client_tls` `allow_insecure_connections` or `disable_host_checking` as `true` | `unsafe` (`tls-verification-off` or `tls-host-check-off`). Verification stays on and no `tls` block with weaker checks is written, also not with the kind allowed | Held back |
| `client_tls` `ca_certs` with more than one path or another form | `manual-action` (`tls-ca-manual`): combine the certificates into one PEM file | None |
| Any other `client_tls` member | `unsafe` (`tls-setting-not-translated`): not carried over, verification stays on | Held back |
| `host` with credentials | `manual-action` | None |
| Backend `method` that differs, `url_pattern` of another shape | `unsupported` | None |
| `modifier/*`, `plugin/*`, `backend/*`, `proxy` | `manual-action` or `unsupported` | None |
| Two endpoints that would get the same matcher | `unsupported` | None for both |
| `timeout` | `unsupported`: 3 seconds to connect and 30 to read are fixed | Written |
| `cache_ttl`, `qos/http-cache`, `security/cors`, `qos/circuit-breaker` | `unsupported` | Written |
| `mapping`, `group`, `target`, `is_collection`, `concurrent_calls` | `unsupported` | Written |
| `port`, `tls`, root `plugin` | `manual-action` | Written |
| `telemetry/*`, `router`, any other member | `unsupported` | Written |

An `unsafe` or blocking entry outside the endpoints, such as `security/http`
at the root, counts for every endpoint.

With no kind allowed only an endpoint with `no-op` encoding that forwards
every header and the whole query becomes a route. That is the state of the
gateway today, not a limit of the translator: Arkgate has no allow list for
headers or the query and no matcher with a variable segment.

## What is not verified

No test has run against a KrakenD. The tests prove what Arkgate does with
the output. They do not prove that KrakenD does the same with the input.
These assumptions about KrakenD are open, and every entry that rests on one
has `unverified: true`:

- which headers KrakenD sends to a backend without a list, and whether names
  are compared without regard to case
- the status, the headers and the body a client gets with an encoding other
  than `no-op`, also for a backend error
- the default `timeout`, what it covers and the status when it ends
- how a path is compared, that `{name}` takes exactly one segment, and the
  answer for an unknown path or method
- the `Host` header a backend receives
- the fields inside every `extra_config` namespace
- the exact names and behavior of `client_tls` settings used here
  (`allow_insecure_connections`, `disable_host_checking`, `ca_certs`),
  whether a custom CA is added to the system roots in KrakenD while Arkgate
  trusts only the named file, and that no KrakenD setting in the reference
  read here names a server name apart from the host of the URL

The comparison tool that will check them is planned in
[ADR 0055](adr/0055-krakend-translation.md) and takes two base URLs. It needs
a running KrakenD that the operator supplies.
