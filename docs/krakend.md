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
| `upstreams.kdl` | `upstream` lines to copy into the process file |
| `report.json` | One entry per setting of the source, with its class |

| Exit code | Meaning |
| --- | --- |
| 0 | Every endpoint became a route |
| 1 | The files are written and at least one endpoint has no route. Read the report |
| 2 | Nothing is written: the file cannot be read, is too large, is not JSON, repeats a member name, nests too deep, is not version 3, or a result is already in `--out` |

- The source is at most 1 MiB, 32 levels deep and has at most 1024 endpoints.
- Only the JSON form is read. Convert YAML or TOML first, and render a
  flexible configuration template first. A string with `{{` is reported and
  its endpoint gets no route.
- Nothing is fetched, resolved or run: no key URL, no host name, no plugin,
  no script. The command writes the three files and no other.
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

An endpoint with an `unsafe` entry gets no route. `--allow-unsafe` writes
the route anyway. The entry stays `unsafe` and the endpoint is listed as
`emitted-unsafe`. Read each such entry before you use the flag: the flag does
not make anything safe, it records that you decided.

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
  `withheld-unsafe` or `not-translatable`, and up to eight pointers that
  caused it.
- The report repeats no value of the source, so a credential in the source
  does not end up in it.

## What is translated today

| KrakenD | Result | Class |
| --- | --- | --- |
| `endpoint` of plain segments | `match path`, which also takes another case, a slash at the end and path parameters | `emulated` |
| `endpoint` with `{name}` | With the flag: `match path-prefix` and a rule that answers `404` outside the pattern. The rule needs a `waf+gateway` listener | `unsafe` |
| `method`, or `GET` without one | `match methods` | `supported` |
| One backend with `host` as `http://` and an IP address | `upstream` line | `translated` |
| `url_pattern` equal to the endpoint | Nothing to do | `supported` |
| `url_pattern` that changes a leading part of the path | `rewrite` with `strip-prefix` and `prepend-prefix` | `translated` |
| `input_headers` and `input_query_strings` as `["*"]` | Arkgate forwards everything | `supported` |
| `output_encoding` and `encoding` as `no-op` | The answer passes | `supported` |

## What is reported and not translated

| KrakenD | Class | Route |
| --- | --- | --- |
| `input_headers` as a list or absent | `unsafe`. With the flag the route removes `Authorization` and `Cookie` unless listed, every other header passes | Held back |
| `input_query_strings` as a list or absent | `unsafe` | Held back |
| Any encoding other than `no-op` | `unsafe`: the client would see the status and headers of the backend | Held back |
| `allow`, `deny` | `unsafe` | Held back |
| `auth/validator` | `unsafe`. Add a [`jwt` line](config-kdl.md#route-jwt-authentication) with a local key file first | Held back |
| `auth/*`, `qos/ratelimit/*`, `security/*` except CORS, `validation/*` | `unsafe` | Held back |
| A namespace the translator does not know | `unsafe` | Held back |
| Several backends | `unsupported`, see [ADR 0049](adr/0049-aggregation-of-several-backends.md) | None |
| `host` with a name | `manual-action`: give an address | None |
| `host` with `https://`, several hosts, `sd` | `unsupported`, planned in ADR 0053 and [ADR 0052](adr/0052-upstream-pools.md) | None |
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

Without `--allow-unsafe` only an endpoint with `no-op` encoding that forwards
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

The comparison tool that will check them is planned in
[ADR 0055](adr/0055-krakend-translation.md) and takes two base URLs. It needs
a running KrakenD that the operator supplies.
