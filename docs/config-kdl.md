# Policy configuration in KDL

Arkgate reads policy in KDL 2.0.0, JSON, or TOML. All three map to the same model, defined in `crates/arkgate-config/src/model.rs`. This page describes the KDL shape. JSON and TOML use the field names of the model directly.

Reading is strict. An unknown node, an unknown property, a repeated property, an unexpected argument, a type annotation, or a value of the wrong type is an error with a line and column. Nothing is silently ignored.

## Document

```kdl
schema-version 1

cidr-list "edges" "192.0.2.0/24" "2001:db8::/32" // optional shared networks
trust { ... }        // optional, once
route "id" { ... }   // any number, first match wins
rule "id" { ... }    // any number, applies to every request
exception "id" expires="2027-01-31" owner="team" { ... }
test "name" { ... }
```

A policy holds no control character other than a line break and a tab, and
none that changes the direction of text, such as U+202E. This holds in
comments too. KDL ends a line at characters that an editor does not show as
a line break, and with one of them a comment could hold a rule that only
the parser sees. A carriage return is allowed directly before a line break.

## Trust

```kdl
trust {
    ingress "edge" {
        peer-cidrs "192.0.2.0/24" "2001:db8::/32"
        mtls-required #true
        client-ip header="CF-Connecting-IP"
    }
    ingress "internal-lb" {
        peer-cidrs "198.51.100.0/24"
        client-ip forwarded-for-hops=1
    }
}
```

`client-ip` takes exactly one of `header` or `forwarded-for-hops`. `mtls-required` defaults to `#false`.

An ingress can use `peer-cidrs list="edges"` instead of inline networks.
Declare the list at the document root with `cidr-list "edges" "192.0.2.0/24"`.
Names must be unique. Lists must contain at least one valid network.
JSON and TOML represent `cidr-lists` as an array of objects with `id` and
`networks`. The `peer-cidrs` value accepts a string array or an object with
the single property `list`. The compiler resolves references before hashing.

## Route

```kdl
route "auth-login" {
    match host="api.example.com" method="POST" path="/v1/auth/login"
    upstream "krakend"
    on-engine-error "fail-closed"

    body content-type="application/json" {
        max-bytes 8192
        max-depth 8
        max-keys 1024
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "pass"
        schema "schemas/login.json"
    }

    rule "id" { ... }
    rate-limit "id" { ... }
}
```

- `match` takes `host`, `method`, `path`, and `path-prefix`. For several methods, use a block: `match path="/x" { methods "GET" "POST" }`.
- A host is compared in lower case, without its port and without a dot at its end. A rule condition on the host sees it that way too, so a value with a dot at its end matches nothing. A rule that tests the host sees it that way, so write `example.com` and not `example.com.`. A `Host` with a port that is empty or not a number is refused with `400`.
- `path` and `path-prefix` name a place and are matched as a lenient upstream reads it: without path parameters (`/a;x` is `/a`), without regard to upper and lower case of ASCII letters, and for `path` without regard to a slash at the end. `path-prefix="/a/"` also takes `/a`. The same holds for `exact` and `prefix` on the path in a rule. See [ADR 0046](adr/0046-places-are-matched-leniently.md).
- A request is refused with `400` when upstreams do not agree on where its path leads: a segment such as `..;x`, a backslash (also as `%5C`), a dot segment written as `%2E`, and `..` in a path with `%2F`, or with `//` or a segment of path parameters alone before it. See [ADR 0047](adr/0047-ambiguous-dot-segments-are-refused.md).
- `on-engine-error` is `"fail-open"` or `"fail-closed"`.
- `on-oversize` and `on-unparseable` are `"block" status=<code>` or `"pass"`.
- `max-depth`, `max-keys` and `schema` are optional. The default key budget is 1024 across all nested objects, including objects in arrays.
- For `application/x-www-form-urlencoded`, decoded fields form an object of strings. Use JSON pointers for field matches. Duplicate decoded names, empty names, invalid encoding and key budget violations follow `on-unparseable`. Compressed request bodies on inspected routes return 415.

### Experimental CORS

CORS is off by default. It can change or disappear in any release.
Add one `cors` block to a route on a `gateway` or `waf+gateway` listener.
A `waf` listener ignores it and logs a warning at startup and policy reload.

```kdl
route "orders" {
    match path-prefix="/orders" { methods "OPTIONS" "GET" "POST" }
    upstream "orders"
    on-engine-error "fail-closed"
    cors credentials=#true max-age=600 {
        origins "https://app.example" "https://admin.example:8444"
        methods "GET" "POST"
        headers "authorization" "content-type"
        expose "x-request-id"
    }
}
```

JSON and TOML use the same [cors object](../examples/schemas/cors.json)
with arrays for the four lists. Each list allows up to 32 items of 255
bytes each. The compiler also checks the following rules.

- `origins` and `methods` are required and nonempty. List exact HTTP or HTTPS
  origins with lowercase scheme and host. Omit the path, trailing slash and
  default port. The literal `null` is invalid. A single `"*"` allows every
  origin only when credentials are off.
- `headers` lists allowed request header names. `expose` lists response
  header names visible to scripts. Both default to empty. Use explicit
  names. Header names ignore case. Methods compile to uppercase.
- `credentials` defaults to false. `max-age` is the preflight cache lifetime
  in seconds, from 0 (the default) through 86400.

Route selection stays the same. A method filter must include OPTIONS.
Only OPTIONS with both Origin and Access-Control-Request-Method on an
enabled route skips JWT verification. The proxy handles it locally after
strict HTTP checks, applicable WAF rules and rate limits. A matching
origin, method and set of requested headers gets 204. A mismatch gets 403.
Other OPTIONS requests keep normal authentication.

CORS controls what browsers can read. It is not access control. Ordinary
requests with an unlisted origin still reach the upstream if allowed.
The proxy replaces upstream Access-Control-* fields and preserves existing
Vary fields. Exact lists add Vary: Origin even when Origin is absent or
unmatched. Preflights also vary by requested method and headers.
Local WAF blocks, authentication failures and rate limits have no CORS
grant, so browsers may report a CORS error instead of exposing the status.

### Request rewrite

```kdl
rewrite {
    request-header "X-Forwarded-User" set="gateway"
    request-header "X-Client-Secret" remove=#true
    host "api.internal"
    path strip-prefix="/api" prepend-prefix="/v2"
}
```

- Experimental and off by default. The WAF, JWT check and route selection see the request as the client sent it. The rewrite runs only when the request continues to an upstream, and the audit record keeps the original request.
- `request-header` needs exactly one of `set` or `remove`. `set` replaces every value with one value, and `remove` deletes the header. Both also delete the same name written with underscores, which some upstreams read as the same header.
- `host` is the only way to change the Host header.
- Refused names: hop-by-hop headers, `Content-Length`, `Host` in `request-header`, and pseudo headers. Names that Arkgate writes itself are also refused: `x-arkgate-client-ip`, `x-arkgate-trace`, `x-forwarded-for`, `forwarded`, `x-real-ip`, `true-client-ip`, `cf-connecting-ip`, `cf-connecting-ipv6`, `x-client-ip` and the source header of each configured ingress. A refused name is also refused when it is written with underscores.
- The rewrite runs after identity resolution, so those headers keep the value Arkgate decided on.
- Values are stored in plain text in the policy. Every viewer of the web UI, the version history, a proposal and the snapshot sent to proxies sees them. Do not put credentials or other secrets in a rewrite.
- `path` strips an exact prefix and then prepends another. The query string is not changed. The result goes through the same strict path checks as a path from the client, and it is refused when it leaves the prepended prefix or does not start with the stripped one.
- Each path prefix starts with `/`, has no `..` segment and no control characters, and is at most 1024 bytes. The prefix to strip does not end with `/`. A path that has the prefix only as the start of a longer segment, such as `/apix` for `/api`, is answered with `500`, so match the route on the same prefix.
- At most 16 header changes, a name of 255 bytes, a value of 1024 bytes, and 8 KiB of values in total.

### Response transformation

Experimental and off by default. The proxy applies the block on gateway and
combined listeners after the WAF has decided, and it never changes what the
WAF, JWT check, routing or the audit record saw.

```kdl
transform-response {
    max-bytes 262144
    json {
        remove "/data/internal_id"
        rename "/data/user_name" to="name"
        keep "/data/items/*/id" "/data/items/*/name"
    }
}
```

- `json` is required, and at least one operation. At most 16 operations.
- `remove` deletes the value at a pointer. `rename` moves it to a member of the same object with the name `to`. `keep` removes every object member that is not on the way to one of its pointers or under one.
- Pointers follow RFC 6901, start with `/`, are at most 512 bytes, and may use `*` as a whole segment to mean every element of an array. `*` never means every member of an object. A `*` on a value that is not an array matches nothing.
- `max-bytes` is the largest upstream body that is transformed. It defaults to 262144 and is at most 1048576.
- `keep` never shortens an array. An element that keeps nothing stays in its place as `{}`, `[]` or `null`, so the elements after it keep their index.
- Object members come back in serde_json order, which is sorted by name, so the answer can differ in key order from the upstream.
- Only JSON answers are transformed. `HEAD`, `1xx`, `204` and `304` pass untouched. Every status with a JSON body is transformed, including 4xx and 5xx. A non-JSON body is refused.
- The client's `Range` is removed before the upstream request, and a `206` answer is refused.
- The upstream request carries `Accept-Encoding: identity`. An answer with another `Content-Encoding` is refused.
- `ETag`, `Content-MD5` and `Digest` are removed, because the body changed.
- A refusal never sends a byte of the upstream body. A request that the proxy holds whole, such as a `GET` or a small body, gets a `502` with the fixed body `{"error":"response transformation refused"}`. A request whose body is still arriving gets a `502` without a body, or, when the status and the headers of the upstream are already out, a cut connection and an incomplete answer. See [ADR 0043](adr/0043-refused-transformation-on-a-running-request.md). The field `transform` of the audit record says which: `applied`, `skipped`, or `refused:` with the cause.
- A request that the proxy holds whole gets the transformed body with its `Content-Length`. Otherwise the answer is sent with chunked encoding. A request for another protocol, such as a WebSocket, takes the second way.
- An answer that the proxy holds whole has 60 seconds to arrive from the upstream, and at most 16 interim answers before it. Past either, the client gets a `502`.
- On a route that also has response rules with `on-incomplete "block"`, a body too large for those rules is blocked as before, transformation or not.
- With response rules on the same route, those decide first, on the body as the upstream sent it. A body over their limit that they pass unseen is still transformed, up to `max-bytes` of this block.
- A rename target is a member name of at most 128 bytes.

### Response cache

Experimental and off by default. A route on a `gateway` or `waf+gateway`
listener can keep answers of its upstream in the memory of the proxy and give
them again. The rules are in [ADR 0045](adr/0045-response-cache.md) and [ADR 0048](adr/0048-the-cache-takes-requests-with-known-headers.md). In short:

- Every request is checked first, as without a cache: the strict HTTP checks, the identity, the WAF and the rate limits. A hit saves the upstream, not the inspection.
- Only a `GET` without a body, without `Authorization`, `Cookie`, `Range`, `Upgrade` and without a condition such as `If-None-Match` looks into the cache. Every header of it must be in `vary` or be one that a plain fetch of a public address has, such as `Accept` or `User-Agent`. A request with any other header, for example `X-API-Key` or `X-Forwarded-Host`, goes to the upstream: the proxy cannot know whether your upstream tells clients apart by it. `Cache-Control` of a request is not looked at: a client cannot ask for a fresh answer.
- An answer is kept only with status `200`, one of the media types below, no `Set-Cookie`, no `Cache-Control` of `private`, `no-store` or `no-cache`, no `Vary` beyond the headers below, no encoding, a known end (`Content-Length` or chunks), and no `Access-Control-Allow-Origin` for one origin unless `origin` is in `vary`. It lives for `ttl`, or shorter when it says so with `s-maxage` or `max-age`.
- Path and query are part of the key as the bytes that came. `/a` and `/a/` are two entries.
- A new version of the policy starts with an empty cache. There is no other way to empty it, apart from a restart.
- The audit record has a field `cache` with `hit`, `stored`, `miss` or `bypass:<cause>`, and `arkgate_cache_total` counts them by result.

An answer that the cache may keep is read whole, up to `max-bytes`, before
the client gets its first byte, and the upstream is asked for no encoding.
Do not put `cache-response` on a route with answers that come in pieces
over time. Somebody who asks for many addresses that nobody else asks for
can push other entries out, which costs the saving and nothing else.

**List every request header that changes the answer of your upstream in
`vary`,** also `x-arkgate-client-ip` when the answer depends on the address
of the client. Two requests that differ only in a header outside the key get the
same answer. An upstream that answers by such a header and does not name it
in `Vary` can have a wrong answer stored for everybody.

`cache-memory 64` in the process file bounds all entries of a proxy together,
in mebibytes from 1 to 4096. The default is 64. When it is full, the entry
that was used longest ago goes.

```kdl
cache-response {
    ttl 60
    max-bytes 262144
    content-type "application/json"
    vary "accept-language"
}
```

- `ttl` is required: the longest life of an entry in seconds, from 1 to 3600.
- `content-type` is required: 1 to 8 media types without parameters. An answer of another type is not stored.
- `max-bytes` is the largest stored body. It defaults to 262144 and is at most 1048576.
- `vary` names up to 8 request headers whose values are part of the key. `Authorization` and `Cookie` are refused, because a request with one of them is never cached.
- Names of media types and headers are compared in lower case.

### Response aggregation

Experimental and off by default. A route on a `gateway` or `waf+gateway`
listener can ask 2 to 8 backends at once for one client `GET` and answer
with one JSON object that holds each answer under its own key. The rules are
in [ADR 0049](adr/0049-aggregation-of-several-backends.md). In short:

- On a `waf+gateway` listener every request is checked first, as without the block: the strict HTTP checks, the identity, the WAF and the rate limits. A blocked request reaches no backend.
- **On a `gateway` listener no WAF rule and no rate limit runs before the fan-out,** as for every route there. One client request is then up to 8 backend requests, and the only things that limit them are `aggregate-memory` below and the connection limit of the listener. Over HTTP/2 one connection carries many requests, so the connection limit is no limit of fan-outs. Put a route with this block on a `waf+gateway` listener with a rate limit unless something in front of the proxy limits its clients.
- Only a `GET` without a body takes part. Another method, also `HEAD`, gets `405` with `Allow: GET`. A `GET` with a body gets `400`: a body is seen by `Transfer-Encoding`, by a `Content-Length` other than `0`, or by body bytes, which over HTTP/2 need no header.
- A backend is the name of an upstream that the process file or the snapshot declares, and never a honeypot. A policy with an undeclared backend is refused when it loads, and a proxy that starts with one does not start. A backend entry has a name and a path, never an address.
- The proxy writes each backend request itself: `GET` over HTTP/1.1 with the configured `path`, the `Host` of the client request, `Accept`, `Accept-Language` and `User-Agent` of the client, `X-Arkgate-Client-Ip`, `Accept-Encoding: identity` and one trace ID for all backends and the client. The path and the query of the client go nowhere. No `Cookie`, no `Authorization` and no other client header is sent unless the backend names it.
- `forward-header` gives one backend one more client header. **A backend that names `Authorization` or `Cookie` receives the credential of the client.** All lines of a forwarded header together are at most 8192 bytes. A longer one refuses the whole request with `400` before any backend is asked, also the backends that do not get it. Refused as a name: `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade`, `Expect`, every `Proxy-` name, the headers that the proxy writes itself (`Accept`, `Accept-Encoding`, `Accept-Language`, `User-Agent`, the trace header and the client address headers), and each of them spelled with an underscore.
- A backend answer counts only with status `200`, exactly one `Content-Type` of `application/json` or ending in `+json`, no encoding, a known end, at most `max-bytes`, and a body that is one JSON value without a duplicate member name. A number needs only the grammar of JSON and a size that a double holds, so `1e400` is refused and a long decimal such as `0.1000000000000000055511151231257827` is taken: its text is passed on and no value is made of it that could differ. A backend may send up to 16 interim answers such as `103` before its answer. A redirect is a failure and is not followed. Everything else of the answer is dropped: no header of a backend reaches the client, not `Set-Cookie`, not `Location`, not `ETag`, not a cache header, and no trailer.
- A backend answer with both `Content-Length` and `Transfer-Encoding`, or with `chunked` twice, is read as chunks. Pingora drops the length and reads the chunks before the proxy code sees the head, as it does for every upstream. A body that ends before its length or its last chunk is a failure.
- The checked text of a backend goes into the combined body as it came. It is not parsed into values and written again, so **a number keeps its spelling**: `1.50` stays `1.50` and `1E2` stays `1E2`.
- The combined body is `{"key":<answer>,...}` with the keys in byte order. On a partial answer the reserved member `"_arkgate":{"partial":["<key>",...]}` is **written first**, before every key of a backend, with the keys that failed in sorted order. A key may not start with `_arkgate`, in any case of the letters.
- The combined body has at most 32 levels, the outer object counted as the first. A backend answer may so nest 31 levels deep. This limit is the one of aggregation alone. A transformation has its own.
- `on-failure "all"` (the default) fails the answer when one backend fails. `on-failure "partial"` gives the answers that came with status `200`, the marker and the header `X-Arkgate-Aggregate: partial`. A whole answer has `X-Arkgate-Aggregate: complete`. When no backend answered, or the combined body is over `max-total-bytes`, the answer fails in both modes: it is never cut.
- A failed answer has a fixed JSON body without anything of a backend: `504` when a timeout was among the failures, `502` otherwise, `503` with `Retry-After: 1` when the byte budget is used up.
- **A client that goes away ends its fan-out.** The proxy learns it on every system while the backends are asked: the end of an HTTP/1.1 connection, or the reset or the end of an HTTP/2 stream. The backend requests are dropped, the reservation is given back, and nothing is written. **A client that ends only its sending half after the request, which HTTP/1.1 allows, is taken as gone too,** and so is one that sends a byte after its request: a client of an aggregate route has to keep its connection open and send nothing until the answer.
- The answer has to be taken by the client within the `timeout` of the route, counted from the moment it is ready. After that the connection is closed. The reservation does not wait for it: it is given back before the first byte is written.
- Every answer of the route, also each of these errors, has `Cache-Control: no-store` and the headers of the `cors` block of the route. It is never stored by the response cache.
- A connection to a backend is used again only after an answer that was read whole and taken. After an error, a refused answer or a timeout it is closed.
- `cache-response`, `rewrite`, `transform-response` and the inspection of responses by CRS are refused on the same route when the policy is compiled. A cookie that a backend sets has no effect on the client.
- The audit record has a field `aggregate` with `complete`, `partial`, `abandoned` or `failed:<cause>`, where the cause is `timeout`, `backend`, `size`, `method`, `body`, `header` or `memory`, and a field `aggregate_failed` with the number of backends that failed, which `abandoned` does not have. Neither holds a backend name, a path or a header value.
- `arkgate_aggregate_total` counts the requests by `result`. `refused` is a request that was answered before any backend was contacted: `405`, `400` for a body or a long header, and `503` for the budget. `failed` is a `502` or `504` after backends were contacted. `applied` and `partial` are the answers with status `200`, and `abandoned` is a fan-out that ended because its client went away. `arkgate_aggregate_backends_total` counts the backend answers by `ok`, `error` and `timeout`, and `arkgate_aggregate_reserved_bytes` is what fan-outs hold of the budget now.

An answer never streams: the client gets its first byte when the slowest
backend has answered or was cut by its timeout.

`aggregate-memory 64` in the process file is the byte budget of all fan-outs
of a proxy together, in mebibytes from 1 to 4096. The default is 64. A
fan-out reserves `max-bytes` for each backend plus `max-total-bytes` before
it asks a backend, and gives that back when the answer is ready to be
written, or when the fan-out fails or its client goes away. A request that
cannot reserve gets `503` and asks no backend.

A route that reserves more than the whole budget could never be served. A
proxy does not start with one, and a new version of the policy with one is
refused while the old version stays active. Both times the process log names
the route and the two numbers, as in `the aggregate route "dashboard"
reserves 3072 KiB and aggregate-memory is 1024 KiB`.

**The budget has no queue and no share for a client or a route.** A request
either gets its reservation at once or gets `503`. Backends that answer
slowly keep reservations for as long as their timeouts allow, and other
requests of every aggregate route of the proxy then get `503`: in a review
under load with slow backends and a budget of 1 MiB, 876 of 1,000 requests
did. Size the budget for the number of fan-outs that may run at once, keep
`timeout` short, and put a rate limit in front of the route.

The budget counts the bodies. It does not count what the check of a body
needs for a moment: up to 3 times the body of one backend, for a body made
of very many short member names, and nothing for a body without objects
(measured for a body of 1 MiB: 3.0 times at most, where it was 10.3 before
member names stopped being copied). The bodies of one request are checked
one after another, so one request needs this once at a time, and with the
largest `max-bytes` that is 3 MiB above its reservation for a few
milliseconds.

```kdl
route "dashboard" {
    match path="/dashboard"
    upstream "users"
    on-engine-error "fail-closed"
    aggregate-response {
        timeout "2s"
        backend-timeout "1500ms"
        max-bytes 262144
        max-total-bytes 524288
        on-failure "partial"
        backend "users" path="/api/users" key="users"
        backend "orders" path="/api/orders?owner=me" key="orders" {
            forward-header "Authorization"
        }
    }
}
```

- `timeout` is required: the whole fan-out, from 10 ms to 30 s, as `"2s"` or `"1500ms"`.
- `backend-timeout` is the limit of one backend, connection, head and body together. It defaults to `timeout` and is at most `timeout`.
- `max-bytes` is the largest body of one backend and `max-total-bytes` the largest combined body. Each defaults to 262144 and is at most 1048576.
- `backend` appears 2 to 8 times: the name of a declared upstream, a `path` of 1 to 8192 printable ASCII bytes that starts with one `/` and has no `#`, and a `key` of 1 to 128 bytes that no other backend of the route has.
- `forward-header` appears up to 8 times in a backend.
- The `upstream` of the route must name the first backend.

## Rule

```kdl
rule "admin-geo-ua" mode="shadow" {
    when {
        path prefix="/admin"
        any {
            not { country "ID" "SG" }
            asn 64496 64511
            header "User-Agent" regex="(?i)\\b(sqlmap|nikto)\\b"
            header "User-Agent" absent=#true
        }
    }
    action "divert" to="honeypot" strip-credentials=#true reason="ADMIN_GEO_UA"
}
```

`mode` is `"enforce"` (the default) or `"shadow"`.

### Conditions

Two or more conditions directly under `when` must all be true.

| Node | Form |
| --- | --- |
| `all`, `any` | A block of conditions |
| `not` | A block with exactly one condition |
| `ip` | One or more CIDR strings |
| `country` | One or more ISO 3166-1 alpha-2 codes |
| `asn` | One or more numbers |
| `method` | One or more methods |
| `host`, `path` | One string operator |
| `header "<name>"`, `query "<name>"` | One string operator, or `absent=#true`, or `present=#true` |
| `json "<pointer>"` | One string operator, `absent=#true`, `present=#true`, `gt=<number>`, `lt=<number>`, or a block `{ in <values...> }` |
| `json-key-anywhere` | One or more keys |

String operators: `exact`, `prefix`, `suffix`, `contains`, `regex`. Each condition takes exactly one operator. On the path, `exact` and `prefix` name a place and are matched as described under `match` above. `suffix`, `contains` and `regex` see the normalized path as it is.

```kdl
schema-version 1
route "search" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 16384
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    rule "query-type" {
        when {
            not { json "/query/type" { in "match" "term" "range" } }
        }
        action "block" status=403 reason="QUERY_TYPE"
    }
}
```

### Action

```kdl
action "block" status=403 reason="REASON_CODE"
action "respond" status=429 body="rate-limited" reason="REASON_CODE"
action "divert" to="honeypot" strip-credentials=#true reason="REASON_CODE"
```

`reason` is required.

## Rate limit

A rate limit belongs to the WAF engine. A listener in `gateway` mode does not apply it, except to a CORS preflight, which is limited before its answer, see [Experimental CORS](#experimental-cors).

```kdl
schema-version 1
route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 16384
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    rate-limit "login-per-ip" {
        key "client-ip"
        key "json" "/username" lowercase=#true hash=#true
        limit 10 per="1m" burst=5
        scope "global"
        on-store-error "local"
        action "block" status=429 reason="RL_LOGIN_IP"
    }
}
```

Each `key` node adds one part to the counter key:

| Key | Form |
| --- | --- |
| Client address | `key "client-ip"` |
| Client prefix | `key "client-prefix" v4=24 v6=64` |
| Host | `key "host"` |
| Method | `key "method"` |
| Header | `key "header" "<name>"` |
| JSON body value | `key "json" "<pointer>"`, with optional `lowercase=#true` and `hash=#true` |

`scope` is `"local"` or `"global"`. `on-store-error` is `"local"` or `"local-full"`. `burst` defaults to 0.

## Exception

```kdl
exception "vendor-pentest" expires="2027-01-31" owner="infosec" {
    rule "admin-geo-ua"
    when { ip "203.0.113.0/28" }
}
```

## Test

```kdl
test "login passes" {
    request method="POST" host="api.example.com" path="/v1/auth/login" ip="198.51.100.7" body="{\"username\":\"a\"}" {
        header "content-type" "application/json"
    }
    expect "allow"
}
```

`request` takes `method`, `host`, `path`, `ip`, `country`, `asn`, and `body`. `method` and `path` are required. `expect` is `"allow"`, `"block"`, `"respond"`, or `"divert"`, with an optional `reason`.

## Differences from the sketches in DESIGN.md

The design document sketched KDL before the model existed. The model is the source of truth, so these parts changed:

| Sketch in the design | Actual form | Why |
| --- | --- | --- |
| `geo country="ID" "SG"` | `country "ID" "SG"` | One node per field, arguments for lists |
| `ip cidr="203.0.113.0/28"` | `ip "203.0.113.0/28"` | Same |
| `json "/p" in="a" "b"` | `json "/p" { in "a" "b" }` | A property cannot hold a list |
| `key "client.ip"`, `key "body.json:/username" transform="lowercase"` | `key "client-ip"`, `key "json" "/username" lowercase=#true` | Key kinds are explicit instead of a string to parse |
| `mtls ca="..." required=#true` | `mtls-required #true` | Certificate paths belong to the process configuration |
| `action ... retry-after=#true` | Not available | Not in the model yet |
| `test` inside a `route` | `test` at the top level | Tests exercise the whole policy |

## Process listeners

A `listener` has one of three modes. `waf` inspects and sends every request to
one fixed upstream. `waf+gateway` inspects and lets the route choose the
upstream. `gateway` only routes: the WAF engine is off there, so rules, rate
limits, body checks and CRS of the policy are not applied, and the proxy says
so at start when the policy has any. The strict HTTP checks, identity headers
and the JWT check of a route hold in every mode.

A `listener` in the process file can offer experimental HTTP/2 over TLS. It is
off by default. Cleartext listeners remain HTTP/1.1 and do not offer h2c.

```kdl
listener bind="0.0.0.0:8443" mode="waf" fixed="app" cert="/tls/tls.crt" key="/tls/tls.key" ca="/tls/ca.crt" http2=#true http2-max-streams=100 http2-max-resets=20 http2-max-header-bytes=65536 http2-idle-timeout=60
```

| Property | Default | Range | Meaning |
| --- | --- | --- | --- |
| `http2` | `#false` | boolean | Offer `h2` and `http/1.1` through ALPN. Requires a certificate and key |
| `http2-max-streams` | 100 | 1 to 1000 | Concurrent streams initiated by the client |
| `http2-max-resets` | 20 | 1 to 1000 | Remotely reset streams waiting in the accept queue of one connection |
| `http2-max-header-bytes` | 65536 | 1024 to 1048576 | Decoded header list size, including per-field overhead |
| `http2-idle-timeout` | 60 | 1 to 3600 | Seconds with no active stream before the connection closes |

The limit properties are accepted only when `http2=#true`. `http2-max-resets`
bounds the rapid-reset queue, not the lifetime number of sequentially accepted
streams. Exceeding it causes `ENHANCE_YOUR_CALM`. The idle timeout is not a
request head deadline. `head-timeout` starts independently for each HTTP/2
stream. An incomplete head receives GOAWAY with `ENHANCE_YOUR_CALM` before the
connection closes. Responses that already completed and new connections are
unaffected, while streams still running are cut. The GOAWAY is best effort.
A client that completes TLS and sends no HTTP/2 preface within `head-timeout`
is closed too. See [ADR 0034](adr/0034-experimental-http2-to-clients.md).

An upgrade request, such as a WebSocket handshake, is inspected as a request
and then passed through. The messages after an upgrade are not inspected.
Known limitation on Linux: when an upstream on the same host answers
`101 Switching Protocols` immediately, the connection can close right after
the 101 and the client has to connect again. An upstream on another host
answers later and is not affected in this way. This is a known defect of
the HTTP library in use. See issue 241.

`max-connections` counts connections, also with HTTP/2. One connection carries
up to `http2-max-streams` requests at the same time, so plan with the product
of the two. Only `https` is accepted as `:scheme`. A stream that is refused on
the wire before Arkgate sees it, such as one with a control byte in `:path`,
is reset without an audit record.

Host without `:authority` is accepted. Both missing or different values are
rejected, and strict validation, routing and audit use the same host value.
Missing, duplicate and misordered pseudo headers are rejected on the wire.
Connection-specific fields are rejected, while `te: trailers` is accepted.

## TLS to an upstream

Experimental and off by default: an `upstream` without a `tls` block is
reached in plain HTTP/1.1 as before. With the block the proxy speaks TLS to
it and verifies its certificate, see
[ADR 0053](adr/0053-tls-to-an-upstream.md).

```kdl
upstream name="app" address="10.20.0.5:8443" {
    tls {
        server-name "app.internal"
        ca "upstream-ca.pem"
    }
}
```

JSON and TOML use an object `tls` with `server-name` and `ca`.

| Setting | Required | Meaning |
| --- | --- | --- |
| `server-name` | yes | The DNS name that the certificate must have. It is also sent as SNI. Letters, digits and hyphens in labels, at most 253 characters, no wildcard, no underscore, no trailing dot and no IP address |
| `ca` | no | PEM file with the 1 to 32 authorities that are trusted for this upstream in place of the system roots, at most 65536 bytes, relative to the process file. Without it the system roots hold |

- The chain, the validity period and the name are verified on every
  handshake. No setting turns that off, and any other setting in the block
  is refused. For a test upstream, make an authority and name it in `ca`.
- The name comes from this file only, never from `Host` or anything else in
  a request. `Host` goes to the upstream as before.
- TLS 1.2 or 1.3 with HTTP/1.1. HTTP/2 to an upstream and a client
  certificate for it are not offered.
- A handshake that fails, a certificate that is refused or an upstream that
  answers in plain is a 502 with the reason `UPSTREAM_TLS_ERROR`, or the
  usual 403 for a diversion, whose record then has `UPSTREAM_TLS_ERROR`
  after `DIVERT_FALLBACK_BLOCK`. The request is never sent in plain. The
  handshake shares the 3 seconds of the connect deadline, and a connect or
  handshake that takes longer is a 502 with `PROXY_ERROR`.
- The CA file is read at start, where a file that cannot be used stops the
  proxy, and again once a second. A file that is missing, too large, not
  PEM certificates only or not a regular file, such as a pipe, is refused: the last good authorities stay in use,
  the log says so once and `arkgate_upstream_ca_refused{upstream="app"}` is
  1 until a good file is there. Replace the file with a rename. A new file
  holds for every new connection, and open connections that the old one
  vouched for are not used again. A change of `server-name` needs a
  restart.
- Two upstreams may share an address when both have `tls`, their names
  differ, and both are honeypots or neither is. A connection is reused only for the same upstream, name and
  authorities.
- An upstream of a snapshot is plain. A snapshot is refused as a whole when
  one of its upstreams has the name of an upstream with `tls` here, also in
  another case or with spaces around it, or its IP address on any port.
- That does not make TLS a control on the admin role. On a listener whose
  routes come from the snapshot, the admin role chooses the upstream of a
  route and can still send it to another plain upstream at another address.
  TLS protects the connection to the upstream that is named.
- To go back, remove the block and start the proxy again.

## Upstream pools

Experimental. A pool of 1 to 32 `endpoint` lines is served: each request
for it goes to one of its endpoints, within the limits of its `limit` line
or the default limit and the outlier state. Everything else that
[ADR 0052](adr/0052-upstream-pools.md) plans is still **read and checked
only**, and a proxy does not start with a file that asks for it: the lines
`dns`, `health`, `breaker` and `retry`, and a `split`. The command line
then prints one line on standard error with the name of the pool or the
split and the sentence `which this release reads and does not act on yet`,
and nothing else from the file. An `upstream` with an `address` is
unchanged in every way.

**A pool has no health checks, no retries to another endpoint and no
circuit breaker in this release. With an `outlier` line, an endpoint that
keeps failing is ejected for a time; without one, a dead endpoint keeps
receiving its share of the requests, and each of them fails with `502`.**
Limits bound the requests in progress on each endpoint and on the pool as
a whole. Use a pool only where something else removes a dead endpoint from
the file, or where its share of failures is acceptable.

- **Which endpoint.** Two different endpoints are drawn at random by
  `weight`, and the one with fewer requests in progress per weight gets the
  request. Without load the shares are those of the weights. An endpoint
  that answers slowly has more requests in progress and gets fewer new
  ones, but it is never left out. Nothing of a request enters the choice:
  no address, header, cookie or path, so a client cannot pick its endpoint
  and is not kept on one.
- **Every way to an upstream uses it:** a request that is passed on, one
  whose answer is held for the response rules, a transformation or the
  cache, and each backend of an aggregate route.
- **A failure.** A request whose endpoint refuses the connection, does not
  answer in time or fails the TLS check gets the `502` that a single
  upstream gives, with `PROXY_ERROR` or `UPSTREAM_TLS_ERROR`. It is not
  sent to another endpoint. What Pingora tries again on its own, an
  idempotent request on a kept connection that turned out to be closed, is
  tried again as before, and that try chooses an endpoint anew.
- **Limits and shedding.** `limit endpoint-requests=N` is the most requests
  in progress on one endpoint, 1024 by default and 1 to 65536 in the file.
  `limit requests=N` is the same for the pool as a whole, 1 to 2097152;
  without it the pool is bounded only by the sum of its endpoints. An
  endpoint at its limit is not drawn. When no endpoint has a place, or the
  pool is at its limit, the request gets `503` with `Retry-After: 1` and
  the reason `UPSTREAM_OVERLOAD`, and no byte reaches an upstream. The
  client connection stays open when the request was read to its end, as
  for `INSPECT_OVERLOAD`. A tunnel of another protocol holds its place for
  as long as it lives. An aggregate backend that finds its pool at its
  limit counts as a failed backend.
- **Outlier detection.** With an `outlier` line an endpoint with
  `failures` (default 5) failures in a row is ejected for `eject` seconds
  (default 30) times the number of ejections in a row, at most `max-eject`
  (default 300). At most `max-share` percent of the pool is ejected,
  rounded down, and never the last endpoint. Failures by default are a
  failed connect, a connect timeout and a connection closed before a byte
  of an answer on a new connection. `timeouts=#true` adds read timeouts
  and `outlier-status` adds the named 502, 503 or 504 answers. An ejected
  endpoint is not drawn. After the time it is half open: one request at a
  time may try it, a success closes the ejection and a failure ejects it
  again for longer. A pool remembers at most 32 ejected addresses.
- **Connections** are kept and reused for each endpoint apart. `tls` holds
  for every endpoint of the pool: one server name and one set of
  authorities, verified on each of them.
- **The audit record** of a request that was sent to a pool has two more
  fields: `upstream`, the name of the pool, and `endpoint`, 8 hexadecimal
  characters that tell its endpoints apart. They are a keyed hash of the
  pool name and the address, never the address. The key is the `split-key`
  file when the process file names one, so that proxies with the same file
  give an endpoint the same name, and a random key of the process
  otherwise, which changes at each start. A request to a single upstream
  has neither field, and neither has a request of an aggregate route. The
  [ClickHouse table](admin.md#clickhouse) has no column for them and leaves them out.
- **Metrics.** `arkgate_upstream_in_flight{upstream="app"}` is the number of
  requests in progress on the endpoints of a pool, and
  `arkgate_upstream_endpoints{upstream="app",state="usable"}` the number of
  its endpoints by state. `arkgate_upstream_refused_total{upstream="app",reason="overload"}`
  counts requests that found no place in the pool, and
  `arkgate_upstream_ejections_total{upstream="app",cause="outlier"}` and
  `cause="capped"` count ejections and ejections refused by the share cap.
  The state `unhealthy` is 0 until health checks exist, `ejected` and
  `half_open` follow outlier detection, and `overload` is the only refusal
  reason. The only label besides the state, cause or reason is the name of
  the pool. A file without a pool has none of these series.
- **A reload of the policy** does not touch a pool. Pools are of the process
  file only, so the requests in progress and their counts stay as they are.
  A snapshot still cannot bring a pool or take the name of one.
- A pool of one endpoint connects exactly as a single upstream with that
  address. A `split-key` with a pool and no split names the endpoints in
  the audit record. Without a split or a pool, `split-key` stops the start.

```kdl
upstream_network "10.20.0.0/16"
split-key "split.key"

upstream name="app-stable" {
    dns "app.prod.svc.cluster.local." port=8080 refresh=30 keep=600 max=16
    health path="/healthz" host="app.internal" interval=10 timeout=2 fail=3 pass=2
    outlier failures=5 eject=30 max-eject=300 max-share=50 timeouts=#false
    outlier-status 502 503 504
    breaker window=10 min-requests=20 failures=50 open=5 max-open=60
    retry attempts=2 budget=10 within=5 timeouts=#false
    retry-method "PUT"
    retry-status 503
    limit requests=2048 endpoint-requests=256
    on-no-healthy "refuse"
}

upstream name="app-canary" {
    endpoint "10.20.7.10:8080" weight=2
    endpoint "10.20.7.11:8080"
    tls { server-name "app.internal" }
}

split name="app" key="client" epoch=1 {
    to "app-stable" weight=95
    to "app-canary" weight=5
}
```

An `upstream` with a block and no `address` is a pool. JSON and TOML use a
list `pools` beside `upstreams`, a list `splits` and a path `split-key`. In
`pools` the endpoints are a list `endpoints` of `address` and `weight`, and
the lines below are fields with the same names. In `splits` the lines `to`
are a list `targets` of `upstream` and `weight`. A file without these blocks
is read and written as before.

| Line of a pool | Settings, with default and range | State |
| --- | --- | --- |
| `endpoint "address:port"` | `weight` 1, 1 to 100. 1 to 32 lines | Served |
| `tls { }` | As for [a single upstream](#tls-to-an-upstream): one `server-name` and one optional `ca` for every endpoint of the pool | Served |
| `dns "name" port=N` | `refresh` 30, 5 to 300 seconds. `keep` 600, 0 to 3600 seconds. `max` 16, 1 to 32 addresses. The name is a host name of at most 253 bytes, with or without a dot at its end, and never an address. In place of `endpoint` lines, never beside them | Read only |
| `health path="/p" host="h"` | `interval` 10, 1 to 300 seconds. `timeout` 2, 1 second to `interval`. `fail` 3 and `pass` 2, 1 to 10. `path` starts with `/` and has at most 256 visible ASCII bytes without `#`. `host` has 1 to 253 visible ASCII bytes | Read only |
| `on-no-healthy "refuse"` | `refuse` or `use-all`. Needs `health` | Read only |
| `outlier` | `failures` 5, 1 to 100. `eject` 30, 1 to 3600 seconds. `max-eject` 300, `eject` to 3600. `max-share` 50, 1 to 100 percent. `timeouts` `#false` | Served |
| `outlier-status` | Any of 502, 503 and 504, each once. Needs `outlier` | Served |
| `breaker` | `window` 10, 1 to 300 seconds. `min-requests` 20, 1 to 65536. `failures` 50, 1 to 100 percent. `open` 5, 1 to 300 seconds. `max-open` 60, `open` to 3600 | Read only |
| `retry` | `attempts` 2, 2 or 3. `budget` 10, 1 to 50. `within` 5, 1 to 60 seconds. `timeouts` `#false` | Read only |
| `retry-method`, `retry-status` | `PUT` and `DELETE`, and 502, 503 and 504, each once. Need `retry` | Read only |
| `limit` | `endpoint-requests` 1024, 1 to 65536. `requests` without a default, 1 to 2097152 | Served |

- Each line except `endpoint` appears at most once. An unknown line or
  setting is refused, and so is a value outside its range.
- **An endpoint is an address, not a name.** Nothing looks a name up in this
  release. The `dns` line is read and checked, and a proxy does not start
  with it.
- A pool needs at least one `upstream_network`, and every endpoint must be
  inside these networks under the rules of
  [Upstreams from a snapshot](#upstreams-from-a-snapshot): no loopback or
  link-local address under a wide network, never the unspecified address,
  multicast or broadcast, and never a socket that the proxy itself uses.
  This is stricter than for an `upstream` with an `address`, which is not
  checked against the networks.
- No two endpoints share an address, in one pool or across pools, and no
  endpoint has the address of a single upstream. `10.20.0.7:80` and
  `[::ffff:10.20.0.7]:80` are one address. Unlike two single upstreams with
  `tls`, different server names do not let an endpoint share an address.
- A honeypot is always a single upstream. `honeypot` on a pool is refused,
  and a honeypot is never the target of a split.
- A split has 2 to 4 `to` lines. A target is a pool or a single upstream that
  is no honeypot, never another split, and it is named once. A weight is 0
  to 10000 and at least one is positive. `key` is `client`, the default, or
  `subject`. No header, cookie, query or path can be named. `epoch` is a
  number, 0 by default.
- Single upstreams, pools and splits share their names: a name is used once.
  The name of a pool or a split has at most 64 bytes and no control
  character.
- `split-key` names a file relative to the process file. It must be a
  regular file, not a symlink, of 32 to 4096 bytes, owned by the user that
  runs the proxy, readable by that owner and by nobody else, mode 600, with
  no set-id or sticky bit. A split-key needs a split or a pool. The proxy
  checks this at start. With a pool it reads the key once, for the names of
  the endpoints in the audit record, and keeps it only in memory as the
  HMAC key, never written or logged.
- At most 64 pools, 32 endpoints in one pool, 512 endpoints in all pools
  together, 16 pools with a `dns` line and 32 splits. A `dns` line counts
  with its `max`.
- A snapshot cannot take a pool or a split. One with an upstream that has
  the name of a pool or a split, or the address of an endpoint, is refused
  as a whole. For a pool with `tls` that also holds for a name in another
  case or with spaces around it and for any port of the host of an endpoint,
  as for a single upstream with `tls`.
- To go back, write the pool as an `upstream` with an `address` again and
  remove the splits.

## Upstreams from a snapshot

A proxy that follows the admin role can take the addresses of its upstreams
from the signed snapshot, see
[ADR 0037](adr/0037-proxy-settings-in-the-snapshot.md). It does so only for
addresses inside the networks that its own process file names:

```kdl
upstream_network "10.20.0.0/16"
upstream_network "fd00:20::/48"
```

JSON and TOML use a list `upstream_networks`. There are at most 64.

- Without such a line the proxy refuses every snapshot that carries
  upstreams and keeps its last good one. This is the default, so nothing
  changes until somebody with access to the host allows a network.
- An upstream of the snapshot replaces the address of the upstream with the
  same name and kind in the file, or adds a name. The file cannot lose one.
- Refused inside an allowed network too: an address and port that this proxy
  listens on, its metrics address included, the address of its `store`, the
  admin role when `managed` names it by address, and an address that another
  upstream has. The proxy does not know every address of its host, so keep
  the networks narrow.
- A loopback or link-local address is allowed only by a network that lies
  wholly inside that range, such as `127.0.0.0/8` or `169.254.169.254/32`. A
  wide network such as `0.0.0.0/0` or `::/0` does not allow one.
- An address where a provider serves the credentials or the settings of a
  machine needs a network of its own, with `/32` or `/128`:
  `100.100.100.200`, `168.63.129.16`, `192.0.0.192`, `fd00:ec2::254`,
  `fd00:ec2::23` and `fd20:ce::254`. `169.254.169.254` is link-local and
  follows the rule above. This is a list of known addresses of providers and
  it is not complete. An ordinary host that happens to have one of them, as
  can be in `100.64.0.0/10`, needs that line too.
- Multicast, broadcast and the unspecified address are never an upstream.
- An IPv4 address or network that is written as IPv6, as in
  `::ffff:10.20.0.7` or `::ffff:10.20.0.0/112`, is read as IPv4. Such an
  address needs an IPv4 network. An IPv6 network such as `::/0` does not
  allow it, and two upstreams at `10.20.0.7:80` and `[::ffff:10.20.0.7]:80`
  share one address.
- An address that carries an IPv4 address behind a translator, in
  `64:ff9b::/96`, `2002::/16` and the like, is judged by the address inside
  it and needs a network in that form. An address in `64:ff9b:1::/48`, the
  prefix for the translators of one network, is allowed only by a network
  that lies wholly inside `64:ff9b:1::/48`, because where it leads is not
  written in it. A translator with another prefix cannot be recognised: its
  addresses look like any other IPv6 address, so do not allow the network of
  a translator unless every address behind it may be an upstream.
- The admin role applies the same rule with its own networks when a change
  is proposed and approved. It also refuses the address where it listens and
  the `metrics` address of a `proxy` line of its file, unless that address is
  loopback. It cannot see the listeners, the `store` or the `managed`
  address of a proxy. A version that it accepted can therefore still be
  refused by a proxy.
- A proxy that refuses a snapshot keeps the one it has, counts
  `arkgate_reload_total{result="failure"}` and writes one line to its log.
  The line does not name the reason. The Overview of the admin role shows
  the proxy on its older version, and a webhook gets `proxy.policy_refused`.
- A proxy that starts checks its cached snapshot again. One with an upstream
  that the rules above refuse is not used, and when the admin role has
  nothing else the proxy does not start. The error names the upstream and
  the rule. Before an upgrade that makes a rule stricter, publish a version
  without such upstreams, or allow the network that the rule asks for.
- A refusal counts for the whole snapshot. The policy in it is not taken
  alone.
- Whoever can approve a policy in the admin role can then move traffic
  inside these networks.
- A proxy that restarts after the networks were taken away does not take a
  cached snapshot with upstreams either. It then starts only when the admin
  role publishes a snapshot that it can use.

The admin role publishes upstreams from a proposal, see
[Upstreams of the proxies](admin.md#upstreams-of-the-proxies).

## Trace ID

Every request gets a trace ID: 16 hex digits such as `a3f09c1b7e24d5c8`.

- The client gets it in the header `x-arkgate-trace` of every answer to a request that the proxy has read, also of an answer that the proxy gives itself: a block, an error, a hit of the response cache, the answer of a decoy.
- The upstream gets the same header on the request, for its own logs. The exception is a request that looks into the response cache: an upstream that writes the ID into its answer would have the ID of one client stored for all.
- The audit record has it in the field `trace`.

Somebody who was blocked can give this one value, and the record of that request is found by it in the audit log. In the web UI, the filter **Trace ID** on the Events page finds it, see [Find a request by its trace ID](admin.md#find-a-request-by-its-trace-id). A ClickHouse table needs the column `trace` for it, see [ClickHouse](admin.md#clickhouse).

No ID is on the answers that are written before a request is read: `408` for a head that did not come in time, `400` for a head that cannot be parsed, `100 Continue`.

The name of the header tells a client that Arkgate is in front, as `CF-Ray` does for another product.

An ID tells nothing. It is `a`, then 13 digits from the random source of the system, then two digits computed from the first 14. It has no time, no counter, no name of a proxy and nothing of the client or the request in it, so two IDs do not say which request came first or how many came between them. The `a` and the last two digits let a tool tell an ID that was copied wrong from a real one. They do not prove that Arkgate made it: the rule is public, and anybody can write a text of this form.

What a client sends as `x-arkgate-trace`, also written with underscores, is removed, and an upstream cannot set the header on an answer. IDs are not unique for ever: with 52 random bits, two requests among many millions can get the same one. Look for an ID together with the time.

### W3C trace context

A `traceparent` header of the caller goes on to the upstream as it is, together with `tracestate`, when it has the form of the standard: version `00`, a trace ID of 32 hex digits, a caller ID of 16, two digits of flags, in lower case and neither ID all zero. The audit record then has the trace ID in the field `trace_context`, next to the trace ID of Arkgate in `trace`, so that a request can be found from a trace of another system.

A `traceparent` in another form, or more than one, is removed together with `tracestate` before the request goes on, as the standard asks of a receiver. Nothing of it reaches the upstream or the record. Arkgate starts no trace itself and adds no span. A request to a decoy carries no trace context.

## Global limit synchronization

The optional process settings `store "127.0.0.1:6379"` and `replicas 2` select a
private, dedicated Redis-compatible store and the last known replica count.
Use an isolated network. This connection does not provide TLS or credentials.
Without a store the same fallback modes apply. The default replica count is one.

Every global rule admits locally. Deltas synchronize at 200 ms intervals and a
separate worker polls expiring denials every 50 ms. For a rule allowing R
requests per second across N replicas, budget roughly N × R × 0.2 extra
admissions per sync interval plus concurrent bursts and store delay. This
estimate does not bound outages. Watch `arkgate_store_up` and
`arkgate_limit_evictions`. A failed exchange can lose unacknowledged deltas.

### Listener limits

Both settings are properties on a `listener` line of the process file.

```kdl
listener bind="127.0.0.1:8080" mode="waf" fixed="app" head-timeout=10 max-connections=1024
```

| Setting | Meaning |
| --- | --- |
| `head-timeout` | Seconds until a whole request head must be complete, counted from its first byte. 1 to 60, default 10. A late HTTP/1 head gets `408 Request Timeout` when a byte had come. An incomplete HTTP/2 head gets GOAWAY with `ENHANCE_YOUR_CALM`. The connection closes in both cases. An idle keep-alive connection keeps its usual wait. |
| `max-connections` | Most connections served at the same time on this listener. Default 0, no limit. Above it a connection is closed at once. |

`arkgate_downstream_connections` shows the ones that are served per
listener, `arkgate_downstream_refused_total` the refused ones and
`arkgate_head_timeout_total` the late heads. See
[ADR 0029](adr/0029-head-deadline-and-connection-limit.md).

### Route JWT authentication

Add one entry per protected route to the process file. JSON and TOML use a
`jwt` array. Authentication applies to matched routes in all listener modes except for locally answered [CORS preflights](#experimental-cors).

```kdl
jwt route="orders" issuer="https://id.example" audience="api" jwks="keys.json" algorithm="RS256" max_age=600
```

Supply a local RSA verification JWKS relative to the process file. Refresh
it atomically before its modification time is `max_age` seconds old.
Startup requires a fresh file. The background loader retries every second,
retaining the previous keys until expiry. An empty keys array revokes all
keys. Stale keys cause a 503 unless the route explicitly fails open, in
which case inspection continues without verified identity. Use fail closed
for routes requiring authentication even during an outage.

A single bearer token must have a matching key ID, signature, issuer,
audience and unexpired expiration time. A future not-before time is rejected.
Invalid credentials return 401 before peer selection. Claims do not grant
permissions or relax rate limits.

### Country and ASN lookups

The process file can supply one or both operator databases. Set the maximum
age in seconds since the database build. Paths are relative to the process
file. JSON and TOML use a single `geo` object.

```kdl
geo country="country.mmdb" asn="asn.mmdb" max_age=2592000
```

Use Country and ASN editions. Replace files by atomic rename. The proxy
validates the databases and binds their digests to the signed generation.
It rejects activation when a rule or exception lacks a required database,
or a configured file is invalid or expired. The running process retains
its last valid generation. Keep matching files available for recovery on
restart. Monitor `arkgate_geo_age_seconds` for the oldest active database.
Offline policy tests can still supply synthetic client properties.

## CRS rules

A policy can run rules imported with `arkgate import-crs`. Name the
import report at the top level. The path is relative to the policy file
and must stay inside its directory.

```kdl
schema-version 1
crs "crs/report.json"

route "app" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-closed"
    crs mode="shadow" {
        max-bytes 65536
        max-inspect-time "50ms"
        on-incomplete "block" status=400
    }
}
```

| Node | Meaning |
| --- | --- |
| `crs "path"` at the top level | The import report. Its program becomes part of the compiled policy and of the policy hash |
| `crs` in a route | Runs the program on requests of this route. `mode` is `"enforce"` (default) or `"shadow"` |
| `max-bytes` | Largest body that is buffered. A larger body is not inspected |
| `max-inspect-time` | Time limit for reading the body |
| `on-incomplete` | `"block" status=...` or `"pass"` for a request that could not be inspected in full |
| `inspect-responses #true` | Also hold each response body back, up to `max-bytes`, and run the response rules. Off by default. Not for streaming endpoints |
| `detection-level 2` | Experimental. Rules of the report up to this paranoia level run and are logged, from 1 to 4. The default is 1. A rule above the level is not evaluated |
| `blocking-level 2` | Experimental. Only the scores of the rules up to this paranoia level are compared with the threshold. The default is 1. It may not exceed `detection-level` |

An enforcing route answers 403 with the reason `CRS_ANOMALY_SCORE` when
the anomaly score reaches the threshold of the program. A shadow route
records the reason and forwards the request. A request that is not fully
inspected gets the reason `CRS_INCOMPLETE`. A response that the
response rules reject is replaced by an empty 502 with the reason
`CRS_RESPONSE_SCORE`. See [ADR 0015](adr/0015-refused-responses-get-a-status.md). A route can have both `body` and `crs`. The
body policy then decides what is buffered.

A policy that names neither level runs at level 1 and compiles to the
hash it had before the levels existed. A value outside 1 to 4, a blocking
level above the detection level, and a detection level above the one the
report was imported at are each refused when the policy is compiled.
Levels above 1 are experimental, see
[paranoia levels](crs.md#paranoia-levels). To go back, remove the two
settings or set them to 1. That is a policy change and needs no restart.

To cover every route at once, give the top level entry the same block.
It applies to each route without a `crs` setting of its own. A route
opts out with `crs "off"`. Requests that match no route are not covered.

```kdl
schema-version 1
crs "crs/report.json" mode="shadow" {
    max-bytes 65536
    max-inspect-time "50ms"
    on-incomplete "block" status=400
}

route "health" {
    match path="/healthz"
    upstream "app"
    on-engine-error "fail-open"
    crs "off"
}
```

JSON and TOML use `crs` for the path, `crs-default` for the policy wide
settings, and `crs` or `crs-off` in a route.


## Behavior analysis

**Experimental, and in shadow only: the proxy counts and records, and
that is all.** No verdict of this layer changes an answer, a header or the
time of a request, and `mode "enforce"` is refused. Do not rely on it for
protection. The design is [ADR 0051](adr/0051-behavior-analysis.md), and
this is the first of its stages.

The layer looks at many requests of one client: failed logins, many
account names from one address, many paths that do not exist. Every test is
a fixed comparison of counters. There is no model and nothing is learned
from other parties. The seeded synthetic datasets and how to replay them
in milliseconds are in [Behavior datasets](behavior-dataset.md).

```kdl
behavior {
    mode "shadow"
    on-store-error "local"
    on-error "allow"

    signal "auth-failure-burst" window="5m" min-samples=10 weight=60
    signal "credential-stuffing" window="10m" min-samples=10 distinct=5 weight=80
    signal "enumeration" window="5m" min-samples=20 distinct=15 weight=50

    score "auth" half-life="10m" {
        stage enter=150 leave=50 {
            action "detect" reason="BHV_AUTH_SEEN"
        }
    }
}

route "auth-login" {
    match method="POST" path="/v1/auth/login"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 8192
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    behavior role="login" {
        account json="/username" lowercase=#true
        failure-status 401 403
    }
}
```

| Node | Meaning |
| --- | --- |
| `mode` | `"shadow"`, which is also the default. `"enforce"` is refused until there is something to enforce |
| `on-store-error` | What a replica will do while the shared store is away: `"local"` (default, thresholds divided by the number of replicas), `"local-full"` or `"detect"`. No value blocks requests |
| `on-error` | What will happen to a request when the layer itself fails: `"allow"` (default) or `"route"`, which follows `on-engine-error` of the route. While the layer only records, a failure is counted and the request goes on with either value |
| `signal` | Turns one signal on. A signal that is not named is off, and at least one is needed |
| `score` | Sets the half-life and the stages of `"auth"`, `"bot"` or `"recon"`. A score that a named signal feeds exists also without this node |
| `stage` | Up to 4 per score, each entering and leaving above the one before. `action` is `"detect"` with a reason code |
| `behavior` in a route | `role` is `"api"` (default) or `"login"`. At most 64 routes carry the node, and the policy must have the block. A `login` route needs a `method` in its `match`, so that a view of the login page is not a sign-in. A `login` route without an `account` node compiles with a warning, because `credential-stuffing` can never fire there |
| `account` | On a `login` route with a `body` section: the JSON Pointer of the account name, 1 to 256 bytes. `lowercase` defaults to `#false`. Only a string of 1 to 256 bytes counts as an account |
| `failure-status` | On a `login` route: up to 8 statuses from 400 to 599 that mean a failed login. Defaults to `401 403` |

The signals, with what they add to and what applies when a property is
left out:

| Signal | Scores | `window` | `min-samples` | `distinct` |
| --- | --- | --- | --- | --- |
| `auth-failure-burst` | `auth` | `5m` | 10 | not accepted |
| `credential-stuffing` | `auth`, `bot` | `10m` | 10 | 5 accounts |
| `enumeration` | `bot`, `recon` | `5m` | 20 | 15 paths |

Limits that the compiler enforces:

- `window` is from `1s` to `24h` and `half-life` from `1m` to `24h` (default `10m`), both in whole steps of 100 ms. The proxy counts time in such steps in 32 bits, which lasts about 13.6 years of one process.
- `min-samples` is from 1 to 65535, which is what one part of a window can count.
- `distinct` is from 1 to 150. A client's distinct values are kept as 128 bits, and above 150 such a set cannot tell a count from a full set.
- `weight` is required, from 0 to 100. A score is from 0 to 1000 and sums stop there.
- `enter` is from 1 to 1000 and `leave` is at most half of `enter`.
- Each stage of a score has a higher `enter` and a higher `leave` than the stage before it.
- A signal or a score is named once, and a `score` that no named signal feeds is refused.

What the proxy does with the block:

- **Which requests count.** A request on a route with a `behavior` node, on a listener in the mode `waf` or `waf+gateway`. A route without the node and a request that matches no route are not counted, so a scan of paths that no route has is not seen. A request that the proxy refused itself is observed, but its answer is no sign-in success or failure.
- **The client** is the address that [trust](#trust) resolves: the peer, or what a trusted ingress says. A header of an untrusted peer is never used. An IPv6 address counts as its `/64`. An IPv4-mapped address `::ffff:a.b.c.d`, as an ingress on a dual-stack socket writes it, counts as its IPv4 address.
- **A sign-in attempt** on a `login` route with an `account` node is a request whose account was read. A request without one, such as a view of the page or a body without the field, is no success and no failure. On a `login` route without the node every request is an attempt.
- **A failed login** is an attempt whose answer came from the upstream with a `failure-status`, or on any route a token that the proxy refused. An attempt from the upstream below 400 is a success. A local answer of the proxy is neither a success nor a failure. An application that answers a wrong password with 200 is not seen.
- **The account** is read from the body that the engine has parsed for the `body` section of the route, where and while the engine evaluates the request. The layer parses no body itself. The name is hashed at once and is not kept, logged or put into the audit record. A parsed body with a missing field, another type than a string, an empty name or a name above 256 bytes gives no account and is counted in `arkgate_behavior_errors_total{cause="account"}`: a number that grows with every login says that the pointer is wrong. A request without a body, and one that was refused before or because of its body, is not counted there.
- **The record.** While a client is in a stage, the reason code of that stage is in `shadow_reasons` of the audit record of each of its requests on such a route, the request that entered the stage included. Such a record, and one of a request at which a signal fired, also has the field `behavior`, as below. Every other record is byte for byte what it was.
- **A new policy.** A version with the same `behavior` block keeps every counter. A version that changes a window, a signal definition or weight, a score half-life or a stage `enter` or `leave` threshold starts with an empty table, because a cell is only right for the values it was filled under. A version that changes only `mode`, `on-error`, `on-store-error`, a reason code or a route `behavior` node keeps every cell and records the new values. A version without the block drops the table and every stage ends at once.
- **A failure** of the layer never fails a request. A panic is caught and counted in `arkgate_behavior_errors_total` with the cause `panic`. One sixty-fourth of the clients is then not counted until the process restarts, with the cause `lock` for each of their requests.

The field of the audit record, at most 1024 bytes:

```json
{"behavior": {"mode": "shadow", "entity": "ip", "scores": {"auth": 50},
  "stage": {"score": "auth", "level": 1, "action": "detect", "reason": "BHV_AUTH_SEEN"},
  "signals": [{"id": "auth-failure-burst", "contribution": 50, "confidence": 50,
    "window_s": 60, "evidence": {"samples": 10}}]}}
```

`scores` has the scores above zero, `stage` the highest stage that the
client is in, and `signals` what fired at this request. Every text is a
fixed name or a reason code of the policy. The address of the client is in
`client` as in every record, and no account, path or hash is written.

The metrics. No label is an address, an account or a path:

| Metric | Labels | Meaning |
| --- | --- | --- |
| `arkgate_behavior_signals_total` | `signal`, `mode` | Firings of a signal |
| `arkgate_behavior_stages_total` | `score`, `action`, `mode` | Clients that entered a stage |
| `arkgate_behavior_cells` | `kind` (`ip`) | Cells of the table in use, read once a second |
| `arkgate_behavior_evictions_total` | `kind`, `cause` | Cells that left: `capacity` for a full table, `idle` for a client that was not seen, and `pinned` for a client in a stage that a full table could not hold in place |
| `arkgate_behavior_errors_total` | `cause` | `panic`, `lock`, `account` for a parsed body without a readable account, and `refused` for a table that had no place for a client |
| `arkgate_behavior_seconds` | none | Time to count one request, after its answer |

Alert recipes for a Prometheus rule with an Alertmanager:

```yaml
groups:
  - name: arkgate-behavior
    rules:
      - alert: ArkgateBehaviorTableFull
        expr: increase(arkgate_behavior_evictions_total{cause="capacity"}[5m]) > 0
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: The behavior table is full and is evicting clients.
      - alert: ArkgateBehaviorLayerError
        expr: increase(arkgate_behavior_errors_total[5m]) > 0
        labels:
          severity: critical
        annotations:
          summary: The behavior layer failed or had no place for a client.
```

A full table is not an outage, since no request fails, but a sustained
rate means that new clients are pushing older ones out. Raise
`behavior-cells` on a restart, as the [drill](drills.md#full-behavior-table)
shows. A layer error names its `cause` label: `panic` and `lock` mean a
fault of the layer, `refused` means the table had no place for a key, and
`account` means the `account` pointer of a `login` route matches no string
of 1 to 256 bytes.

What is fixed and cannot be set in the policy:

- The size of the table of clients is `behavior-cells` in the process file, from 1024 to 1048576 with a default of 65536. A value outside is refused at the start. A new policy cannot change it. A cell with its entry takes 232 bytes and its share of the index, so the table is 14.7 MiB by default and 234.5 MiB at the most. It is allocated when a policy with the block becomes active: at the start, or at a reload that adds the block or changes a value that a cell depends on. No request allocates a cell. An ASCII account name that a route lowercases hashes from a fixed stack buffer; a non-ASCII name makes one lower-case copy of at most 256 bytes. A process whose policy has no block has no table.
- A full table never fails a request: the client that was seen longest ago leaves. A client that is seen once can only push out other clients that were seen fewer than 8 times.
- State is dropped after twice the longest window without a request of that client, so after 48 hours at the most, and it does not outlive a restart.
- An address and an account name are only counted as a keyed hash of 16 bytes. The key is drawn at the start of the process and is never written anywhere. No setting keeps or logs one as text.
- Before the answer, a request on a route with the node costs two SHA-256 over the address and the path, and with an `account` node one lookup in the body that the engine parsed and a third SHA-256 over at most 256 bytes. After the answer was written it costs one lock of one of 64 parts of the table. The lock is held for one update of fixed size, without I/O and without an allocation; the compiled signals and stages are read once when the table is built, not on each request.

Known limits of the signals of this stage. Read them before a later
version lets a stage do more than record:

- **An office reads as credential stuffing.** `credential-stuffing` counts failed logins and their accounts and does not look at the successes beside them. Ten or more typing errors by five or more people behind one address within 10 minutes meet its test. Nothing in this stage tells a shared address from one client.
- **A client with a stale password reads as an attack.** A program that retries one wrong password every 20 seconds has ten failures in 5 minutes for as long as it runs. `auth-failure-burst` fires in every part of the window and the `auth` score climbs through every stage.
- **A slow attack is not seen.** Fewer than `min-samples` failures per window, for example one a minute, never fire.
- **A burst counts once.** A signal adds to its scores once per sixth of its window, at the moment its test first holds. Forty failures within seconds add what ten do.
- **A client that changes its address is not seen.** Every count belongs to one IPv4 address or one IPv6 `/64`. An attacker who sends each request from another address or another `/64`, and a botnet with a few requests per member, stay below every test, whatever the sum is. Counting by network is a later stage.
- **Valid sign-ins hide failed ones.** `auth-failure-burst` needs four failures for each success in its window. An attacker with one account of their own who signs in once for every three guesses is not seen by it. `credential-stuffing` does not look at successes and still sees the accounts.
- **A request without a readable account is no attempt.** On a route with an `account` node, a failed login whose body has no such field, or a name above 256 bytes, is not counted as a failure. A value above zero in `arkgate_behavior_errors_total{cause="account"}` shows such requests.
- **Neighbours share a count.** All addresses of one IPv6 `/64` are one client, and so are all clients behind one IPv4 address. All clients of one NAT64 prefix such as `64:ff9b::/96` are one client too, and so are the IPv4-compatible addresses `::a.b.c.d`: only the IPv4-mapped form is read as IPv4. Their failures add up, and one of them can put all of them into a stage.
- **A flood of new addresses keeps new clients from being counted.** A new client stays in a quarter of the table until its eighth request on a route with the node. It is forgotten when that quarter fills with other new addresses between two of those requests. Measured with ten failed logins of one client and new addresses between them: with the default of 65536 cells every client was still seen at 13107 new addresses between two of its requests (a fifth of the table) and none at 16384 (a quarter). With 1024 cells all were seen at 32, 34 of 40 at 64 and none at 204. Take a quarter of `behavior-cells` as the bound, and less for a small table. A client with eight or more requests is not pushed out by new addresses. Watch the rate of `arkgate_behavior_evictions_total{cause="capacity"}`: a rate near a quarter of `behavior-cells` within the time between two requests of the clients that matter says that new clients are being lost.
- **A changed counting block resets every score, and needs twice the memory for a moment.** A change to a window, a signal definition or weight, a score half-life or a stage threshold builds the new table before the old one is dropped: about 29 MiB together by default and about 469 MiB at the largest setting. Whoever may publish a policy can therefore end every stage and empty every count by changing those values. A change of only the mode, the error policies, a reason code or a route node keeps the cells.

What this stage does not have yet, against the plan of [ADR 0051](adr/0051-behavior-analysis.md):

- The default table takes 14.7 MiB and the largest 234.5 MiB, not the 40 MiB and 640 MiB that the record budgets.
- Only a request on a route with a `behavior` node is counted. The record plans every request that has an identity, so a scan of paths that no route has is not seen.
- Nothing is checked before a request is enforced. The stage of a client is written into the record of a request after its answer.
- `on-error "route"` has no effect yet: a failure of the layer is counted and the request goes on.
- The `behavior` field has no `until_s`, no `baseline`, no `more` and no reason per signal, and `evidence` has only `samples`.
- The account is read from the body that the engine parsed. A rate limit with a key from a JSON body still parses that body a second time, as before.
- The end to end playback of recorded fixtures compares only what does not depend on time. The proxy takes the tick of the layer from its monotonic clock and has no way to inject the ticks of a fixture, so the playback of one fixture runs all its requests within one bucket. Timed fixtures still run through the replay driver.

A policy without the block compiles to the same bytes and the same hash as
before.
