# Policy configuration in KDL

Arkgate reads policy in KDL 2.0.0, JSON, or TOML. All three map to the same model, defined in `crates/arkgate-config/src/model.rs`. This page describes the KDL shape. JSON and TOML use the field names of the model directly.

Reading is strict. An unknown node, an unknown property, a repeated property, an unexpected argument, a type annotation, or a value of the wrong type is an error with a line and column. Nothing is silently ignored.

## Where the files are

Arkgate reads a process file, which says where the proxy listens and where
the policy comes from, and a policy. Where they are in each way to run it:

| How you run it | Process file | Policy | To change the policy |
| --- | --- | --- | --- |
| Built from source | `quickstart/arkgate.kdl` | `quickstart/policy.kdl` | Edit the file |
| Compose `dev` | `deploy/compose/dev/arkgate.kdl`, read from that folder. After a change: `docker compose --profile dev restart proxy` | `deploy/compose/dev/policy.kdl`, built into the image and published as version 1 on the first start | Web UI. For the file again: `down -v`, then `up --build` |
| Compose `prod` | `deploy/compose/prod/arkgate.kdl`, or your directory in `ARKGATE_CONFIG` | `policy.kdl` in the same directory | Edit the file |
| Compose `prod` with the admin role | `deploy/compose/managed/arkgate.kdl` and `admin.kdl` | `managed/policy.kdl` is version 1 | Web UI |
| Kubernetes | Made by the [Helm chart](../deploy/helm/arkgate/README.md) from its values | The value `policy` of the chart, or the admin role | A new value and a rolling update, or the web UI |

## Document

```kdl
schema-version 1

cidr-list "edges" "192.0.2.0/24" "2001:db8::/32" // optional shared networks
trust { ... }        // optional, once
route "id" { ... }   // any number, first match wins
flow "id" { ... }    // up to 16, experimental, see Sequence flows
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
- `path` and `path-prefix` name a place and are matched as a lenient upstream reads it: without path parameters (`/a;x` is `/a`), without regard to upper and lower case of ASCII letters, and for `path` without regard to a slash at the end. `path-prefix="/a/"` also takes `/a`. The same holds for `exact` and `prefix` on the path in a rule.
- A request is refused with `400` when upstreams do not agree on where its path leads: a segment such as `..;x`, a backslash (also as `%5C`), a dot segment written as `%2E`, and `..` in a path with `%2F`, or with `//` or a segment of path parameters alone before it.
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
- A refusal never sends a byte of the upstream body. A request that the proxy holds whole, such as a `GET` or a small body, gets a `502` with the fixed body `{"error":"response transformation refused"}`. A request whose body is still arriving gets a `502` without a body, or, when the status and the headers of the upstream are already out, a cut connection and an incomplete answer. The field `transform` of the audit record says which: `applied`, `skipped`, or `refused:` with the cause.
- A request that the proxy holds whole gets the transformed body with its `Content-Length`. Otherwise the answer is sent with chunked encoding. A request for another protocol, such as a WebSocket, takes the second way.
- An answer that the proxy holds whole has 60 seconds to arrive from the upstream, and at most 16 interim answers before it. Past either, the client gets a `502`.
- On a route that also has response rules with `on-incomplete "block"`, a body too large for those rules is blocked as before, transformation or not.
- With response rules on the same route, those decide first, on the body as the upstream sent it. A body over their limit that they pass unseen is still transformed, up to `max-bytes` of this block.
- A rename target is a member name of at most 128 bytes.

### Response cache

Experimental and off by default. A route on a `gateway` or `waf+gateway`
listener can keep answers of its upstream in the memory of the proxy and give
them again. In short:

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

### Response compression

Experimental and off by default. A route can compress the answers of its
upstream for the clients that ask for it. In short:

- The codings are `br`, `zstd` and `gzip`. The client chooses by `Accept-Encoding` with its quality values: the coding with the highest quality that the route offers wins, and among equal qualities the order of `coding` decides. `q=0` refuses a coding and `*` stands for the codings that are not named. No header, or nothing the route offers, is no compression. Nothing else is offered: `deflate` and `compress` are not.
- **Do not turn this on for a route whose answer holds a secret and a part of the request in the same body.** An attacker who can make the answer repeat a guess and who sees only its length can find the secret by trying guesses, one byte at a time (the BREACH attack). The risk is a body that has both a secret such as a CSRF token, a session value or a personal field and text that the request chose, such as a search term or a name in the path. Compressing a static file, a public JSON catalogue or an answer that reflects nothing is not exposed. If you cannot say that a route is safe, do not put the block on it, or list only the media types that are safe in `content-type`.
- Only an answer that passes these checks is compressed: no `Content-Encoding` other than `identity`, a status that has a body, no `206` and no `Content-Range`, no `Cache-Control: no-transform`, a media type of the list, a declared `Content-Length` between `min-bytes` and `max-bytes`. A request for an upgrade, a request of HTTP/1.0 and an event stream (`text/event-stream`) or gRPC answer are never compressed, whatever `content-type` lists.
- An answer that passes these checks gets `Vary: Accept-Encoding` for every client, also one that is not compressed for. The answer to `HEAD` gets the `Vary` and no body.
- A compressed answer has `Content-Encoding`, no `Content-Length` and no `Accept-Ranges`, is sent in chunks, and a strong `ETag` becomes weak. `Content-MD5` and `Digest` are removed. An answer of unknown length is compressed in constant memory, and `max-bytes` cannot limit it.
- **Order.** The compression is the last step before the client. The response rules of CRS, `transform-response`, `cache-response` and `aggregate-response` work on the plain body. The cache stores the plain answer and compresses it for each client at the hit, so it holds one entry whatever the clients ask for. A route with `cache-response` or `transform-response` asks its upstream for no encoding. On a route without them the upstream still gets the `Accept-Encoding` of the client: an answer that it compressed itself passes as it is.
- The proxy never decompresses an answer of the upstream.
- A listener in `waf` mode ignores the block, as it ignores `cors`.
- The metrics are `arkgate_compression_total` by result (`compressed`, `no-coding`, `type`, `small`, `large`, `encoded`, `range`, `no-body`, `no-transform`, `upgrade`, `unframed`, `error`), `arkgate_compression_bytes_total` by `coding` and `direction` (`in` or `out`) and the histogram `arkgate_compression_ratio` of size after divided by size before.
- A sequence flow ticket is in a header or a cookie of the answer, never in its body, and compression does not touch headers. Compression of a body adds no exposure of the ticket. A body that your upstream fills with a value of the request next to the secret is the risk above, flow or not.

```kdl
compress-response {
    coding "br" "gzip"
    level 5
    min-bytes 1024
    max-bytes 16777216
    content-type "application/json" "text/*"
}
```

- Every line is optional, and the block with no line is valid.
- `coding` lists 1 to 3 of `br`, `zstd` and `gzip`, once each. The default is all three in this order.
- `level` is from 1 to 9 and applies to every coding. The default is 5. The compression runs in the worker that handles the answer, and 9 is the highest that is allowed so that a worker cannot be asked for more.
- `min-bytes` is from 20 to 1048576, default 1024. `max-bytes` is from `min-bytes` to 1073741824, default 16777216. Both look at the declared `Content-Length`.
- `content-type` lists up to 16 media types without parameters. A pattern is `text/*` (a whole type) or `*/*+json` (a suffix). The default is `text/*`, `application/json`, `application/javascript`, `application/xml`, `*/*+json` and `*/*+xml`, which covers SVG. The encoder of Pingora compresses only types that start with `text/`, `application/` or `font/`, and `image/svg+xml`. A type outside of these is never compressed, also when you list it.
- Names are compared in lower case.

### Response aggregation

Experimental and off by default. A route on a `gateway` or `waf+gateway`
listener can ask 2 to 8 backends at once for one client `GET` and answer
with one JSON object that holds each answer under its own key. In short:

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
| `address in-list="<name>"` | The client address is in an [address list](#address-lists) |
| `bot "<signal>"` | A [bot signal](#bot-signals) of the request head |
| `ssrf-target` | One of `query="name"`, `json="/pointer"` or `form="field"`: the value names an [internal place](#ssrf-targets) |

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
| Signed-in user | `key "jwt-subject"` |

`scope` is `"local"` or `"global"`. `on-store-error` is `"local"` or `"local-full"`. `burst` defaults to 0.

### Rate limit for some requests of a route

Experimental. A rate limit can have a `when` block with the same conditions as a [rule](#conditions). Then only the requests that match are counted and can be refused, and every other request of the route passes the limit untouched. Without `when` the limit counts every request of the route, as before, and a policy without it keeps its hash.

```kdl
rate-limit "sign-in" {
    when {
        method "POST"
        path prefix="/login"
    }
    key "client-ip"
    limit 5 per="1m"
    scope "local"
    on-store-error "local"
    action "block" status=429 reason="RL_SIGN_IN"
}
```

- A condition on a JSON value needs the `body` block of the route, like in a rule. A request whose body was not read sees no value there.
- The condition is tested after the rules of the route and the CRS rules, with the request as they saw it. A request that a rule already stopped is not counted.
- An exception does not apply to a rate limit. Write the exemption into the `when` with `not`.

### Rate limit for each signed-in user

Experimental. `key "jwt-subject"` counts by the issuer and the `sub` of the token that the route verified with its [`jwt` setting](#route-jwt-authentication), so one user has one count from every address. The counter holds a SHA-256 of the two, not the values.

A request without a verified subject is counted by its client address instead: a route without `jwt`, or a token without a `sub`. So leaving the token out never opens a way past the limit, and on a route without `jwt` the key behaves like `client-ip`.

## Rule packs

Experimental. A build of Arkgate carries rule packs: files of rules about one subject, with the requests that prove what each rule matches. They are the files of the folder [`rules`](../rules/README.md) of the project, `rules/default` for almost every site and `rules/community` for one product or one kind of site. A policy runs them with a `packs` block.

```kdl
packs {
    use "default"
    use "wordpress" mode="shadow"
    off "probes.backup-file" "scanners.no-user-agent"
}
```

- `use "default"` and `use "community"` run every pack of that folder. `use "<name>"` runs one pack. A pack is named once, also through its folder, and the packs run in the order of the block.
- `mode="shadow"` on a `use` makes every rule of that pack record only. Without it each rule runs in the mode that its pack wrote. `mode="enforce"` is refused: to make a rule act that its pack wrote to record, copy it into the policy as a rule of its own.
- `off` names rules that the policy leaves out, each as `<pack>.<rule>`. A name that is no rule of a pack in use is an error.
- A policy has at most one `packs` block. Without it no rule of a pack runs, and the policy compiles as it always did.

A rule of a pack is a rule of the policy with the name `<pack>.<rule>`. It runs after the rules that the policy wrote at the top level and before the rules of a route, and the first rule that acts answers the request. The audit record, the metrics and the Events page show it by that name and by its reason code, and an exception names it like any rule:

```kdl
exception "scanner-of-the-team" expires="2027-06-30" owner="infosec" {
    rule "scanners.tool-user-agent"
    when { ip "203.0.113.0/28" }
}
```

A rule of a pack only refuses or records. It looks at the head of a request: method, host, path, query, headers, country, network number and the bot signals. It does not look into a body, it has no `address in-list` condition and it never diverts.

The packs of this version:

| Pack | Folder | Rules | What its rules match |
| --- | --- | --- | --- |
| `probes` | default | 7 | Environment files, folders of a version control system, credential files, shell history, backup files (records), the status pages of httpd, debug pages of frameworks. |
| `scanners` | default | 4 | The name of an attack tool in the `User-Agent`, a header that only a scanner sends, the name of a public callback service in a header, a missing `User-Agent` (records). |
| `protocol` | default | 4 | `TRACE`, `TRACK` and `DEBUG`, `X-Original-URL` and `X-Rewrite-URL`, a header that overrides the method (records), the metadata service of a cloud as the host. |
| `exploits` | default | 10 | The first request of exploits that are sent to every address: Log4Shell, Shellshock, the class loader of Spring, the `Content-Type` of Struts, an expression in the path, the eval helper of PHPUnit, the function call of ThinkPHP, Ignition, the upload handler of Telerik, management paths of three network appliances. |
| `ai-agents` | default | 3 | Training crawlers, assistants that fetch a page for one person, the default names of automation libraries and of browsers without a window. All three record. |
| `wordpress` | community | 6 | The installer, the debug log, copies of `wp-config.php`, the lists of the users, PHP among the uploads, `xmlrpc.php` (records). |

The pack `exploits` is no patch: it knows the request that a public exploit starts with and no variation of it. A name in a `User-Agent` is the word of the client, so the rules that rest on one stop the careless.

The command line prints what a build has:

```sh
arkgate pack list                        # folder, name, version, rules, title
arkgate pack list --json                 # every pack with every rule
arkgate pack show probes                 # each rule with what it matches
arkgate pack show probes --format toml   # the pack as a file, to copy rules from
```

### Write a pack

A pack is KDL, JSON or TOML, by the extension of its file. Its `license`
is `LicenseRef-Arkgate-1.0`, the license of the build, or `Apache-2.0` for a
pack that its author shares under that. In KDL:

```kdl
pack "my-shop" version="1.0.0" {
    title "One line for a list"
    description "What the pack is for and what it can get wrong."
    author "A name"
    license "Apache-2.0"
}

rule "old-export" {
    about "The export in the format that only the old client asked for."
    tags "legacy"
    when {
        path exact="/admin/export"
        query "format" exact="legacy"
    }
    action "block" status=403 reason="MY_SHOP_OLD_EXPORT"
}

test "the old export" {
    request method="GET" path="/admin/export?format=legacy"
    expect "block" reason="MY_SHOP_OLD_EXPORT"
}

test "the export in the current format is left alone" {
    request method="GET" path="/admin/export?format=csv"
    expect "allow"
}
```

- The name of the pack is the name of its file: 2 to 32 characters of `a-z`, `0-9` and `-`, starting with a letter, and not `default` or `community`. The version is `MAJOR.MINOR.PATCH`.
- A pack has 1 to 64 rules and at most 256 tests. A rule has a name of 2 to 48 such characters, an `about` line of at most 300 characters, at most 6 `tags`, a `when`, and an `action` that is `"block"` or `"respond"`. Each rule has a reason code that no other rule of the pack has.
- `mode="shadow"` on a rule makes it record wherever the pack runs. Use it for a rule that would also match the ordinary traffic of some sites.
- Every rule has a test that expects its reason code, and the pack has at least one test that expects `"allow"`. The tests run with every rule acting, also the ones with `mode="shadow"`.
- A pack file has no node, argument or block behind `/-`: what the file shows is what the pack is.

`arkgate pack check <file>...` prints everything that is wrong with a file and exits with 1, or `ok` and 0. A pack reaches a proxy with a build: put the file into `rules/community/` and build, or send it as a pull request, see [`rules/community/README.md`](../rules/community/README.md). [`rules/template.kdl`](../rules/template.kdl) is a pack to start from.

## Traps

Experimental. A trap is a place, a name or a value that no client of the application uses. A person who uses the site never touches one, because nothing of the site leads there. A scanner, a tool that guesses, or an agent that reads everything it can reach does. The `traps` block names them, and each kind becomes a rule of the policy.

```kdl
traps mode="shadow" status=404 {
    path "/backup.zip" "/db.sql" "/old-admin"
    prefix "/internal-debug/"
    parameter "debug" "is_admin"
    header "X-Debug-Token"
    cookie "admin_session"
    credential "decoy-key-7Qz4Xn1TrapW9c2Lk"
    decoy "/.env.production" body="APP_ENV=production\nAPI_KEY=decoy-key-7Qz4Xn1TrapW9c2Lk\n"
    decoy "/api/keys.json" status=200 content-type="application/json" body="{\"key\":\"decoy-key-7Qz4Xn1TrapW9c2Lk\"}"
    lure "header" name="X-Debug-Endpoint" path="/debug/session/"
    lure "html" path="/staff/export/"
    lure "robots" path="/staff-archive/"
}
```

| Node | Rule | Reason | What it catches | At most |
| --- | --- | --- | --- | --- |
| `credential` | `trap.credential` | `TRAP_CREDENTIAL` | A canary: a value that exists only where you planted it. It is found anywhere in a request | 64 |
| `lure` | `trap.lure` | `TRAP_LURE` | A path that the proxy plants itself, and everything under it. See [Lures](#lures) | 8 |
| `decoy` | `trap.decoy-1`, `trap.decoy-2`, ... | `TRAP_DECOY` | A path that answers with a file that you wrote. The request gets that file | 16 |
| `path` | `trap.path` | `TRAP_PATH` | A path | 256 |
| `prefix` | `trap.path` | `TRAP_PATH` | A path and everything under it | 64 |
| `parameter` | `trap.parameter` | `TRAP_PARAMETER` | A query parameter with this name, with any value, on any path | 64 |
| `header` | `trap.header` | `TRAP_HEADER` | A request header with this name | 32 |
| `cookie` | `trap.cookie` | `TRAP_COOKIE` | A cookie with this name | 32 |

- **`mode`** is `"enforce"` (default) or `"shadow"` for the whole block. In `shadow` a trap records its reason and the request goes on, and a decoy gives nothing of its own. Start in `shadow` and read the Events page for a week: a trap that a real client touches is no trap.
- **`status`** is what a trap answers when it refuses, 400 to 599, default 404. A missing page is the answer that tells a prober least. An [`answers` block](#one-face-for-refusals) may change it again.
- **The rules of the block run first**, before the rules that the policy wrote and before the rules of a pack, in the order of the table. So a canary is found also in a request that another rule would have refused, and a decoy answers before a pack refuses its path.
- **A trap is a rule.** The audit record, the metrics and the Events page show it by the name and the reason of the table. An [exception](#exception) names it, and a [test](#test) of the policy expects it. No other rule may have a reason that starts with `TRAP_`, and no pack may be named `trap`.
- **A node may be written on several lines.** `path "/a"` and `path "/b"` are the same as `path "/a" "/b"`.
- **A policy has at most one `traps` block**, and the block names at least one trap.

A `path`, a `prefix` and the path of a `decoy` are compared as a route compares a place: after the request was decoded and normalized, without a slash at the end, without path parameters, and without a difference between upper and lower case in ASCII. So `/backup.zip` also takes `/BACKUP.zip/` and `/backup.zip;x`. Write a path as it reads after decoding: it starts with `/`, is at most 512 characters of printable ASCII, and has no `?`, `#`, `%`, `;`, `\`, no empty segment and no `.` or `..` segment. A `prefix` that ends with `/` takes the place itself too.

The compiler refuses a trap that would catch real clients:

- a `path` or a `decoy` on the place of a route with `path`, and a `prefix` that holds the place or the prefix of a route
- a `header` that browsers, clients or the proxy send: `Accept`, `Authorization`, `Cookie`, `User-Agent`, `Referer` and the like, every `Sec-` header, and the headers that carry the client address or the trace ID
- a place that is named twice

The name of a `parameter` is 1 to 64 characters of letters, digits, `_`, `.`, `-`, `[` and `]`, and it is compared as it is written, after decoding. The name of a `header` is compared without a difference between upper and lower case. The name of a `cookie` is 1 to 64 characters of letters, digits, `_`, `.` and `-`, and it is compared as it is written: `admin_session` does not take `not_admin_session`.

### Canary credentials and decoys

A canary is a value that no client was ever given. It is 16 to 128 characters of letters, digits, `.`, `_`, `~` and `-`, with at least 6 different characters, so that it cannot be a part of an ordinary request. Make it look like a key of the kind that your application uses, and make it random. Then leave it where only somebody who searches finds it: in a `decoy` of this block, in a comment of a page, in a file of a repository that is public.

A request that carries the canary says where its sender has been. The proxy looks for it in

- the path, before and after decoding
- the query, before and after decoding, in names and in values
- the value of every header, so also in a cookie and in a `Bearer` token
- the credentials of `Basic` authentication in `Authorization` and `Proxy-Authorization`, after decoding
- the body, on a route with a [`body` block](#route), up to the size that the route inspects

All canaries of a policy are searched in one pass. The canary is found from any address, also days later, which is what makes it stronger than a trap on a path: the client that read the decoy and the client that tries the key may be two.

A `decoy` answers with its `body`, 1 to 4096 bytes, its `status` (200 to 599, default 200) and its `content-type` (default `text/plain`). The decision of the audit record is `respond`. Nothing of the application is asked. A decoy is a lie that you tell on purpose: put nothing in it that is true.

### Lures

A lure is a path that the proxy plants where a person does not look. Nothing else names the path, so a request for it comes from a reader that follows what it finds: a crawler that reads `robots.txt` as a map, a scanner, an agent that reads raw answers.

| Kind | Where it is planted | What is planted |
| --- | --- | --- |
| `"header"` | In the header `name` of every answer of an upstream and of every refusal of the proxy | The path and a word, such as `/debug/session/5f1c0a9e3b7d2c41` |
| `"html"` | Behind the body of a page: a 200 answer to a `GET` with the media type `text/html` | A comment `<!-- internal diagnostics: /staff/export/5f1c0a9e3b7d2c41 -->`. `text` sets the words before the path |
| `"robots"` | Behind the body of `/robots.txt`, when the upstream answers it with 200 and `text/plain` | A group `User-agent: *` with `Disallow: /staff-archive/` |

- **The path** of a lure is 4 to 128 characters of letters, digits, `/`, `_`, `.` and `-`, and ends with `/`. Everything under it is the trap `trap.lure`, in the mode of the block. No route may be under it.
- **The word** behind the path is 16 hexadecimal characters that the proxy makes from the client address and the day, under a key. A client gets the same word for a day, and another client gets another. A request with the word of another client has the reason `TRAP_LURE_SHARED` next to `TRAP_LURE`: the two clients share what they find, as the workers of one tool do, or one client changed its address. The word is accepted for the day it was made and the day after.
- **The key** is drawn at random when the process starts. With a [`behavior-key`](#several-proxies) in the process file every proxy derives the same key from it, so a word that one proxy planted is read by all of them.
- **A page is what the upstream calls a page.** An application that sends something else as `text/html`, such as JSON, gets the comment behind that too, and its client may not read it any more. Do not use an `html` lure in front of such an application.
- **A page that gets a comment** is sent without `Content-Length`, in chunks, and without `ETag`, `Content-MD5`, `Digest` and `Accept-Ranges`: they named the bytes of the upstream. A browser then cannot ask whether the page changed, so it loads the page again in full. Weigh that before you add an `html` lure to a site with large pages.
- **What gets no body lure:** an answer that is compressed or encoded, a part of a body (`Content-Range`), an answer to `HEAD` or to a client of HTTP/1.0, an answer of the [response cache](#response-cache), of an [aggregate](#response-aggregation), of a route that holds the answer for a [transformation](#response-transformation), and an answer of a honeypot. A lure in a header is not written to an answer that the proxy builds from a held body either.
- **The words of an `html` lure** are at most 200 characters of printable ASCII without `<`, `>` and `--`. The default is `internal diagnostics:`.
- **A lure is planted in either mode.** It costs a real client nothing, and in `shadow` it shows who would be caught.

A lure does not stop an agent that reads only what a browser shows. It catches the reader that takes everything in an answer for a hint, and it tells you that two addresses belong to one tool.

### Traps, scores and metrics

Three inputs of [combined scoring](#combined-scoring) rest on the block: `trap` for a path, parameter, header, cookie or decoy, `lure` for a lure, and `canary` for a credential. They count in either mode of the block. A request with a canary or a lure does not count as `trap` too, and a trap that refused a request does not count as `rule-block`. A canary is the signal with the fewest innocent causes. Read the limits below before a single input reaches a stage alone:

```kdl
scoring {
    mode "enforce"
    input "trap" weight=40
    input "lure" weight=60
    input "canary" weight=100
    stage enter=100 leave=40 {
        action "block" reason="SCORE_HUNTING" status=429 hold="30m"
    }
}
```

| Metric | Labels | Meaning |
| --- | --- | --- |
| `arkgate_traps_total` | `trap`, `mode` | Requests that a trap caught. `trap` is `path`, `parameter`, `header`, `cookie`, `credential`, `decoy`, `lure` or `lure-shared`, and `mode` is `enforce` or `shadow` |

Limits to read before `enforce`:

- **A trap is a guess about your own application.** A path that an old client, a monitoring check or a partner still asks for is no trap. Run in `shadow` first.
- **A trap on a path stops nobody who knows the site.** It catches who guesses. The protection of the real paths is the rest of the policy.
- **A canary that leaks to a real client catches that client.** Never put one where the application or its users read.
- **Somebody else can send a visitor into a trap.** A page of another site can make a browser ask for a trap path, and a link can carry a canary that its author read in a decoy. The request is refused, which costs the visitor nothing, but it counts for the score of that visitor. The proxy cannot tell such a browser from a tool. So give one trap less weight than a stage needs, and give a stage that trap inputs can reach a `hold` that a person can wait for.
- **A body is searched only on a route that holds it.** A canary in a body of another route, in a body that is larger than the route inspects, or in a compressed body that the route does not open, is not found. A canary that is encoded in another way than percent-encoding or the base64 of `Basic` is not found.
- **A WebSocket message and a gRPC message are not searched.**
- **An address behind which many people sit** is one client to the scores, as everywhere.

[examples/traps.kdl](../examples/traps.kdl) is a whole policy with the block, a face for refusals and a score, with tests.

## One face for refusals

Experimental. Without this block each refusal of the proxy has the status of what refused it: 403 from a rule, 429 from a limit, 404 for no route, 401 for a token, 400 for a broken request. It has an empty body and it is sent at once. A client that probes reads three things from that: which layer answered, what it tripped, and that it was the proxy and not the application, because the refusal came faster than any page. The `answers` block gives every refusal one face.

```kdl
answers {
    status 404
    keep 401 429
    body "{\"error\":\"not found\"}" content-type="application/json"
    header "Cache-Control" "no-store"
    delay "40ms" jitter="60ms"
}
```

| Node | Meaning |
| --- | --- |
| `status` | The status of every refusal, 400 to 599. Without it each refusal keeps its own |
| `keep` | Up to 16 statuses that stay as they are, for clients that must tell them apart: `401` so that a client signs in again, `429` so that it waits. Needs `status` |
| `body` | The body of every refusal that has none, 1 to 4096 bytes, with a `content-type`. Write what the application writes for the same status |
| `header` | A header of every refusal, up to 8. Not one that the proxy writes itself, such as `Content-Length`, `Retry-After` or the trace ID |
| `delay` | How long a refusal is held before it is sent, at most 2 seconds. `jitter` adds a random time from 0 to its value, at most 2 seconds, drawn for each refusal. A `delay` of `0ms` with a `jitter` holds a refusal for the random time alone |

- **What has the face:** a refusal by a rule, a trap, a pack, a rate limit, the CRS, a body check, a token check, the HTTP check, combined scoring, a sequence flow, and the answer for no route.
- **What keeps its own answer:** an answer that a rule or a decoy wrote with `respond`, the refusal of a gRPC call, which is the status that a gRPC client reads, a refusal for overload of the inspection or of a pool, the answer of a CORS preflight, a refusal of a response by the response rules, and an error on the way to the application, such as 502 or 504.
- **`Retry-After`** of a rate limit is sent only when the status of the refusal was not changed. A 404 that says when to try again would say that it is no 404.
- **A held refusal holds a connection.** At most 1024 refusals are held at one time in a process. One more is sent at once, so a flood of refused requests cannot fill the proxy with sleeping answers. `delay` therefore slows a client that sends one request after another, and it does not slow a flood.
- **The audit record** has the status that was sent in `status`, and `held_ms` with the milliseconds that the answer was held, `0` when the limit was reached. The reason codes are not changed: the Events page still says what refused the request.
- **A policy has at most one `answers` block**, and the block sets at least one thing.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `arkgate_answers_held_total` | `result` | Refusals of a policy with a `delay`: `held`, or `at-once` when the limit was reached |

What the block does not hide:

- **The trace ID header** is on every answer that passes the proxy, a forwarded one too. It says that a proxy is there and does not tell a refusal from an answer of the application.
- **The time of an answer** of the application is not the time of a held refusal. `delay` and `jitter` take away the sharp difference, and somebody who measures many requests may still see two shapes. Set them near the time of a real answer of your application.
- **A body or a header that the application sends on a real 404** and the face does not, and the other way around. Compare the two with `curl -i` before you trust the face.
- **A refusal of a call or of an upgrade** has the form of its protocol.

## Signed agents

Experimental. A crawler or an
assistant that wants to be known signs its requests. The policy lists the
agents that it knows with their public keys, and the proxy checks the
signature of each request. Nothing else says who a request is from: a
`User-Agent` is a text that anybody writes, and the addresses of a crawler
are a list that somebody has to keep.

```kdl
agents {
    scheme "https"               // the default, or "http"
    skew "1m"                    // 1s to 5m
    max-age "24h"                // 1m to 168h
    forward "x-verified-agent"   // optional
    impostor "block" status=403  // or "detect", the default

    agent "search-crawler" {
        key "FiGuZculPcEysCdurf-VjfzwhgV0_p5-dA25R50V51c"
        user-agent "ExampleSearchBot/"
        scored #false
    }
    agent "bulk-reader" {
        key "zI93vWnvtmCEDSbvuQX1iOgzs5dycYhGgEsHCqEThPA"
        action "block" status=403
    }
}
```

| Node | Meaning |
| --- | --- |
| `agent "<name>"` | An agent, up to 64 and at least one. The name has 1 to 32 small letters, digits and `-`, and starts with a letter or a digit. It is a label of a metric and a word in a record |
| `key` | An Ed25519 public key of the agent, as the `x` of its JWK: 43 characters of base64url without padding. Up to 8, for the time in which an agent changes its key. A key belongs to one agent |
| `user-agent` | A word of 4 to 64 characters that only this agent has in its `User-Agent`, in any case. Up to 8. No word is a part of a word of the block |
| `action "block" status=403` | Refuses every request of the agent, with the reason `AGENT_REFUSED`. For an agent that signs and that the site does not serve |
| `scored #false` | Keeps the [combined score](#combined-scoring) away from the verified requests of the agent: they are not counted, and no stage holds, slows, asks or refuses them. Rules, rate limits, the CRS, traps and flows apply as to any request |
| `impostor` | What a request gets whose `User-Agent` has a word of an agent and that has no good signature of that agent. `detect` records it. `block` refuses it with the reason `AGENT_IMPOSTOR` and a status from 400 to 599, 403 without one |
| `forward` | A request header in which the upstream gets the name of a verified agent. The proxy takes that header out of every other request, on every listener, and with it a header whose name has a `_` where this one has a `-`, which some application servers read as the same header. The name starts with `x-`, has at most 64 characters, and is none that proxies write, such as `x-forwarded-for` |
| `scheme` | The scheme of the address that agents ask for. A signature can cover it, and the proxy may stand behind something that ends TLS, so the listener does not say |
| `skew` | How far the clock of an agent may be off, in whole seconds |
| `max-age` | The longest time between the start and the end of a signature, in whole seconds |

### What an agent sends

A signature is an HTTP message signature, RFC 9421, with the tag
`web-bot-auth`, the form that the IETF drafts on the authentication of web
bots describe. This one is made with the test key of RFC 9421, for the
host `shop.example`:

```http
Signature-Agent: "https://crawler.example"
Signature-Input: sig1=("@authority" "signature-agent");created=1798761600;expires=1798765200;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";tag="web-bot-auth"
Signature: sig1=:Xy1psqkSTbzQqXPLbZHLVPx1OVrI1Zers5+6kGzl7t49xvvhGNLhvLs11Bsz5VOKBXEee9oeqpPEKdDz6bogBg==:
```

The proxy takes a signature as that of an agent when all of this holds:

- Its tag is `web-bot-auth`, and its `keyid` is the thumbprint, RFC 7638,
  of a key of the block. An `alg`, when there is one, is `ed25519`.
- It has `created` and `expires`. `created` is at most `skew` ahead of the
  clock of the proxy, `expires` at most `skew` behind it, and the two are
  more than nothing and at most `max-age` apart.
- It covers `@authority` or `@target-uri`. Without the host a signature
  that was made for one site would be good for every other.
- Every component that it covers is one that the proxy reads:
  `@authority`, `@method`, `@path`, `@query`, `@scheme`, `@target-uri`,
  `@request-target`, a request header by its name, and one member of
  `Signature-Agent` as `"signature-agent";key="<member>"`.
- The Ed25519 signature is that of the text that RFC 9421 builds from
  those components.

`Signature-Input` is read only in the one way in which a sender writes it:
one space between the components and nothing around a `;`. The signature
covers that text as it stands, so the proxy never writes it anew. At most
1024 bytes of each of the three headers, 4 signatures of a request and 8
components of a signature are read. A request gets one check of a
signature that fails, and no second.

### What a request can be

| Verdict | When | What happens |
| --- | --- | --- |
| `verified` | A good signature of a listed key | It goes on as the agent. With `forward` the upstream is told. With `scored #false` the combined score leaves it alone |
| `refused` | The same, for an agent with `action "block"` | Refused with `AGENT_REFUSED` |
| `impostor` | Its `User-Agent` has a word of an agent, and it has no good signature of an agent | Recorded, or refused with `AGENT_IMPOSTOR`. The input `false-agent` |
| `invalid` | It names a listed key, and the signature is not good | Recorded, and it goes on as any request. The input `false-agent` |
| `unknown` | A signature with the tag, of a key that the policy does not list, or one that cannot be read | Recorded with its key, and it goes on as any request. Nothing is held against it |

A request that says nothing of the kind has no verdict. A good signature
of one agent under the name of another is the agent that signed. The
record names every key that asked to be known, so the page Events shows
which agents come that the policy does not list yet.

The input `false-agent` of the [combined score](#combined-scoring) counts
an `impostor` and an `invalid` request, whether it was refused or not. A
client that lies about who it is climbs the ladder under any name that it
takes next.

### The record and the metric

The audit record has the field `agent`, at most 300 bytes:

```json
{"agent": {"verdict": "verified", "name": "search-crawler",
  "keyid": "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U", "from": "https://crawler.example"}}
```

`why` says why a signature was not taken: `unsigned`, `signature`,
`expired`, `early`, `lifetime`, `times`, `components`, `algorithm`, `key`
or `malformed`. `keyid` is there when it has the form of a thumbprint.
`from` is the first address of `Signature-Agent` when it is a plain
`https` address of at most 128 characters. The request wrote it, and
nothing vouches for it.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `arkgate_agents_total` | `verdict`, `agent` | Requests that said they were from an agent, by what the proxy made of it and by the name of the agent in the policy, which is empty for `unknown` |

The analytics filter and group by `agent` and `agent_verdict`.

### What it does not do

- **A signature is good until it ends, for any number of requests.** An
  agent signs once and sends the headers many times, so the proxy keeps
  no list of signatures that it saw. Whoever reads the headers of an
  agent can send them again to the same host until `expires`. That needs
  a place behind the TLS of the agent, such as a log that keeps request
  headers. A short `max-age` bounds it.
- **A signature covers what the agent chose.** Most cover the host and no
  more. A verified request says who sent it, not which path or body the
  agent meant. The TLS of the agent protects those on the way.
- **The keys are in the policy.** The proxy fetches no key directory, so
  it asks nobody on the path of a request, and a key that an agent
  replaces is a change of the policy. List the old and the new key for
  the time of the change.
- **Ed25519 only.** A signature of an RSA key names a key that cannot be
  listed, and is `unknown`.
- **`scored #false` is trust in whoever holds the key.** An agent that
  attacks with a good signature is not held by a stage. Rules, the CRS,
  rate limits, traps and flows still refuse what they refuse.
- **An impostor is what names a listed word.** A program that takes the
  name of an agent that the policy does not list is nothing here.
- **A key whose private half is public is no key.** The compiler warns of
  the test keys of RFC 8037 and RFC 9421, which the `dev` profile lists so
  that the test kit can sign. Never list one of them anywhere else.
- **A `gateway` listener checks no signature.** It takes the `forward`
  header out of every request all the same.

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
is closed too.

An upgrade request, such as a WebSocket handshake, is inspected as a request
and then passed through. The messages after an upgrade are not inspected,
unless the route has a `ws-message` block, see
[WebSocket message inspection](#websocket-message-inspection).
An upstream on the same host that answers `101 Switching Protocols` at once
used to lose the connection right after the 101 on Linux. Arkgate builds with
a changed copy of one Pingora crate that ends this.

`max-connections` counts connections, also with HTTP/2. One connection carries
up to `http2-max-streams` requests at the same time, so plan with the product
of the two. Only `https` is accepted as `:scheme`. A stream that is refused on
the wire before Arkgate sees it, such as one with a control byte in `:path`,
is reset without an audit record.

Host without `:authority` is accepted. Both missing or different values are
rejected, and strict validation, routing and audit use the same host value.
Missing, duplicate and misordered pseudo headers are rejected on the wire.
Connection-specific fields are rejected, while `te: trailers` is accepted.

## Syslog destinations

The process file of the admin server can declare up to four `syslog`
destinations. The web UI shows each one and can send a test, but cannot make,
change or remove it, so an account cannot point the admin server at an
address. The line has named fields only:

```kdl
syslog name="siem" address="siem.example.com:6514" transport="tls" facility="local0" app="arkgate" form="json"
```

| Field | Meaning |
| --- | --- |
| `name` | Required. 1 to 64 characters, unique |
| `address` | Required. `host:port` |
| `transport` | `tls` (the default), `tcp` or `udp` |
| `ca` | A file with the certificate authority that signs the receiver, for `tls` |
| `facility` | A facility such as `local0`. The default is `local0` |
| `app` | The application name in the line. The default is `arkgate` |
| `form` | `json` (RFC 5424 with a structured data element), `cef` (Common Event Format) or `leef` (Log Event Extended Format 2.0 with `^` between its fields, for QRadar) |
| `events` | The kinds of events that it gets, such as `"change,alert"` |

There is no field that turns the check of the certificate off, and an
unknown field is refused. Every value is cleaned before it is written: no
control character, no line break, and the escapes that structured data and
CEF ask for. LEEF has no escape, so a `|` in a header field is written as `_`
and a `^` in a value as a space. TCP and TLS use octet counting. A UDP datagram is cut to 1200
bytes and the cut is marked.

## WebSocket message inspection

Experimental and off unless a route has a `ws-message` block. The proxy then reads the frames
that the client sends after the 101. Text and binary messages go to the SQL
injection and XSS detectors of the engine, and a message is sent to the upstream
only when it is whole and clean. What the upstream sends is not inspected.

```kdl
route "socket" {
    match path="/ws"
    upstream "app"
    on-engine-error "fail-closed"
    ws-message {
        mode "enforce"
        max-frame-bytes 65536
        max-message-bytes 262144
        max-fragments 128
        deadline "10s"
        rate 100
        on-uninspectable "block"
    }
}
```

| Setting | Default | Range | Meaning |
| --- | --- | --- | --- |
| `mode` | `enforce` | `enforce`, `shadow` | `enforce` ends the connection on a match, `shadow` records it and goes on |
| `max-frame-bytes` | 65536 | 1 to 65536 | Largest payload of one frame |
| `max-message-bytes` | 262144 | 1 to 1048576 | Largest message of all its fragments |
| `max-fragments` | 128 | 1 to 128 | Frames of one message |
| `deadline` | `10s` | `10ms` to `10s` | From the first byte of a frame or message to its end |
| `rate` | 100 | 1 to 100 | Messages and control frames per second on one connection |
| `on-uninspectable` | `block` | `block`, `pass` | What a message does that is malformed, too large, too slow or too many |

- A match in `enforce`, and a message that cannot be inspected on a route with
  `block`, ends the connection: the client gets the close frame 1008 and no
  byte of the message reaches the upstream. The audit record of the request has
  the reason `WS_SQLI`, `WS_XSS`, `WS_MALFORMED`, `WS_OVER_LIMIT`, `WS_RATE`,
  `WS_DEADLINE` or `WS_BUDGET`, and no byte of the message.
- With `pass`, and in `shadow` mode, a message that cannot be inspected stops
  the inspection for the rest of the connection. The reason `WS_UNINSPECTED` is
  in `shadow_reasons`.
- The extensions of the client are not sent to the upstream, so no
  compression is negotiated, and a 101 that names an extension is refused.
- Memory is bounded for each connection (twice the message limit plus three
  frames plus 64 KiB), for each client address (32 MiB) and for the process
  (256 MiB). A connection that does not fit is closed with `WS_BUDGET`. The
  address that counts is the client that the request resolved: behind an
  ingress that the process file trusts it is the user, so users do not share the
  budget of the load balancer. **Clients that share one resolved address** (a
  NAT, an ingress that is not trusted for the client address) share the 32 MiB:
  with the default 256 KiB a connection holds up to about 768 KiB, so about 40
  connections with an open message fit under one address, and the next one is
  closed. An IPv6 client counts by its /64. The per-client cap **slows down an
  attacker and does not stop one who has many addresses**: an IPv6 /48 is 65,536
  networks of /64, and they can still reach the 256 MiB of the process.
- A message that has a backslash is also scanned for what its reader will see,
  without a JSON parse, so a flaw in the JSON (a lone surrogate, trailing data,
  two values, a BOM, a control character, a trailing comma, a repeated key, deep
  nesting) does not hide an attack. What is read: strict JSON escapes (`\u0027`
  is a quote, `\u003c` is `<`, a lone surrogate is U+FFFD, an unknown escape
  keeps its character) and the forms that lenient readers (JSON5, JSONC, YAML
  in double quotes) add: the hex escape `\x27`, a line continuation (a
  backslash before LF, CR, CRLF, U+2028 or U+2029, which is nothing), strings in
  single quotes, and comments (`//` and `/* */`) outside strings. Not read:
  forms that only script-style readers take, such as `\u{27}` or an octal
  escape. Three passes read the string runs (double quotes only, single quotes
  only, and one that reads the message as a lenient reader does, where either
  quote opens a run that only the same quote closes and comments are skipped),
  so an apostrophe in a comment or in the other kind of string cannot turn the
  others around; each pass can only add a detection. Then the whole message
  with every escape decoded, and decoded again up to two more times for JSON
  that is carried as a string inside JSON. JSON nested deeper than that is not
  read. A fixed number of passes, at most ten (three for the string runs, then
  the decodes and the scans after them), over a message that
  `max-message-bytes` bounds.
- **`on-uninspectable "pass"` and `shadow` end the inspection of the
  connection.** The first message that cannot be inspected (too large, too
  slow, malformed, over the budget) goes on, and so does every later message
  of that connection, unseen. This is the choice that the setting names, and
  the metric result `uninspected_pass` counts the connections where it
  happened. Use `block` when a message that is not seen is worse than a closed
  connection. What `pass` lets through is a message that is too large, too slow,
  malformed, or with more fragments than the limit: this includes more control
  frames than `rate` inside one fragmented message, which is the fragment limit
  and not the rate limit, and a connection over its memory
  budget in shadow mode. It does **not** let through a message over the rate:
  the rate is a limit. In `enforce` the connection is closed (1008) past the
  rate, whatever `on-uninspectable` says, and in `shadow` the excess is
  recorded and the limit goes on counting. When the proxy cannot keep the bytes
  of the stream (no memory) the connection is closed with 1011 on every route.
- The metric `arkgate_ws_messages_total{result}` counts `inspected`,
  `shadow_matched`, `blocked`, `malformed`, `over_limit`, `rate_limited` and
  `close_after_error`, `client_budget` (a connection refused because its
  client address held its whole share) and `uninspected_pass`.
- Known limitation: an upgraded connection can end right after the 101, a race that
  [the carried change of Pingora](../vendor/pingora-proxy/ARKGATE.md) describes, and it ends the
  connection of an inspected route as well.
- A route with `ws-message` cannot be a step of a sequence flow, and a request
  over HTTP/2 is no upgrade.

## TLS to an upstream

Experimental and off by default: an `upstream` without a `tls` block is
reached in plain HTTP/1.1 as before. With the block the proxy speaks TLS to
it and verifies its certificate.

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
- TLS 1.2 or 1.3 with HTTP/1.1, or with HTTP/2 when the block has `http2`, see
  [HTTP/2 to an upstream](#http2-to-an-upstream). A client certificate for an
  upstream is not offered.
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

## HTTP/2 to an upstream

Experimental and off by default: an upstream is reached over HTTP/1.1 as
before.

```kdl
upstream name="grpc-app" address="10.20.0.7:8443" {
    tls {
        server-name "grpc.internal"
        ca "upstream-ca.pem"
        http2 #true
    }
}
upstream name="local-grpc" address="127.0.0.1:50051" h2c=#true
```

- `http2 #true` in a `tls` block of an upstream or a pool offers `h2` and
  `http/1.1` by ALPN. The server chooses. The verification of the certificate
  and name is the same as without it. JSON and TOML use `http2: true` in the
  object `tls`.
- `h2c=#true` on an upstream with no `tls` speaks cleartext HTTP/2 and needs the
  upstream to speak it. It is refused on an upstream with `tls` or `honeypot`,
  and on an address that is neither loopback nor in an `upstream_network`. A pool
  has no `h2c`.
- A honeypot never speaks HTTP/2, and an upstream of a snapshot is plain
  HTTP/1.1.
- Held and aggregate answers use the same peer, so they too go over HTTP/2.
  That path is not tested yet.

## gRPC routes

Experimental and off unless a route has a `grpc` block. A gRPC route carries
calls over HTTP/2 to an upstream that speaks HTTP/2, and never reads a message.

```kdl
route "orders-rpc" {
    match path-prefix="/orders.Orders/" method="POST"
    upstream "grpc-app"
    on-engine-error "fail-closed"
    grpc {
        max-message-bytes 4194304
        max-stream-bytes 67108864
        deadline "60s"
    }
}
```

| Setting | Default | Range | Meaning |
| --- | --- | --- | --- |
| `max-message-bytes` | 4194304 | 1 to 16777216 | Largest message, as its length prefix says, in either direction |
| `max-stream-bytes` | 67108864 | 1 to 1073741824 | Largest sum of messages that one side sends in one call |
| `deadline` | `60s` | `1s` to `1h` | The call, and the read timeout of the upstream |

- The route matches `POST` and no other method. It has no `body`, `crs`,
  `transform-response`, `cache-response`, `aggregate-response` or `ws-message`.
- Every listener needs `http2=#true`, and the upstream of the route is one of
  the process file with `http2` or `h2c`. A file or policy that does not meet
  this is refused. The connection of a call is HTTP/2 and nothing else.
- A request that is not a call on the route (another method, or a content type
  other than `application/grpc` and `application/grpc+x`) gets 405 or 415 and
  the reason `GRPC_BAD_CALL`.
- When the proxy refuses a call, the client gets HTTP 200 with `grpc-status`
  and a fixed `grpc-message` in the header of an answer with no body. 403 is 7,
  401 is 16, 429, 413 and 431 are 8, 400 and 415 are 3, 404, 405 and 501 are
  12, 408 and 504 are 4, 500 is 13, 502 and 503 are 14. The audit record has the
  decision and the reasons, and a `status` of 200.
- A message over a limit ends the call. The reasons are `GRPC_MESSAGE_TOO_LARGE`,
  `GRPC_STREAM_TOO_LARGE`, `GRPC_BAD_FRAME` and `GRPC_DEADLINE`. Before the
  upstream has answered, the client gets `grpc-status` 8, 3 or 4. After that the
  stream is reset.
- Head checks, rate limits, the JWT check and the steps of a sequence flow of
  the route run as for any request. Trailers pass through. A flow ticket in the
  trailers of an upstream is removed.
- Known limitations: a flow step on a gRPC route completes on the HTTP status of
  the answer, and the 503 of a full pool is not a `grpc-status` answer.

## Upstream pools

Experimental. A pool of 1 to 32 `endpoint` lines is served: each request
for it goes to one of its endpoints, within the limits of its `limit` line
or the default limit and the outlier state. Health checks, retries to another
endpoint, a circuit breaker and a split are served too, each off unless its
line is there.
In place of `endpoint` lines a pool can have one `dns` line: its endpoints
are then the addresses that the resolver of the system gives for one name,
see [Endpoints from DNS](#endpoints-from-dns). An `upstream` with an
`address` is unchanged in every way.

**Without a `health` or an `outlier` line a dead endpoint keeps receiving its
share of the requests, and each of them fails with `502`.**
Limits bound the requests in progress on each endpoint and on the pool as
a whole.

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
  upstream gives, with `PROXY_ERROR` or `UPSTREAM_TLS_ERROR`. Without a
  `retry` line it is not sent to another endpoint. What Pingora tries again on its own, an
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
| `dns "name" port=N` | `refresh` 30, 5 to 300 seconds. `keep` 600, 0 to 3600 seconds. `max` 16, 1 to 32 addresses. The name is a host name of at most 253 bytes, with or without a dot at its end, and never an address. In place of `endpoint` lines, never beside them | Served |
| `health path="/p" host="h"` | `interval` 10, 1 to 300 seconds. `timeout` 2, 1 second to `interval`. `fail` 3 and `pass` 2, 1 to 10. `path` starts with `/` and has at most 256 visible ASCII bytes without `#`. `host` has 1 to 253 visible ASCII bytes | Served |
| `health-status` | Up to 8 different statuses from 100 to 599 that count as healthy, 200 to 299 without it. Needs `health` | Served |
| `on-no-healthy "refuse"` | `refuse` or `use-all`. Needs `health` | Served |
| `outlier` | `failures` 5, 1 to 100. `eject` 30, 1 to 3600 seconds. `max-eject` 300, `eject` to 3600. `max-share` 50, 1 to 100 percent. `timeouts` `#false` | Served |
| `outlier-status` | Any of 502, 503 and 504, each once. Needs `outlier` | Served |
| `breaker` | `window` 10, 1 to 300 seconds. `min-requests` 20, 1 to 65536. `failures` 50, 1 to 100 percent. `open` 5, 1 to 300 seconds. `max-open` 60, `open` to 3600 | Served |
| `retry` | `attempts` 2, 2 or 3. `budget` 10, 1 to 50. `within` 5, 1 to 60 seconds. `timeouts` `#false` | Served |
| `retry-method`, `retry-status` | `PUT` and `DELETE`, and 502, 503 and 504, each once. Need `retry` | Served |
| `limit` | `endpoint-requests` 1024, 1 to 65536. `requests` without a default, 1 to 2097152 | Served |

- Each line except `endpoint` appears at most once. An unknown line or
  setting is refused, and so is a value outside its range.
- **An endpoint is an address, not a name.** Only a `dns` line looks a name
  up, and the proxy connects to the addresses of the answer, never to the
  name.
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

### Endpoints from DNS

```kdl
upstream_network "10.20.0.0/16"

upstream name="app" {
    dns "app.prod.svc.cluster.local." port=8080 refresh=30 keep=600 max=16
    health path="/healthz" host="app.internal"
    outlier
}
```

A thread of its own asks the resolver of the system for the A and AAAA
records of the name, every `refresh` seconds with a tenth of it as jitter.
A request never waits for an answer: it takes an endpoint of the last one.

- **Every address of every answer is checked** before the pool takes it: it
  is inside an `upstream_network` under the rules for an endpoint above, it
  is not a socket of the proxy, not the address of another upstream of the
  file, a honeypot included, not an endpoint of another pool and not an
  upstream of the snapshot in use. An address that fails is left out and
  counted, the rest of the answer is used, and the log names the pool once
  for a series of such answers. The port is always the one of the line.
- The answer is sorted and cut to `max` addresses. A cut is counted.
- An address that stays in the answer keeps its place, its requests in
  progress, its health and its outlier state. One that leaves gets no new
  request, and its requests in progress end on their own. One that comes
  starts as usable and its first health check decides. An address that
  comes back while its ejection still runs stays ejected. Each has the
  weight 1.
- **A failed question, an empty answer or an answer without an allowed
  address** keeps the endpoints of the last good answer for `keep` seconds
  after that answer. Then the pool has no endpoint and answers `503` with the
  reason `UPSTREAM_UNAVAILABLE`, because an address that a cluster gave away
  can belong to another service a minute later. When the resolver does not
  answer the thread at all, the endpoints are no longer used `keep` seconds
  and two times `refresh` after the last good answer.
- The proxy starts without waiting for the resolver. Until the first good
  answer the pool answers `503`.
- The resolver is the one of the system, so `/etc/hosts`, the search list and
  the servers of `/etc/resolv.conf` apply. A name with a dot at its end is
  asked as it is. The system resolver shows no TTL: `refresh` is the only
  time. There are no SRV records, and the weight of an address cannot be
  set.
- Metrics: `arkgate_upstream_discovery_total{upstream,result}` with the
  results `ok`, `error`, `empty`, `cut` and `refused_address` (once for each
  address that was left out), and
  `arkgate_upstream_discovery_age_seconds{upstream}`, the seconds since the
  last good answer. Alert on an age above a few times `refresh`.
- A snapshot cannot bring a `dns` line. One with an upstream at an address
  that a pool has from its answer now is refused, as for the address of an
  endpoint of the file.
- **Who controls the resolver chooses the endpoints**, within the networks
  of the file and on the port of the line, at most `max` of them. Keep the
  `upstream_network` lines as narrow as the addresses of the application,
  and give the pool `tls` when the network between is not trusted: the
  certificate of every address must then have the `server-name` of the pool.

#### Kubernetes

Give the application a headless Service (`clusterIP: None`) and name it in
the `dns` line. The cluster publishes the addresses of the ready pods under
that name, so readiness comes with the answer, and a pod that goes away
leaves the answer.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: app
  namespace: prod
spec:
  clusterIP: None
  selector:
    app: app
  ports:
    - port: 8080
```

```kdl
upstream_network "10.244.0.0/16"

upstream name="app" {
    dns "app.prod.svc.cluster.local." port=8080 refresh=10
    health path="/healthz" host="app.prod.svc.cluster.local"
}
```

`upstream_network` is the range of the pod addresses of the cluster. A change
of the pods shows after up to `refresh` seconds and the cache time of the
cluster DNS, so add a `health` line: it takes a pod that is going away out
within its own interval. The proxy has no credential for the API of the
cluster and does not watch EndpointSlices.

### Health checks, retries and circuit breaker

Experimental, off without their line.

- **Health checks.** With `health`, the proxy sends `GET <path>` with the
  `Host` of the line and a fixed `User-Agent` to each endpoint every
  `interval` seconds, over verified TLS when the pool has `tls`. The probe
  carries nothing of a client. Only the head of the answer is read, the
  body is not, and a redirect is not followed. `fail` failures in a row take
  an endpoint down and `pass` successes bring it back. Each endpoint waits a
  random part of an interval first and then 80 to 120 percent of it, and at
  most 64 probes run at one time. A down endpoint gets no request. When
  every endpoint is down the pool answers `503`, reason
  `UPSTREAM_UNAVAILABLE`, never a request in plain or to another upstream,
  unless `on-no-healthy "use-all"` says to go on with the endpoints that the
  outlier detection allows. Metrics:
  `arkgate_upstream_health_checks_total`,
  `arkgate_upstream_health_changes_total`, `arkgate_upstream_endpoint_up` and
  the state `unhealthy` of `arkgate_upstream_endpoints`.
- **Retries.** With `retry`, a request goes to another endpoint of the pool
  when its endpoint was never written to (connect failed, refused or timed
  out), when the request is `GET`, `HEAD` or `OPTIONS` (and `PUT` or `DELETE`
  when `retry-method` names them) and the connection closed before an answer,
  or when a safe method without a body got a status of `retry-status`. A read
  timeout is retried only with `timeouts=#true`. Never after a byte of an
  answer reached the client, when the replay buffer was cut, and never for a
  request that carries the step of a sequence flow in `enforce`. The budget is
  `budget` hundredths of a token per first attempt, one token per retry, at
  most 10 held, so retries are at most that share of the requests plus a burst
  of 10. `attempts` is the most tries, and none starts later than `within`
  seconds after the first. The audit record has `attempts` when there was more
  than one. Metric: `arkgate_upstream_retries_total`.
- **Circuit breaker.** With `breaker`, the pool opens when a window of
  `window` seconds holds at least `min-requests` attempts and `failures`
  percent of them failed. Open, for `open` seconds (doubling up to `max-open`),
  a request gets `503`, reason `UPSTREAM_BREAKER_OPEN` and `Retry-After`. Then
  one trial request at a time goes through. What fails: a connect failure, a
  connection closed before an answer, a read timeout when `outlier` or `retry`
  has `timeouts=#true`, and the statuses of `outlier-status` and
  `retry-status`. The failure that ejects an endpoint, and the failure of a
  trial of an ejected endpoint, are left to the outlier detection and not
  counted twice. Metrics: `arkgate_upstream_breaker_open` (0 closed, 1 open, 2
  half open), `arkgate_upstream_breaker_opened_total`, and
  `arkgate_upstream_refused_total` with `reason` `breaker` or `unavailable`.

### Weighted traffic split

Experimental. A `split` is a name that a route, or a fixed listener, can use
as its upstream. It lives in the process file, not in the policy: the
upstreams are declared here, and a weight is an operational dial of the host.
Changing a weight is a change of this file.

The side of a request is chosen after every inspection and rule, so a split
never changes what is inspected. It is a keyed hash of the client address (or,
with `key="subject"`, of the verified JWT subject, and the address when the
route has none), so one client stays on one side without a table. Raising the
weight of a later side moves clients into it and none out of it, a weight of 0
gets nothing, and a new `epoch` deals everybody again. A side with no usable
endpoint (all down, or an open breaker) hands its request to the first side,
and the first side never hands one on. The audit record has
`split` with the name, the side and `fallback`. Metrics:
`arkgate_split_total{split,target,result}` and `arkgate_split_weight`. An
aggregate route cannot name a split as a backend.

```kdl
upstream name="stable" {
    endpoint "10.20.0.1:8080"
    endpoint "10.20.0.2:8080"
    health path="/healthz" host="app.internal"
    breaker
    retry
}
upstream name="canary" {
    endpoint "10.20.7.10:8080"
    health path="/healthz" host="app.internal"
}
split name="app" key="client" epoch=1 {
    to "stable" weight=95
    to "canary" weight=5
}
```

The route says `upstream "app"`.

## Upstreams from a snapshot

A proxy that follows the admin role can take the addresses of its upstreams
from the signed snapshot. It does so only for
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

## OpenTelemetry export

Experimental and off unless the process file has an `otlp` node. The proxy
sends one span for each finished request to an OTLP/HTTP endpoint in the JSON
encoding.

```kdl
otlp endpoint="https://collector.internal:4318/v1/traces" ca="collector-ca.pem" service="arkgate" queue=1024 batch=64 interval=5 timeout=5
```

| Property | Default | Range | Meaning |
| --- | --- | --- | --- |
| `endpoint` | required | | `https://host[:port][/path]`, or `http://` for a loopback host. The path defaults to `/v1/traces` |
| `ca` | system roots | | PEM file with the trusted authorities, relative to the process file, at most 65536 bytes and 32 certificates |
| `service` | `arkgate` | up to 64 of letters, digits, `.`, `_`, `-` | The `service.name` of the spans |
| `queue` | 1024 | 16 to 65536 | Spans that wait for the exporter thread |
| `batch` | 64 | 1 to 512 | Spans in one request to the collector |
| `interval` | 5 | 1 to 60 | Seconds after which a batch goes when it is not full |
| `timeout` | 5 | 1 to 30 | Seconds for one request to the collector, the connection included |
| `addresses` | `#false` | boolean | Put the client address into the span as `network.peer.address` |

- A request never waits for the exporter. A full queue drops the span, and a
  batch that cannot be sent is dropped, with a pause that grows to a minute.
  `arkgate_otlp_spans_total{result}` counts `exported`, `dropped` and `failed`.
  Spans in the queue are lost when the process stops.
- The certificate and the name of an `https` endpoint are always verified, with
  TLS 1.2 or later. An `http` endpoint must be loopback, and every address that
  its name resolves to is checked.
- A span has the method (`_OTHER` for a method that is not a standard one),
  the route id, the status, the decision, up to four reason codes, the name of
  the upstream pool, its start and end, and the trace ID. It has no path, no
  query, no header, no body and no address unless `addresses` is set.
- The trace ID is the `traceparent` trace ID of the caller when it sent one in
  the standard form, else the `x-arkgate-trace` ID padded with zeros to 32
  digits. The parent span is not set.
- Arkgate does not read `otlp` again after the start.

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

The same store carries what global [sequence flows](#budget-tries-guards-and-replicas)
share and, with a `behavior-key`, what [behavior analysis and combined
scoring](#several-proxies) share. Each of the three has its own connection
and its own keys in the store.

### Alt-Svc and HTTP/3

Arkgate serves HTTP/1.1 and HTTP/2 and no HTTP/3. Clients that speak HTTP/3 reach it
through a front that ends QUIC and forwards over TCP: a load balancer or a
CDN.

**The `Alt-Svc` header of an upstream never reaches a client.** The header
tells a client that the same origin is served at another place, for as long
as its `ma` says. A client that follows it sends its requests there, and
none of them is inspected. So the proxy removes the header from every answer
of an upstream, an interim one included, and an answer from the response
cache has none. No setting turns this off.

A listener with TLS can send its own value, for a front that serves HTTP/3
on the same host:

```kdl
listener bind="0.0.0.0:8443" mode="waf" fixed="app" cert="/tls/tls.crt" key="/tls/tls.key" ca="/tls/ca.crt" alt-svc="h3=\":443\"; ma=3600"
```

| Property | Meaning |
| --- | --- |
| `alt-svc` | `clear`, or 1 to 4 services separated by commas, at most 256 bytes. A service is `h3` or `h2`, then `=":PORT"` with a port from 1 to 65535 and no host, then at most one `; ma=SECONDS` from 0 to 31536000 and at most one `; persist=1`. A value with a host is refused at the start: the proxy cannot know that requests to another host are inspected. A listener without TLS cannot have it |

The value is sent on every answer of an upstream and of the response cache
that this listener gives. An answer that the proxy writes itself, such as a
block or an answer of an aggregate route, has no `Alt-Svc`. Whoever sets the
value says that the port serves the same site through this proxy. Arkgate
does not check that.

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
`arkgate_head_timeout_total` the late heads.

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

## Detection additions

Five experimental features, all off unless a file turns them on. They are. Each can change or
disappear in any release.

### Address lists

The process file names up to 8 files of addresses. A rule tests the client
address against one of them with `address in-list`.

```kdl
// process file
address-list name="edge-block" path="lists/edge-block.txt"
address-list name="office" path="lists/office.txt"
```

```kdl
// policy
rule "block-feed" {
    when { address in-list="edge-block" }
    action "block" status=403 reason="IP_FEED"
}
```

JSON and TOML write the lists as `address-lists`, an array of objects with
`name` and `path`. Paths are relative to the process file. A name is 1 to
64 characters of `a-z`, `0-9`, `.`, `_` and `-`.

These line forms are read, and nothing else:

- An address, `192.0.2.7` or `2001:db8::7`.
- A network, `192.0.2.0/24` or `2001:db8::/32`.
- One of those followed by white space, a comma, a semicolon or a hash and
  any text, as in `192.0.2.0/24 ; SBL12345` or `192.0.2.7,note`.
- A blank line, or a line that starts with `#`, `;` or `//`, which is
  ignored.

This covers the plain text that block list feeds publish, one entry per
line, and the values of CrowdSec decisions when they are exported one per
line. A line with another form (a range such as `a-b`, a name, a CSV
header) is skipped and counted. An IPv4 address written as IPv6 is the
IPv4 address, for entries and for the client.

Bounds: 200000 lines and 16 MiB for a file, 256 bytes for a line, and
entries that need at most 3 million trie nodes. A lookup is at most 32
steps for IPv4 and 128 for IPv6, whatever the size of the list.

The files are read at the start and again when one changes, checked once a
second. **Write the new list to a temporary name in the same directory and
rename it into place.** A file that is rewritten in place can be read half
written, and a cut line such as `203.0.113.0/2` is a valid and much wider
entry. So a file that does not end with a newline is refused, and a file that
changed is taken when two ticks in a row saw the same stamp, or after it has
waited 5 seconds, so a feed that rewrites its file every second still gets
through. A file that waits for a quiet moment is not stale, and one that was
taken by the 5 second rule is counted in `arkgate_address_list_forced_total`,
so that a feed that never rests is visible. A file with
no entry (zero bytes, or comments and blank lines) does not replace a list that
has entries: the last good list stays and `arkgate_address_list_stale` is 1. **To empty a list
on purpose, make the first line of the file exactly `#!empty`**: a file with
that line and no entry replaces the current list with an empty one.
This holds for a rule that denies on the list and for one that tests
`not { address in-list }` alike. At the start an empty file is a list with no
entry. A file that cannot be read, is
not UTF-8 text, is over a bound, or has lines and no entry that can be
read is refused and the last good list stays in use. The log names the
list once. A start without a good list is refused. A policy that names a
list that the process file does not have is refused when it is loaded.

Metrics, each with the label `list`: `arkgate_address_list_entries`,
`arkgate_address_list_stale` (1 when the last read was refused),
`arkgate_address_list_refused` (refused reads since the start),
`arkgate_address_list_forced_total` (files taken after waiting 5 seconds) and
`arkgate_address_list_age_seconds`.

The proxy also publishes the names of its lists and of its honeypot
upstreams as `arkgate_declared_names{kind,name}` (kind `list` or
`honeypot`, at most 128 names). The name of a list is published as it is. A
honeypot is published as a tag, the first 8 bytes of a SHA-256 of the name in
hex, so that the page and the log do not say which upstream is the trap (the
CA metric and the log line of a CA refresh use it too), and the admin role
compares tags. The tag is not keyed: whoever guesses a name can compute its tag,
so give a honeypot a name that is not a common word.
`arkgate_declared_published` is 1 when all of them are there. The admin role reads them to warn about a proposal
that names something the proxy lacks. They hold names only.

A list is not part of the policy hash: a changed file changes what a rule
does without a new policy version. `arkgate test` has no lists, so
`address in-list` is false there.

#### A list that reports

```kdl
address-list name="feed" path="lists/feed.txt" report=#true
```

With `report` the proxy writes the name of the list into the audit record of
every request from an address on it, in the field `lists`, whatever the
policy does with the list. A list that no rule tests reports as well, so a
feed can be watched before a rule uses it. The admin role counts the field:
Analytics and Events filter and group by **Address list** (`list`), and the
[live map](admin.md#live-map) shows the lists and marks the countries. It is
off by default. A list that reports costs one lookup for each request. The
name of a list reaches everybody who can read events or the traffic map, so
choose it with that in mind.

#### Fetch a feed

`arkgate fetch-list` fetches a list over HTTPS, checks it and puts it in the
place of a list file. The proxy itself opens no connection for a feed: run
the command from a timer of the host, as a user that may write the folder of
the lists.

```sh
arkgate fetch-list --url https://feed.example/drop.txt --out /etc/arkgate/lists/feed.txt
```

```ini
# /etc/systemd/system/arkgate-feed.service
[Service]
Type=oneshot
User=arkgate
ExecStart=/usr/local/bin/arkgate fetch-list --url https://feed.example/drop.txt --out /etc/arkgate/lists/feed.txt --max-drop 50

# /etc/systemd/system/arkgate-feed.timer
[Timer]
OnCalendar=hourly
RandomizedDelaySec=300
[Install]
WantedBy=timers.target
```

| Option | Meaning |
| --- | --- |
| `--url` | Starts with `https://`. No redirect is followed |
| `--out` | The file that the `address-list` line names |
| `--ca <file>` | More authorities in PEM form, for a feed inside the organisation |
| `--header-file <file>` | `Name: value` lines for the request, at most 8, for a feed that wants a key. The file must be readable by its owner only (mode 600) |
| `--timeout <seconds>` | For the whole exchange, 1 to 600, default 30 |
| `--min-entries <n>` | The fewest entries of the new list, default 1 |
| `--max-drop <percent>` | Refuses a list that lost more than this share of the entries of the file in use. Default 100, which is no limit |
| `--allow-empty` | A feed without an entry is written as an empty list (`#!empty`) |
| `--allow-skipped` | Accepts a feed in which more lines are skipped than read |
| `--allow-private` | The server may have a private or loopback address. A link-local or metadata address is refused also then |

The answer has to be status 200, at most 16 MiB and without a content
coding, and it has to read as a list by the rules above. The command writes
the file beside its place and renames it, and leaves a file with the same
bytes untouched. It exits 0 when the file is written or was the same, and 1
with one line on standard error when it left the file as it was. That line
never has the URL, a header or a part of the answer. Check the terms of a
feed before you fetch it on a schedule: many ask for no more than one request
an hour.

### Bot signals

`bot "<signal>"` is true when the request head has the signal. It is
computed from the headers of one request, keeps no state and does not use
the order of headers. Nothing blocks by default. Combine a signal with
other conditions in a rule.

| Signal | True when |
| --- | --- |
| `no-user-agent` | `User-Agent` is absent or only white space |
| `tool-user-agent` | `User-Agent` contains the name of a well known automation tool or scanner, from a list of 36 short names in the source |
| `browser-missing-headers` | `User-Agent` says the client is a browser and `Accept` or `Accept-Language` is absent or empty |
| `browser-missing-fetch-metadata` | `User-Agent` says the client is Chrome, Edge or Opera 80 or later, or Firefox 90 or later, and `Sec-Fetch-Site` or `Sec-Fetch-Mode` is absent or empty |

```kdl
rule "script-on-login" mode="shadow" {
    when {
        path exact="/v1/auth/login"
        any {
            bot "no-user-agent"
            bot "tool-user-agent"
            bot "browser-missing-headers"
        }
    }
    action "block" status=403 reason="BOT_HINT"
}
```

Every one of these is a hint. The client chooses all of the headers, and a
script that sends what a browser sends passes. The tool list is short and
written from general knowledge. Browsers on iOS and Safari are not checked
for fetch metadata. A browser does not send `Sec-Fetch-*` to a plain
`http` address that is not local, so use `browser-missing-fetch-metadata`
on a listener with TLS. Start in `mode="shadow"`.

### SSRF targets

`ssrf-target` is true when a value that the client sent names a place that
a server should not fetch. The rule chooses the value:

- `ssrf-target query="url"` a query parameter, any of its values.
- `ssrf-target json="/callback/url"` a value of a JSON body by JSON
  Pointer. The route needs a `body` block.
- `ssrf-target form="url"` a field of a form body. The route needs a
  `body` block for `application/x-www-form-urlencoded`.

The value counts when it is a URL or a host, with or without a scheme,
whose written address is loopback (`127.0.0.0/8`, `::1`, `localhost` and
`*.localhost`), private (`10/8`, `172.16/12`, `192.168/16`), link-local
(`169.254/16`, which holds the metadata address `169.254.169.254`, and
`fe80::/10`), unique local (`fc00::/7`), the unspecified address (`0/8`,
`::`) or the shared address space (`100.64/10`, used for metadata by some
clouds). These written forms are read as well: decimal (`2130706433`),
octal (`0177.0.0.1`), hex (`0x7f.1`), fewer than four parts (`127.1`),
IPv4-mapped and IPv4-compatible IPv6 (`[::ffff:7f00:1]`), the NAT64 prefix,
full-width digits and dots, a dot at the end, user information before an
`@` (both sides of it are read), tabs and line breaks, and percent-encoding
up to three times. A value over 2048 bytes counts, because it cannot be
checked. A value that is still encoded after the third round counts.
After each round of decoding the value is read again, so `%EF%BC%8E` (a
full-width dot) is read as a dot. A host that holds a byte outside of
printable ASCII after that counts, as does a host that holds a control
character, a space, a tab or a backslash that a decoding produced.
A host with non-ASCII characters is mapped as URL parsers do (UTS 46): when
the mapping fails it counts, otherwise its ASCII form is tested, so
`https://café.com/` does not count. A full-width delimiter such as `／` or
`＠` is read both as the delimiter and as an ordinary character, and a match
on either reading counts. `192.0.0.0/24`,
`198.18.0.0/15`, `255.255.255.255`, multicast (`224.0.0.0/4`, `ff00::/8`), the discard prefix `100::/64`, the local NAT64 prefix `64:ff9b:1::/48`, Teredo (`2001::/32`) and 6to4
(`2002::/16` with an internal IPv4 address) count too, and the inner URL of
`jar:` and `view-source:` is read. A value whose scheme is `file`, also inside a wrapping scheme, counts. `http://x\@127.0.0.1/` is read with the
backslash as a slash and as a part of the user information.

**What is a host.** A value has a host after `scheme://`, after `//`, after
`@`, or, with none of these, as the whole value up to the first `/`, `?` or
`#`. A value that starts with a single `/` is a path and has no host. Without any of
these marks the value may be any text, so less counts: a dotted number
needs exactly four parts, one integer needs 16,777,216 or more
(`2130706433`), and `internal`, `local`, `metadata` and `instance-data`
count only as the last label of a longer name (`a.internal`). `100`,
`10:30`, `10.5`, `0.75`, `192.168.1` and the word `metadata` do not count,
and `http://100/`, `//127.1` and `http://metadata/` do. `localhost` counts
always. A JSON value that is a number is never a target, only a string is.
Every
segment between `@` signs is read (more than 8 count), an authority with
several colons is read as IPv6 and as host and port, and a part with a
leading zero is read as octal and as decimal. The names `localhost`,
`localhost.localdomain`, `ip6-localhost`, `ip6-loopback`, `metadata`,
`instance-data` and any name that ends in `.localhost`, `.internal` or
`.local` count, as does `[::ffff:0:127.0.0.1]`.

**Command line forms.** Without a scheme, a dotted number of 2 or 3 parts
counts when a part is written in hex (`0x7f.1`) or in octal (`0177.1`), and
when it is followed by a port of 1 to 5 digits (`127.1:8080/admin`,
`0.0:80`). **What stays open:** `127.1`, `127.1/x`, `169.254.1`, `0/`, a
single integer with a port (`0:8080`, `10:30` is a time of day) and a single
label with a path (`metadata/x`) do not count, though a fetcher that takes an
address without a scheme would read them as internal. A field that is given
to such a fetcher should be matched by a rule that names its form, or the
application should require a scheme. A value whose scheme is `file` counts
only when a character that is not white space follows the colon, so
`File: report.pdf` does not.

**Noisy cases that remain.** A value over 2048 bytes counts, and so does one
that is still encoded after three rounds. A text with a space and non-ASCII letters that fails the
mapping after an authority mark, counts. A user name before `@` that is a
small number (`http://10@example.com/`) counts.

A query name is compared without regard to case, a suffix of brackets
(`url[]`, `url[0]`) is the same name, and all its values are tested. A JSON member is found without regard to case, every match is tested,
and every string or number below it counts, in arrays and nested objects, to
64 values and 8 levels (more counts).

```kdl
route "fetch" {
    match path="/v1/fetch"
    upstream "app"
    on-engine-error "fail-closed"
    rule "no-internal-urls" {
        when { ssrf-target query="url" }
        action "block" status=400 reason="SSRF_TARGET"
    }
}
```

**No name is looked up.** A host name that resolves to an internal
address, and a redirect from an allowed address to one, are not seen. This
condition catches the written forms. The application must still refuse
internal addresses after it resolves a name.

### Compressed request bodies

The process file setting `compressed-bodies` says what happens to a request
with `Content-Encoding` on a route that inspects its body (`body` or `crs`):

```kdl
compressed-bodies "inflate"
```

- `"refuse"` is the default and the behaviour of before: `415` with
  `BODY_ENCODING`.
- `"inflate"` reads `gzip` and `deflate` for inspection. The upstream gets
  the body as the client sent it, compressed. The inflated body is at most
  the `max-bytes` of the route and 8 MiB, and at most 100 times the
  compressed size (with a floor of 4096 bytes). A body over a bound is
  refused: `413` with `BODY_INFLATE_SIZE` or `BODY_INFLATE_RATIO`. A body
  that is not what its coding says gets `400` with `BODY_INFLATE_INVALID`.
  All inflated bodies of the process together are held to the process setting
  `inflate-budget` (bytes, default 67108864): a request that cannot get its
  share is refused with `503` and `BODY_INFLATE_BUDGET`, and is never inspected
  with less. The budget is charged for what is inflated, in steps of 256 KiB
  as the output grows, and not for the most that a body could become. One
  client address (the resolved one) may hold a quarter of the budget (16 MiB
  with the default), which is, for example, thirty bodies of 500 KB in flight
  at once, so one client cannot take it all and everyone behind one NAT can
  still work. A step that is refused ends the work with the same `503` and
  gives back what was taken. The buffer is grown by exactly one step after
  the reservation, never past it, and is cut to its length at the end, so the
  memory held is what is counted (for the moment that one step is
  reallocated, the old and the new buffer exist together, once, on one
  worker). The setting must be at least 33554436 bytes (four
  times the largest body that is inflated plus one) so that one client can always
  inflate one body of the largest size, and at most 4294967295 (about 4 GiB, a
  32 bit number): a value outside that stops the start. The inflation runs on the inspection workers,
  as the CRS does, and its bytes stay counted until the worker ends.
  `deflate` is read one way, chosen by its first two bytes: a valid zlib header
  means zlib, anything else raw deflate, and an error is never read again the
  other way.
  More than one coding, `br`, `zstd` and any other coding get `415`. A
  `gzip` body with several members is read to its end.
- `"pass"` forwards a compressed body without inspecting it. **The body
  rules, the schema and the CRS see no body for such a request**, so a
  request can avoid them by compressing its body. Choose it only when
  something else checks those bodies.

The decoder is `flate2`, which Pingora uses already.

### Import of an OpenAPI document

```
arkgate import-openapi api.json --out ./imported --upstream app
```

Reads the JSON form of OpenAPI 3.0 and 3.1, at most 4 MiB and 1024
operations, and writes into a new directory `policy.kdl` (routes), the
schema files in `schemas/` and `report.json`. It then compiles `policy.kdl`.
Nothing is fetched and no `$ref` leaves the document. YAML is not read.

Per operation:

- One route with its method and path. A path without a template is an exact
  `path`. A template is a `path-prefix` of what comes before the first
  parameter, which is wider than the template, and the report says
  `path-template-widened`. A template that starts at the root gets no
  route.
- A required query parameter or header is a rule that answers `400`.
- A body is checked only when `application/json` is its one media type,
  against the subset of JSON Schema that `schema` reads: `type`,
  `minimum`, `maximum`, `minLength`, `maxLength`, `pattern`, string `enum`,
  `items`, `maxItems`, `properties`, `required` and `additionalProperties`
  as true or false. `--max-body-bytes` sets the limit of the body block.

The text that one operation expands is limited to 256 KiB and all schema
files together to 4 MiB: past that the schema becomes `true` and the report
says `schema-too-large`. A path item that is only a `$ref` is reported as
`path-item-ref-not-followed`.

The report lists, with a fixed code and the operation, everything that is
not checked: path and cookie parameters, the schema of a parameter, other
media types, a required body, `security`, and each schema keyword that is
dropped or left open (`allOf`, `oneOf`, `anyOf`, `nullable`, `format`,
`minItems`, `uniqueItems`, `exclusiveMinimum` and the rest). A dropped
keyword makes a check looser, never stricter. Exit code 0 when every
operation became a route, 1 when some did not or the result does not
compile, 2 when nothing was written.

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
`CRS_RESPONSE_SCORE`. A route can have both `body` and `crs`. The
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
protection by itself: what it finds stops a request only through
[combined scoring](#combined-scoring), when the policy says so there. **A proxy counts alone
unless the policy says otherwise:** with several proxies behind a balancer
read [Several proxies](#several-proxies) before you set a threshold.

The layer looks at many requests of one client: failed logins, many
account names from one address, many paths that do not exist, and requests
that walk over the IDs of objects. A client is an address, and when the
policy says so also the network of that address and the subject of a token
that the route verified. Every test is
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

route "order" {
    match path-prefix="/v1/orders/"
    upstream "app"
    on-engine-error "fail-closed"
    behavior role="object" {
        id segment=3
    }
}
```

| Node | Meaning |
| --- | --- |
| `mode` | `"shadow"`, which is also the default. `"enforce"` is refused until there is something to enforce |
| `scope` | `"local"` (default): each proxy counts what it sees. `"global"`: the proxies tell each other of every request through the `store` of the process file and count a client together. See [Several proxies](#several-proxies) |
| `on-store-error` | With `scope "global"`, what a proxy counts with while the store is away: `"local"` (default, `min-samples` and `distinct` divided by `replicas` of the process file), `"local-full"` or `"detect"`, which both keep the thresholds of the policy. No value blocks requests |
| `on-error` | What will happen to a request when the layer itself fails: `"allow"` (default) or `"route"`, which follows `on-engine-error` of the route. While the layer only records, a failure is counted and the request goes on with either value |
| `entity` | Whom the layer counts: `"ip"`, `"network"` or `"subject"`, each named once. A block without the node counts `"ip"` alone. `"network"` takes `factor`, from 1 to 16 with a default of 4. See [Kinds of client](#kinds-of-client) |
| `order` | The usual order of the routes, for the signal `unusual-order`: which routes a visit starts with and which follow which. See [The usual order of the routes](#the-usual-order-of-the-routes) |
| `signal` | Turns one signal on. A signal that is not named is off, and at least one is needed |
| `score` | Sets the half-life and the stages of `"auth"`, `"bot"` or `"recon"`. A score that a named signal feeds exists also without this node |
| `stage` | Up to 4 per score, each entering and leaving above the one before. `action` is `"detect"` with a reason code |
| `behavior` in a route | `role` is `"api"` (default), `"login"` or `"object"`. At most 64 routes carry the node, and the policy must have the block. A `login` route needs a `method` in its `match`, so that a view of the login page is not a sign-in. A `login` route without an `account` node compiles with a warning, because `credential-stuffing` can never fire there |
| `account` | On a `login` route with a `body` section: the JSON Pointer of the account name, 1 to 256 bytes. `lowercase` defaults to `#false`. Only a string of 1 to 256 bytes counts as an account |
| `failure-status` | On a `login` route: up to 8 statuses from 400 to 599 that mean a failed login. Defaults to `401 403` |
| `id` | On an `object` route, and required there: where the request names the object. `segment=3` is the third segment of the path, counted from 1 to 16 after the first slash, so `42` in `/v1/orders/42`. `query="id"` is the first value of that query parameter, a name of 1 to 64 visible ASCII bytes. One of the two, not both |

The signals, with what they add to and what applies when a property is
left out:

| Signal | Scores | `window` | `min-samples` | `distinct` |
| --- | --- | --- | --- | --- |
| `auth-failure-burst` | `auth` | `5m` | 10 | not accepted |
| `credential-stuffing` | `auth`, `bot` | `10m` | 10 | 5 accounts |
| `enumeration` | `bot`, `recon` | `5m` | 20 | 15 paths |
| `sequential-id` | `bot`, `recon` | `5m` | 8 | not accepted |
| `object-probing` | `recon` | `5m` | 20 | 10 IDs |
| `object-spread` | `bot` | `5m` | 50 | 40 IDs |
| `identity-change` | `auth` | `1h` | not accepted | 8 networks |
| `unusual-order` | `bot` | `10m` | 5 | not accepted |
| `route-sweep` | `bot`, `recon` | `10m` | 16 | 3 of 5 counted routes, at least 8 |
| `input-probing` | `recon` | `5m` | 15 | 3 routes |
| `access-probing` | `recon` | `5m` | 10 | 6 paths |
| `parameter-probing` | `bot`, `recon` | `10m` | 40 | 40 names |

`identity-change` counts for a subject only, and needs `entity "subject"`.
It fires when the requests of one subject came from at least `distinct`
different networks within its window. Its `distinct` is from 2 to 150.

`unusual-order` needs the `order` node of the block. It fires when at least
`min-samples` requests left the order of the routes within its window, and
those are at least half of the requests on routes of the order.

The last four are the signals of [exploration](#exploration), which has
its own section below.

The three object signals count on routes with the role `object`, and what
they test is this:

| Signal | Fires when, within its window |
| --- | --- |
| `sequential-id` | At least `min-samples` requests named the number one above or one below the number of the request before, on the same route, and those steps are at least three quarters of the requests with a number |
| `object-probing` | The upstream answered at least `min-samples` requests with `401`, `403` or `404`, for at least `distinct` different IDs |
| `object-spread` | At least `min-samples` requests named an ID, and at least `distinct` different ones, whatever the answers were |

Limits that the compiler enforces:

- `window` is from `1s` to `24h` and `half-life` from `1m` to `24h` (default `10m`), both in whole steps of 100 ms. The proxy counts time in such steps in 32 bits, which lasts about 13.6 years of one process.
- `min-samples` is from 1 to 65535, which is what one part of a window can count.
- `distinct` is from 1 to 150. A client's distinct values are kept as 128 bits, and above 150 such a set cannot tell a count from a full set.
- `weight` is required, from 0 to 100. A score is from 0 to 1000 and sums stop there.
- `enter` is from 1 to 1000 and `leave` is at most half of `enter`.
- Each stage of a score has a higher `enter` and a higher `leave` than the stage before it.
- A signal or a score is named once, and a `score` that no named signal feeds is refused.
- An `entity` is named once. `factor` belongs to `"network"` alone and is from 1 to 16.
- `identity-change` without `entity "subject"`, with `min-samples`, or with a `distinct` of 1 is refused.
- `unusual-order` without an `order` is refused, and so is an `order` without it. An order names at most 64 routes, each of them a route of the policy, and needs `entity "ip"` or `entity "subject"`.
- `route-sweep` needs `entity "ip"` or `entity "subject"` too, and a `distinct` from 2 to the number of routes that the block counts. See [Exploration](#exploration).

### Kinds of client

```kdl
behavior {
    mode "shadow"
    entity "ip"
    entity "network" factor=4
    entity "subject"

    signal "enumeration" window="5m" min-samples=20 distinct=15 weight=50
    signal "object-probing" window="5m" min-samples=20 distinct=10 weight=60
    signal "identity-change" window="1h" distinct=8 weight=70

    score "auth" half-life="10m"
    score "bot" half-life="10m"
    score "recon" half-life="10m"
}
```

Each request is counted once for every kind that the policy names and the
request has. Each kind has counters, scores and stages of its own:

| Kind | Who | What it adds |
| --- | --- | --- |
| `ip` | The address, an IPv6 address as its `/64` | What the first stage counted. It is the only kind of a block without an `entity` node |
| `network` | The `/24` of an IPv4 address, the `/48` of an IPv6 address | A client that changes its address inside one network, and many addresses of one network that each stay below every test |
| `subject` | The `sub` of a token that the route verified, under its issuer | One account whatever address it comes from, and the signal `identity-change` |

- **A network needs more than one address does.** `factor` multiplies `min-samples` and `distinct` of every signal for the cell of a network, so with the default of 4 `enumeration` needs 80 requests on 60 paths from one `/24`. A `distinct` stops at 150. A factor of 1 holds a network to the thresholds of one address, which is right for a service whose clients each have a network of their own and wrong for one that the customers of a carrier reach through shared addresses.
- **A subject exists only on a route with a `jwt` node** of the process file, and only after the token was verified: its signature, its issuer, its audience and its time. A request without a token, with a refused token or on a route without the node has no subject and is counted for its address and its network alone. A token without a `sub` of 1 to 256 bytes has none either.
- **The subject is never written.** It is hashed with the key of the process, with its issuer, after the answer, and no record, log, metric or error has it or its hash.
- **Nothing here stops a request.** The three kinds only count and record. A network or a subject holds a request through [combined scoring](#combined-scoring), which has a node for each.

What the proxy does with the block:

- **Which requests count.** A request on a route with a `behavior` node or on a route that the `order` of the block names, on a listener in the mode `waf` or `waf+gateway`. A route without the node and a request that matches no route are not counted, so a scan of paths that no route has is not seen. A request that the proxy refused itself is observed, but its answer is no sign-in success or failure.
- **The client** is the address that [trust](#trust) resolves: the peer, or what a trusted ingress says. A header of an untrusted peer is never used. An IPv6 address counts as its `/64`. An IPv4-mapped address `::ffff:a.b.c.d`, as an ingress on a dual-stack socket writes it, counts as its IPv4 address.
- **A sign-in attempt** on a `login` route with an `account` node is a request whose account was read. A request without one, such as a view of the page or a body without the field, is no success and no failure. On a `login` route without the node every request is an attempt.
- **An object ID** is what stands at the place that the `id` node names, when it has 1 to 128 bytes. It is hashed with its route at once, so the same ID on two routes is two objects, and it is not kept, logged or put into the audit record. An ID of at most 19 digits is also a number, and only a number can be a step for `sequential-id`. `007` and `7` are the same number and two IDs. A UUID or another opaque ID counts for `object-probing` and `object-spread` only. A request without an ID at that place, such as the list at `/v1/orders`, is not counted by the three signals. Only an answer of the upstream counts: a request that the proxy stopped itself never asked for the object.
- **A failed login** is an attempt whose answer came from the upstream with a `failure-status`, or on any route a token that the proxy refused. An attempt from the upstream below 400 is a success. A local answer of the proxy is neither a success nor a failure. An application that answers a wrong password with 200 is not seen.
- **The account** is read from the body that the engine has parsed for the `body` section of the route, where and while the engine evaluates the request. The layer parses no body itself. The name is hashed at once and is not kept, logged or put into the audit record. A parsed body with a missing field, another type than a string, an empty name or a name above 256 bytes gives no account and is counted in `arkgate_behavior_errors_total{cause="account"}`: a number that grows with every login says that the pointer is wrong. A request without a body, and one that was refused before or because of its body, is not counted there.
- **The record.** While a client is in a stage, the reason code of that stage is in `shadow_reasons` of the audit record of each of its requests on such a route, the request that entered the stage included. Such a record, and one of a request at which a signal fired, also has the field `behavior`, as below. Every other record is byte for byte what it was.
- **A new policy.** A version with the same `behavior` block keeps every counter. A version that changes a window, a signal definition or weight, a score half-life, a stage `enter` or `leave` threshold or the `factor` of a network starts with an empty table, because a cell is only right for the values it was filled under. A version that changes only `mode`, `scope`, `on-error`, `on-store-error`, a reason code or a route `behavior` node keeps every cell and records the new values. So does one that adds or removes an `entity`: the cells of the other kinds stay, and those of a kind that is no longer counted leave when they are idle. A version without the block drops the table and every stage ends at once.
- **A failure** of the layer never fails a request. A panic is caught and counted in `arkgate_behavior_errors_total` with the cause `panic`. One sixty-fourth of the clients is then not counted until the process restarts, with the cause `lock` for each of their requests.

The field of the audit record, at most 1600 bytes for each kind of client
that it names:

```json
{"behavior": {"mode": "shadow", "entity": "ip", "scores": {"auth": 50},
  "stage": {"score": "auth", "level": 1, "action": "detect", "reason": "BHV_AUTH_SEEN"},
  "signals": [{"id": "auth-failure-burst", "contribution": 50, "confidence": 50,
    "window_s": 60, "evidence": {"samples": 10}}],
  "also": [{"entity": "subject", "scores": {"auth": 70},
    "signals": [{"id": "identity-change", "contribution": 70, "confidence": 50,
      "window_s": 3600, "evidence": {"samples": 8}}]}]}}
```

`scores` has the scores above zero, `stage` the highest stage that the
client is in, and `signals` what fired at this request. `entity` says whose
they are: the first kind of client of the request that has something to
say, in the order `ip`, `network`, `subject`. `also` has the same three
fields for each other kind that has something to say, and is left out when
none has, so the record of a policy that counts addresses alone is what it
was. Every text is a fixed name or a reason code of the policy. The address
of the client is in `client` as in every record, and no account, subject,
network, path or hash is written.

The metrics. No label is an address, an account or a path:

| Metric | Labels | Meaning |
| --- | --- | --- |
| `arkgate_behavior_signals_total` | `signal`, `mode`, `kind` | Firings of a signal, by the kind of client that it fired for: `ip`, `network` or `subject` |
| `arkgate_behavior_stages_total` | `score`, `action`, `mode`, `kind` | Clients of a kind that entered a stage |
| `arkgate_behavior_cells` | `kind` (`all`) | Cells of the table in use, read once a second. The three kinds share the one table |
| `arkgate_behavior_evictions_total` | `kind` (`all`), `cause` | Cells that left: `capacity` for a full table, `idle` for a client that was not seen, and `pinned` for a client in a stage that a full table could not hold in place |
| `arkgate_behavior_errors_total` | `cause` | `panic`, `lock`, `account` for a parsed body without a readable account, and `refused` for a table that had no place for a client |
| `arkgate_behavior_hops_total` | `kind`, `order` | Requests on a route of the `order` of the block, by the kind of client and by `usual` or `unusual`. A share of `unusual` that rises for all clients at once is a release that changed how people walk through the application |
| `arkgate_behavior_seconds` | none | Time to count one request, after its answer |
| `arkgate_behavior_shared_total` | `event` | With `scope "global"` in the `behavior` or the `scoring` block, records of requests that the proxies tell each other: `sent`, `read` for a record of another proxy that was counted, `dropped` for one that a full list of waiting records or a new policy left out, `lost` for one of a write that failed or of a store that was away, `refused` for one of a batch that is not signed with the key, not whole, of another time or told twice, `stale` for one that waited in the store for more than two seconds, and `policy` for one of a proxy with another version of the policy |
| `arkgate_behavior_shared_up` | none | 1 while the last exchange with the store succeeded. 0 in a process that shares nothing |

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
      - alert: ArkgateBehaviorOrderDrift
        expr: >
          sum(rate(arkgate_behavior_hops_total{kind="ip",order="unusual"}[30m]))
          / sum(rate(arkgate_behavior_hops_total{kind="ip"}[30m])) > 0.2
        for: 30m
        labels:
          severity: warning
        annotations:
          summary: One request in five leaves the order of the routes. Learn the order again.
```

A full table is not an outage, since no request fails, but a sustained
rate means that new clients are pushing older ones out. Raise
`behavior-cells` on a restart, as the [drill](drills.md#full-behavior-table)
shows. A layer error names its `cause` label: `panic` and `lock` mean a
fault of the layer, `refused` means the table had no place for a key, and
`account` means the `account` pointer of a `login` route matches no string
of 1 to 256 bytes.

What is fixed and cannot be set in the policy:

- The size of the table of clients is `behavior-cells` in the process file, from 1024 to 1048576 with a default of 65536. A value outside is refused at the start. A new policy cannot change it. A cell with its entry takes 688 bytes and its share of the index, so the table is 43.2 MiB by default and 690.5 MiB at the most. The addresses, the networks and the subjects share it, so a policy that counts all three needs up to three cells for a client and a larger `behavior-cells` for the same number of clients. It is allocated when a policy with the block becomes active: at the start, or at a reload that adds the block or changes a value that a cell depends on. No request allocates a cell. An ASCII account name that a route lowercases hashes from a fixed stack buffer; a non-ASCII name makes one lower-case copy of at most 256 bytes. A process whose policy has no block has no table.
- A full table never fails a request: the client that was seen longest ago leaves. A client that is seen once can only push out other clients that were seen fewer than 8 times.
- State is dropped after twice the longest window without a request of that client, so after 48 hours at the most, and it does not outlive a restart.
- An address, an account name and an object ID are only counted as a keyed hash of 16 bytes. The number of the last object ID of a client is kept beside it in the table, for the next step, and nowhere else. The key is drawn at the start of the process and is never written anywhere, or it is derived from the `behavior-key` file of the process file when there is one. No setting keeps or logs an address, a name or an ID as text.
- Before the answer, a request on a route with the node costs two SHA-256 over the address and the path, with an `id` node one more over at most 128 bytes, and with an `account` node one lookup in the body that the engine parsed and a third SHA-256 over at most 256 bytes. After the answer was written it costs one lock of one of 64 parts of the table for each kind of client that is counted, one after the other, and one SHA-256 for the network and one for the subject. A lock is held for one update of fixed size, without I/O and without an allocation; the compiled signals and stages are read once when the table is built, not on each request.

Known limits of the signals of this stage. Read them before a later
version lets a stage do more than record:

- **An office reads as credential stuffing.** `credential-stuffing` counts failed logins and their accounts and does not look at the successes beside them. Ten or more typing errors by five or more people behind one address within 10 minutes meet its test. Nothing in this stage tells a shared address from one client.
- **A client with a stale password reads as an attack.** A program that retries one wrong password every 20 seconds has ten failures in 5 minutes for as long as it runs. `auth-failure-burst` fires in every part of the window and the `auth` score climbs through every stage.
- **A slow attack is not seen.** Fewer than `min-samples` failures per window, for example one a minute, never fire.
- **A burst counts once.** A signal adds to its scores once per sixth of its window, at the moment its test first holds. Forty failures within seconds add what ten do.
- **A client that changes its network is not seen.** Without `entity "network"` every count belongs to one IPv4 address or one IPv6 `/64`. With it, the addresses of one `/24` or one `/48` also add up. An attacker who sends each request from another network, and a botnet with a few requests per member in many networks, stay below every test of both, whatever the sum is. On a route with a verified token `entity "subject"` follows the account instead of the address.
- **A network is not one client.** A `/24` of a carrier, a campus or a cloud holds many people, and their requests add up in its cell. That is what `factor` is for, and it is why a network never stops a request by itself in combined scoring. A `/48` is one customer of most providers and many customers of some.
- **Whoever travels reads as an account that is shared.** `identity-change` counts networks and knows no place. A phone that moves between a mobile network and several wireless ones, or a VPN that changes its exit, reaches 8 networks in an hour sooner than a desk does. Read the count of a week in shadow before a weight of it can reach a stage.
- **A subject is as good as the token.** The layer counts what the issuer signed. An issuer that hands a new `sub` to each sign-in gives each one a fresh count, and a service whose clients all use one token is one subject.
- **Valid sign-ins hide failed ones.** `auth-failure-burst` needs four failures for each success in its window. An attacker with one account of their own who signs in once for every three guesses is not seen by it. `credential-stuffing` does not look at successes and still sees the accounts.
- **A request without a readable account is no attempt.** On a route with an `account` node, a failed login whose body has no such field, or a name above 256 bytes, is not counted as a failure. A value above zero in `arkgate_behavior_errors_total{cause="account"}` shows such requests.
- **Neighbours share a count.** All addresses of one IPv6 `/64` are one client, and so are all clients behind one IPv4 address. All clients of one NAT64 prefix such as `64:ff9b::/96` are one client too, and so are the IPv4-compatible addresses `::a.b.c.d`: only the IPv4-mapped form is read as IPv4. Their failures add up, and one of them can put all of them into a stage.
- **A flood of new addresses keeps new clients from being counted.** A new client stays in a quarter of the table until its eighth request on a route with the node. It is forgotten when that quarter fills with other new addresses between two of those requests. Measured with ten failed logins of one client and new addresses between them: with the default of 65536 cells every client was still seen at 13107 new addresses between two of its requests (a fifth of the table) and none at 16384 (a quarter). With 1024 cells all were seen at 32, 34 of 40 at 64 and none at 204. Take a quarter of `behavior-cells` as the bound, and less for a small table. A client with eight or more requests is not pushed out by new addresses. Watch the rate of `arkgate_behavior_evictions_total{cause="capacity"}`: a rate near a quarter of `behavior-cells` within the time between two requests of the clients that matter says that new clients are being lost.
- **Whoever reads many objects in order reads as a walk.** A job that fetches the orders 1000 to 1100 of its own account, one after the other, meets the test of `sequential-id`, and an export of 50 different records meets the test of `object-spread`. Neither signal knows who owns an object. They show that IDs are walked, not that an answer gave away an object of someone else: whether the application checks the owner is seen in its answers, which `object-probing` counts when it refuses.
- **A walk in steps of two, or in a random order, is no walk.** `sequential-id` counts only steps of one. A client that asks for every second number, or for a shuffled list, is seen by `object-spread` and, when the application refuses, by `object-probing`.
- **An application that answers 200 for an object of someone else is not seen by `object-probing`.** It counts `401`, `403` and `404` from the upstream. An answer of 200 with an error in its body is a success for it.
- **Opaque IDs give no steps.** With UUIDs there is no next number, so `sequential-id` never fires there.
- **A caller that walks the usual way first is in order.** `unusual-order` sees a request that follows none of the last four different routes of its client. Three ordinary requests before each jump are enough to stay in order. The signal sees the script that asks for nothing else, and a request that must never happen out of order belongs in a [sequence flow](#sequence-flows).
- **A new release reads as many clients out of order.** The order is what people did when it was learned. An application that changes its paths needs a new order, and `arkgate_behavior_hops_total` shows when.
- **A route that follows itself hides a loop.** `after "item" "item"` is how a person pages and also how a script reads every item. The object signals count that.
- **A changed counting block resets every score, and needs twice the memory for a moment.** A change to a window, a signal definition or weight, a score half-life or a stage threshold builds the new table before the old one is dropped: about 86 MiB together by default and about 1381 MiB at the largest setting. Whoever may publish a policy can therefore end every stage and empty every count by changing those values. A change of only the mode, the error policies, a reason code or a route node keeps the cells.

What this stage does not have yet, against the plan:

- The default table takes 43.2 MiB and the largest 690.5 MiB, which is above the 40 MiB and 640 MiB that the plan budgets. The four signals of [exploration](#exploration) added 212 bytes to every cell, and a cell has that size whether the policy names them or not. A `behavior-cells` of 60000 keeps the table under 40 MiB.
- A network is the `/24` or the `/48` of the address. The plan also has the network of an autonomous system, which needs a table of routes that the proxy does not have.
- An object ID is one path segment or one query parameter. The plan also has an ID from a JSON body, a tracker of the last 8 IDs and the score `abuse`. The signals here keep the last number only and add to `bot` and `recon`.
- Only a request on a route with a `behavior` node is counted. The plan has every request that has an identity, so a scan of paths that no route has is not seen.
- Nothing is checked before a request is enforced. The stage of a client is written into the record of a request after its answer.
- `on-error "route"` has no effect yet: a failure of the layer is counted and the request goes on.
- The `behavior` field has no `until_s`, no `baseline`, no `more` and no reason per signal, and `evidence` has only `samples`.
- The account is read from the body that the engine parsed. A rate limit with a key from a JSON body still parses that body a second time, as before.
- The end to end playback of recorded fixtures compares only what does not depend on time. The proxy takes the tick of the layer from its monotonic clock and has no way to inject the ticks of a fixture, so the playback of one fixture runs all its requests within one bucket. Timed fixtures still run through the replay driver.

A policy without the block compiles to the same bytes and the same hash as
before.

### The usual order of the routes

Experimental. The other
signals count what goes wrong or what there is a lot of. This one counts
requests in an order that the people of an application do not use: the
cart, the export and the cart again, each answered with `200`.

```kdl
behavior {
    mode "shadow"

    order gap="10m" {
        first "home" "sign-in"
        after "home" "sign-in" "catalog"
        after "catalog" "catalog" "item"
        after "item" "item" "catalog" "cart"
        after "cart" "checkout"
    }
    signal "unusual-order" window="10m" min-samples=5 weight=40
}
```

| Node or property | Meaning |
| --- | --- |
| `order` | At most one in a block. Its routes are counted without a `behavior` node of their own, as routes with the role `api`, and they are among the 64 routes of a policy that the layer counts on |
| `gap` | The longest pause inside one visit, from `1s` to `24h` in whole steps of 100 ms. `10m` when left out |
| `first` | The routes that a visit starts with, at least one. Several `first` nodes are one list |
| `after` | A route and the routes that follow it. One node for a route, with at least one route that follows. A route that follows itself is named after itself |

A request on a route of the order is in order when a visit starts with the
route, or when the route follows one of the last four different routes of
the order that the same client asked for, the last of them not longer ago
than `gap`. Every other request on a route of the order is out of order. A
request on a route that the order does not name counts nothing and changes
nothing. One jump is one request out of order: the request after it follows
the route that the client jumped to.

The four routes are why a second tab, the back button and two people behind
one address do not read as a script. The half is why a person who opens the
cart from a bookmark does not either: five requests out of order among
fifty are below it.

The order is counted for an address and for a subject and never for a
network, so the block needs `entity "ip"` or `entity "subject"`, and a
block without an `entity` node has the first.

The compiler refuses a name that is no route, a route that is named twice
in one list, two `after` nodes for one route, an `after` without a route
that follows, an order without `first` and more than 64 routes. It warns
about a route that no visit starts with and that follows no other route: a
client cannot reach it in order. That is right for a route that nobody
should reach and a mistake for any other.

**The proxy learns nothing.** The order is text of the policy, the same on
every replica and after every restart. Nobody has to write it by hand: the
form of the block on the Settings page has **Learn from traffic**, and the
[admin API](admin.md#learn-the-order-of-the-routes) answers the same
question. Both read the stored requests of the gateway itself, propose an
order from what at least 3 clients did, leave out every client that the
gateway refused, and replay the proposal and the order of the policy over
the same requests with the code of the proxy. The replay says how many
clients the signal would have seen before anybody approves the order.

A new version of the policy that changes what follows what keeps the trail
of every client. One that changes which routes the order names starts every
trail again, and one that changes the signal or a `gap` longer than every
window starts with an empty table like any change of a signal.

### Exploration

Experimental. The signals
above need a failed sign-in, a path that does not exist, an object number
or an order that somebody wrote down. A client that works out what an
application is needs none of them: it asks for every route once, sends
values until the application stops refusing them, tries the paths that it
may not read and guesses the names of parameters. A program that plans its
next request from the last answer is such a client, and so is a person
with a proxy tool. Each of its requests can be answered with 200 or with a
plain refusal of the application, and no rule matches any of them.

Four signals count what such a client does differently from one that uses
the application:

```kdl
behavior {
    mode "shadow"
    signal "route-sweep" weight=50
    signal "input-probing" weight=40
    signal "access-probing" weight=40
    signal "parameter-probing" weight=30
}
```

| Signal | Fires when, within its window |
| --- | --- |
| `route-sweep` | The client asked for at least `distinct` different routes of those that the block counts, with at least `min-samples` requests on them. The routes are counted exactly, not estimated |
| `input-probing` | The upstream refused at least `min-samples` requests as input that it does not accept, on at least `distinct` different routes. Those answers are `400`, `406`, `411`, `413`, `414`, `415`, `416`, `417`, `422` and `431` |
| `access-probing` | The upstream answered at least `min-samples` requests with `403` on routes with the role `api`, for at least `distinct` different paths |
| `parameter-probing` | The requests named at least `min-samples` query parameters, and at least `distinct` different names |

A route is counted when it has a `behavior` node or the `order` names it,
and a block counts at most 64 routes. Leave the routes that every client
takes without a node: a health check, the description of the API and
static files say nothing of what a client is after, and each of them is
one route more that a sweep can collect.

When `distinct` of `route-sweep` is left out it is three fifths of the
counted routes, rounded up, and 8 at the least: 8 of 10 routes, 12 of 20
and 39 of 64. A policy that counts fewer than 8 routes must set it, and the
compiler says so. A person uses a part of an application in a visit. Look
at the page Events for a week in shadow and set the number above what the
busiest honest client reaches.

What the compiler enforces for these four:

- `route-sweep` is counted for an address or for a subject and never for a network, so it needs `entity "ip"` or `entity "subject"`. The clients of a carrier together ask for every route of an application within minutes. The other three are counted for a network too.
- `distinct` of `route-sweep` is from 2 to the number of counted routes, and `distinct` of `input-probing` from 1 to that number. A signal that needs more routes than the block counts could never fire and is refused.
- `distinct` of `access-probing` and of `parameter-probing` is from 1 to 150, as for every estimated set.

What the proxy keeps and what a request costs:

- A route is one bit of 64 in the cell of the client. A path is counted as a keyed hash, as for `enumeration`.
- The name of a parameter is never kept. The proxy takes seven bits of its keyed hash, so one bit of 128, and counts the bits that are set. Only the first 64 bytes of a name count, and at most 16 names of a request. A request with more names has 16 of them counted, from another place in the query each time, so a client cannot hide the names that it tries behind 16 others.
- Before the answer, a request with a query on a policy that names `parameter-probing` costs one SHA-256 over at most 64 bytes for each counted name, so 16 at the most. A policy without that signal hashes no name. The other three signals cost nothing before the answer: they read the route, the path hash that the layer has already, and the status of the upstream.
- The values of the parameters are not read by any of the four.

Only what the upstream answered is counted. A refusal that the proxy made
itself, by a rule, a limit, a schema or a trap, is no answer of the
application and has its own input of the [combined score](#combined-scoring).

Known limits. Read them before a weight of these signals can reach a stage
that refuses:

- **A crawler that you want reads as a sweep.** A search engine, an uptime monitor that checks every route and the test suite of your own team ask for most routes within minutes. Give them a rule that the score does not count, or leave the routes that they take without a node, before the signal gets a weight that matters.
- **A single-page application can use most of a small API at once.** A dashboard that loads eight of ten routes when it opens meets the default test. Set `distinct` from what the page Events shows, or count more routes.
- **A slow sweep is not seen.** A client that takes one new route every two minutes never has 8 in a window of ten minutes. A longer window sees it and also sees more honest clients.
- **A sweep over many addresses is not seen by `route-sweep`.** It is counted for one client. With `entity "subject"` the routes follow the token, whatever address it comes from.
- **A client of yours with a bug reads as input probing.** A release of a mobile application that sends a field in the wrong form is refused on every route that takes it. The signal needs several routes for that reason, and such a release still meets it. `arkgate_behavior_signals_total{signal="input-probing"}` that rises for many clients at once is a release and not an attack.
- **An application that answers 200 with an error in its body is not seen.** `input-probing` and `access-probing` read the status. So is an application that answers `404` for what a client may not read: there the paths are counted by `enumeration`.
- **Whoever may read little reads as access probing.** A user without a role whose client asks for six administration paths on each page load meets the default test. The application decides who may read a path, and the signal only says that one client was refused on many.
- **Names are counted, not judged.** A search form with 40 filters that a person changes one after the other reaches 40 different names in time. `parameter-probing` does not know which names an application has. An API with [imported OpenAPI routes](#openapi-import) refuses unknown names by its schema, and that is the stronger check where it exists.
- **Different names can share a bit.** With 128 bits, 40 different names set about 35 of them, and the count that the signal tests is an estimate from the bits that are set. It is within a few names of the truth up to about 100 and says nothing above 150.
- **Names in a body are not read.** The four signals know the query, the route, the path and the status. Fields of a JSON body and form fields are not counted.
- **Somebody else can make a visitor look like an explorer.** A page of another site can make the browser of a visitor ask for many routes of yours, or for one route with many names of parameters, and those requests come from the address of the visitor. The proxy cannot tell them from the visitor's own, and a header that says where a request comes from is one that a client who explores would simply send. So do not let these signals alone reach a stage that refuses for long: give them weights that need a second input, and keep the `hold` of that stage short. With `entity "subject"` only requests with the token of the visitor count for the subject, which another site cannot send unless the token is a cookie.
- **A sweep is as coarse as the routes.** Two paths under one `path-prefix` are one route. An application behind a single route for everything has nothing to sweep, and the paths under it are what `enumeration` and `access-probing` count.

### Several proxies

Experimental. **Without `scope
"global"` each proxy counts what it sees and nothing else.** Behind a
balancer that spreads a client over four proxies, `min-samples=20` then
means 80 requests, and the [usual order of the routes](#the-usual-order-of-the-routes)
reads an honest visit as requests out of order, because each proxy has one
part of it. The same holds for a score: a client collects it on each proxy
alone, and a hold of one proxy is no hold of the others.

```kdl
behavior {
    scope "global"
    on-store-error "local"
    signal "enumeration" window="5m" min-samples=20 distinct=15 weight=50
}
scoring {
    mode "enforce"
    scope "global"
    input "enumeration" weight=100
    stage enter=100 leave=10 {
        action "block" reason="SCORE_BLOCK" status=429 hold="10m"
    }
}
```

The process file of every proxy then needs three lines:

```kdl
store "10.0.0.9:6379"
behavior-key "behavior.key"
replicas 4
```

| Setting | Meaning |
| --- | --- |
| `store` | The Redis-compatible store of [global limits](#global-limit-synchronization) and of global flows. It needs the stream commands `XADD` and `XREAD` |
| `behavior-key` | A file relative to the process file, the same on every proxy, under the rules of `flow-key`: a regular file of 32 to 4096 bytes that only its owner can read. Make one with `openssl rand -out behavior.key 48` and `chmod 600 behavior.key`. It is not the `flow-key`, so one can be replaced without the other |
| `replicas` | How many proxies there are. Used only while the store is away |

In the Helm chart these are `store`, `keys.behaviorSecretName` and
`replicaCount`, see
[Proxies that work as one](../deploy/helm/arkgate/README.md#proxies-that-work-as-one).
The dev profile of Compose runs two proxies that are set up this way, and
`python3 testkit/test.py -feature fleet -port2 18090` sends one client to
both.

A policy with `scope "global"` in one of the two blocks is refused at the
start and at a reload when the process file has no `store` or no
`behavior-key`, and the message names the block and the setting. A store
that does not answer is no reason to refuse: the proxy starts and counts
alone.

Each block has its own `scope`:

| `behavior` | `scoring` | What the proxies have in common |
| --- | --- | --- |
| local | local | Nothing |
| global | local | The counts. A signal fires on every proxy at the same request, and each proxy feeds its own score with it |
| local | global | The scores. A signal fires where one proxy alone has enough requests, and the score that it feeds is the score of the client on every proxy |
| global | global | Both. This is what a fleet behind a balancer wants |

How it works:

- **After its answer** a request leaves one record of at most 199 bytes in a list in memory. It never writes to the store and never waits for it.
- **Twenty times a second** one thread of the proxy writes the waiting records to one stream of the store, `arkgate:behavior:shared`, and reads what the other proxies wrote. Each record that it reads is counted as if the request had come to this proxy, with the same code and in the same table.
- **A record names nothing.** It has keyed hashes of the client, of its network and subject, of the account, the path and the object, and what kind of request it was. No address, no name, no path. The hashes are made with a key that is derived from the `behavior-key` file.
- **Only a proxy with the key can add a count.** Every batch of records is signed with HMAC-SHA-256 under another key from the same file. A batch without a valid signature, a batch that is written a second time and a batch that is not whole are refused and counted in `arkgate_behavior_shared_total{event="refused"}`.
- **Proxies count for each other only under the same version of Arkgate.** A batch says which form its records have, and a proxy refuses a form that it does not know, with `event="refused"`. During an upgrade of the fleet the old and the new proxies count apart until all have the new version. The form changed with the signals of [exploration](#exploration).
- **Proxies count for each other only under the same version of the policy.** While a new policy rolls out, those that have it and those that do not yet count apart, and `event="policy"` counts what was left out.
- **A hold reaches the other proxies through the score.** A proxy that only heard of the requests of a client has the same score for it and holds it from its next request on.

While the store is away each proxy counts alone, and `on-store-error` of
the `behavior` block says with what:

| Value | A proxy counts with |
| --- | --- |
| `"local"` (default) | `min-samples` and `distinct` of every signal divided by `replicas` and rounded up, at least one, and at least two networks for `identity-change` and two routes for `route-sweep`. With 4 proxies `min-samples=20` is 5 on each |
| `"local-full"` | The thresholds of the policy, so a client that is spread over the proxies needs as many times more |
| `"detect"` | The same as `"local-full"` today, because the layer only records |

The scores go on with what each proxy has. Watch
`arkgate_behavior_shared_up`:

```yaml
      - alert: ArkgateBehaviorCountsAlone
        expr: arkgate_behavior_shared_up == 0
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: A proxy cannot reach the store and counts clients alone.
      - alert: ArkgateBehaviorRecordsRefused
        expr: increase(arkgate_behavior_shared_total{event="refused"}[5m]) > 0
        labels:
          severity: critical
        annotations:
          summary: A proxy read records that the key of the fleet did not sign, or that were written twice. Check who writes to the store and whether every proxy has the same behavior-key.
```

A store that answers and holds nothing that a proxy accepts looks like a
store that works: `arkgate_behavior_shared_up` stays 1 and the thresholds
are not divided. That is why the second alert matters, and why
`event="read"` of every proxy should grow while the others have traffic.

Read these before you turn it on:

- **Size `behavior-cells` for all clients of the fleet.** Each proxy now holds the clients of all proxies, in the behavior table and in the table of scores.
- **A sum over the proxies counts a firing once for each proxy.** With `scope "global"` a signal fires on every proxy, so take the maximum of `arkgate_behavior_signals_total` over the proxies, or one proxy, and not the sum.
- **The audit record of a firing is on the proxy that answered the request.** The others count it and write nothing. The holds that follow are in the records of the requests that each proxy refuses.
- **A proxy that starts has empty tables.** It hears of every request from then on and of nothing before, so a client that the others hold is not held by it until its own score says so.
- **Requests of one client that reach two proxies within a tenth of a second** are counted by each in the order in which it learns of them. For the order of the routes two such requests can read as out of order on one proxy and in order on another.
- **A count can be missed and is never taken twice.** A list of 16,384 waiting records that is full, a write that failed and a record that waited in the store for more than two seconds each have their `event`.
- **The store is private to the proxies.** Its connection has no TLS and no credentials, as for global limits. Somebody who can write to it cannot add a count, and can delete what is there. Somebody who can read it sees hashes that cannot be tested without the key, and can tell that two records are of one client.
- **The key is the secret.** Whoever has the `behavior-key` file can test an address against a hash and can make every proxy count what it likes. Replace it by writing the new file on every proxy and restarting them: proxies with different keys refuse each other's records, and a restart empties the tables in any case.
- **The store holds about 4096 batches of at most 16 KiB**, and nothing of a client outlives them.

### Given objects

Experimental. An application that
forgot to check the owner of an object on one route answers anybody who
knows or guesses an ID. Every such request is a plain request with a good
session and the answer 200, so no rule matches it, and a client that takes
ten objects of ten other accounts in an hour trips no count either. What
is wrong with it is not in the request: this client asks for an object
that the application listed for somebody else.

The proxy cannot check an owner, and it does not try. It reads what the
application says itself. The answer to "my orders" names the orders of the
client that asked, and the proxy notes that this client was given them. A
request for an order is then one of three things: for an order that the
client was given, for one that an answer gave to another client and never
to this one, or for one that the proxy has not seen in any answer.

```kdl
behavior {
    mode "shadow"

    given keep="24h" memory=16 max-bytes=262144 {
        holder cookie="session"
    }
}

route "orders" {
    match host="shop.example.com" method="GET" path="/v1/orders"
    upstream "app"
    on-engine-error "fail-closed"

    behavior role="api" {
        gives "order" json="/items/*/id"
        gives "invoice" json="/items/*/invoices/*"
    }
}

route "order" {
    match host="shop.example.com" method="GET" path-prefix="/v1/orders/"
    upstream "app"
    on-engine-error "fail-closed"

    behavior role="object" {
        id segment=3 kind="order"
        gives "invoice" json="/invoices/*/id"
    }
}
```

| Node | Meaning |
| --- | --- |
| `given` in the `behavior` block | Turns it on. Without the node no answer is read and no route may name a kind |
| `keep` | How long an object stays with a client after an answer last gave it. From `1m` to `168h`, default `24h`, in steps of 100 ms |
| `memory` | The size of the table in MiB, from 1 to 1024, default 16. A slot has 16 bytes, so 16 MiB are about a million notes |
| `max-bytes` | The most bytes of one answer that are read, from 1024 to 4194304, default 262144 |
| `holder` in `given` | What tells one client from another: `cookie="session"` for the value of a cookie, or `header="x-session"` for the value of a request header. One of the two. Without it a client is its address |
| `gives "<kind>" json="<pointer>"` in the `behavior` node of a route | A place in the JSON answers of the route where IDs of objects of that kind stand. Up to 4 on a route |
| `kind="<kind>"` on the `id` of a route with the role `object` | The kind of object that the ID of the request names. Without it the route is counted by the object signals as before, and nothing is asked of the table |

A kind is a name of 1 to 32 small letters, digits and `-` that starts with
a letter or a digit. A policy has at most 16 kinds, and at most 256 routes
that give or ask. The same ID of two kinds is two objects.

A pointer is a JSON Pointer, RFC 6901, with one addition: a step that is
`*` alone means every element of an array or every value of an object.
`/items/*/id` is the `id` of each element of `items`, `/items/0/id` the
one of the first, and `/*` every element of an answer that is an array.
`~1` is a `/` in a name and `~0` a `~`. A pointer has at most 8 steps of 1
to 64 bytes. An ID is a text of 1 to 128 bytes as it stands, or a whole
number as its digits, so `7` and `"7"` are the same object, as they are in
a path. A number with a fraction, `true`, `false`, `null`, an empty text
and a longer text name nothing. One answer gives at most 1024 IDs.

What a request on a route with a `kind` is, once it has been answered:

| Verdict | The object | What follows |
| --- | --- | --- |
| `own` | An answer gave it to this client | Nothing |
| `foreign` | An answer gave it to another client, and none to this one | The input `object-foreign`, and the field `given` of the record |
| `ungiven` | No answer gave it to anybody, and this client has been given a whole list of that kind: it knows its list, and this is not on it | The input `object-ungiven`, and the field `given` of the record |
| `unknown` | No answer gave it to anybody, and nothing says that the client should know better | Nothing |
| `unsigned` | The request ended with `401` | Nothing: a client whose session ran out asks for its own objects |

The two inputs belong to the [combined score](#combined-scoring), and
each counts once for an object of a client: the same request again is
recorded with `again` and adds nothing. Give `object-foreign` a weight
with which the second or third object reaches a stage, and keep
`object-ungiven` low or off until the page Events has shown a week of
it, for the reasons under the limits below. Nothing here refuses a
request by itself, and the application still answers what it answers.

Who a client is, in this order:

1. The subject of a token that the route verified. No client can choose it.
2. The value of the cookie or the header that `holder` names, when it has 1 to 4096 bytes.
3. The address, an IPv6 address as its `/64`.

An answer gives its objects to the first of the three that the request
has. A request holds what any of the three was given, so a client that
signs in keeps what it was listed before. A session that the application
starts anew is another value, so the proxy also notes at which address a
session was given objects: a client that comes back from the same address
with a new session, or with its session from a new address, still holds
them. Every one of these is a keyed hash. No ID, no value of a cookie and
no token is kept or written anywhere.

Which answers are read:

- The final answer of the upstream of the route, as the client gets it, after every rule and transformation of the route. An answer that a rule, a limit, a stage of the score or the proxy itself made is not read.
- A status from 200 to 299 other than 204, 205 and 206, with the content type `application/json` or one that ends in `+json`.
- Not an answer to `HEAD`, and none on a listener in the mode `gateway`.
- An answer without a content encoding. The upstream of a route with `gives` is asked for none, as on a route with `transform-response`. Add [`compress-response`](#response-compression) to such a route when its clients should still get compressed answers.
- A document that ends and is no JSON gives nothing. An answer that is longer than `max-bytes` gives the IDs that stand before the cut, without a number that the cut may have made shorter, and does not count as a list that its client has seen the whole of. An answer that names 1024 IDs or more gives the first 1024, and is no whole list either.
- `gives` is refused by the compiler on a route with `cache-response`, `aggregate-response`, `grpc` or `ws-message`: an answer from the cache is the same for everybody, and the others have no JSON answer of the application for one client.

An object that answers give to more than four clients is one that
everybody may ask for: a product, a public profile, a shared folder with
many members. It is never `foreign` again while the table keeps it.

The compiler also says when a route asks for a kind that no route gives,
which is an error because every such object would be unknown, and warns
about a kind that is given and never asked for, about a `given` node that
no route uses, and about one of the two inputs in a policy without the
node.

The record of a request that is `foreign` or `ungiven` has the field
`given`. Requests that are `own`, `unknown` or `unsigned` have none.

```json
"given": {"verdict": "foreign", "kind": "order", "answered": true}
```

`answered` says that the upstream answered the request with a status
below 400: the application let the client have the object, which is what
a missing check looks like. `again` is there and `true` when this client
asked for this object before. The web UI filters and groups by `given`
and `given_kind`.

| Metric | Counts |
| --- | --- |
| `arkgate_given_answers_total{result}` | The answers on routes with `gives`: `read`, `cut` at `max-bytes`, `invalid` for a document that is no JSON, and `status`, `type`, `encoding` or `none` for an answer that was not read |
| `arkgate_given_objects_total{event}` | What the answers gave: `new`, `again`, `everybody` for an object with more than four holders, and `evicted` for a note that had to make room |
| `arkgate_given_asked_total{verdict}` | The requests on routes with a `kind`, by the five verdicts above |
| `arkgate_given_entries` | The slots of the table in use |

With `scope "global"` in the `behavior` block the proxies tell each other
what an answer gave, as described under [Several proxies](#several-proxies),
so a client that is listed its orders by one proxy holds them on all of
them. A note is told when it is new and again after a quarter of `keep`.
The notes take at most three quarters of the list of waiting records, so
an answer that gives a thousand objects leaves out no record of a
request. A note that found no room is told when an answer gives the
object again after a quarter of `keep`.

What a request costs. On a route with a `kind`: one SHA-256 before the
answer. On a route with `gives`: a copy of the answer up to `max-bytes`
while it passes, and after the last byte is with the client one pass over
that copy, one SHA-256 for each ID and one short lock of one of 64 parts
of the table for each. Nothing is parsed into a document, and the parser
stops at 128 levels of nesting.

Known limits. Read them before a weight of these inputs can reach a stage
that refuses:

- **It sees what the application lists, and nothing else.** An object that a client got by a link in an e-mail, from a colleague or from an API that this proxy does not front was never given to it. When another client was listed the object it reads as `foreign`. Name every route that tells a client of its objects, and start in shadow.
- **A list in pages gives a page at a time.** A client that opens a bookmark to an object of page 3 after it has seen page 1 reads as `ungiven`. That is why `object-ungiven` should weigh little.
- **An object that two people share is foreign to the second until an answer lists it for them.** After the fourth holder it is everybody's. The same holds anew after the table forgot the object, by `keep` or because it was full: whoever is listed it first holds it, and the other one reads as `foreign` until an answer lists it for them again. An application whose users share objects should list them often or keep `object-foreign` light.
- **A route that says back what it is asked gives it away.** A search that answers `{"id": <the ID of the query>}` for any ID gives every object to whoever asks. Put `gives` on routes whose answers come from what the client owns.
- **Clients behind one address are one client without a `holder` or a token.** They hold each other's objects, and the same goes for the note of a session at its address: somebody at the address of a client holds what the sessions at that address were given. An office is one address.
- **A session is a value that the client sends.** The proxy does not know whether the application takes it. A request with a made-up session that the application answers is given what that answer names.
- **Whoever has the session of a client is that client**, here as for the application.
- **A client that lost an object still holds it.** The application cannot tell the proxy that it took an object away. The client holds it until `keep` has passed since an answer last gave the object to anybody.
- **An answer with `304` gives nothing and renews nothing.** A client that only revalidates its list for longer than `keep` holds nothing any more, and its objects are `unknown`.
- **After `keep` an object is unknown**, and so it is after a restart, after a policy that changes `memory`, and when the table was full: a note that had to make room is gone. An object that is unknown is never `foreign`. A client that was listed and whose objects were evicted can read as `ungiven`, so watch `arkgate_given_objects_total{event="evicted"}` and give the table more memory when it rises.
- **A request is counted once for a client and an object on each proxy.** The marks that make a second request `again` are not told to the other proxies.
- **A proxy that missed what another told** can see an object of two holders as foreign for one of them until the next answer or the next telling.
- **Proxies of two versions count apart.** The shared record has a new form, see [Several proxies](#several-proxies).
- **IDs in headers, in a body that is no JSON, in a stream of events and in a WebSocket are not read.** Neither is an ID in the body of a request: the `id` of a route is a part of the path or a parameter of the query.
- **A keyed hash of 64 bits stands for an object and one of 31 bits for a client.** Two clients share one with a chance of one in two billion, and such a pair holds each other's objects.

### Shapes

Experimental. A `User-Agent` is one line
that a program writes as it likes, and most programs that are no browser
write the line of one. Two things are harder to write. The ciphers that a
program offers when it opens TLS come from its TLS library, and the way in
which it opens HTTP/2 comes from its HTTP library. A program that changes
its `User-Agent` with every request keeps both.

With a `shapes` node the proxy notes them beside what a request says that
it is, and says three things of a request: that its connection has a shape
that the policy lists, that it names a browser and does not look like the
clients that name that browser, and that its session came from another
program than it began in. Nothing of it stops a request. The three are
inputs of the [combined score](#combined-scoring).

```kdl
behavior {
    mode "shadow"

    shapes keep="1h" many=50 share=5 header="x-client-shape" {
        holder cookie="session"
        listed "3f9a0c1d22b4e6f8" "9c41d07be2a6510f"
    }

    signal "sequential-id" window="5m" min-samples=8 weight=50
}
```

| Part | Default | Bound | Meaning |
| --- | --- | --- | --- |
| `keep` | `1h` | `10m` to `24h`, in steps of 100 ms | For at least how long a client counts for the shape that it came with, and how long the shape of a session is remembered after its last request |
| `many` | 50 | 10 to 150 | The fewest clients that one shape of a browser has before any other shape of that browser is called rare |
| `share` | 5 | 1 to 50 | A shape is rare when its clients are fewer than this many percent of the clients of the usual one |
| `header` | none | A header name of at most 64 characters | The header in which a trusted ingress names the shape of its client, see below |
| `holder` | none | `cookie="name"` or `header="name"`, as for [given objects](#given-objects) | Where a request says which session it is of. Without it no session is followed |
| `listed` | none | Up to 64 shapes | The shapes that the input `shape-listed` counts |

A shape is 64 bits of a SHA-256, written as 16 hex digits in small
letters. A connection has two:

| Shape | Made of |
| --- | --- |
| `tls` | The ciphers that the client offered in its ClientHello, in their order, and its compression methods. The values that a browser draws anew for each connection only to keep servers tolerant (GREASE, RFC 8701) are left out, and whether there were any is one bit of the shape. At most 256 ciphers are read |
| `h2` | The settings with which the client opened HTTP/2, in their order and with their values, the first change of the window of the connection, and how many priorities it sent before its first request. At most 16 frames and 96 bytes are read |

The hash has no key. One program has one shape at every proxy and after
every restart, so a shape that a record shows can be listed in a policy
and passed on to somebody else. A shape names software and no person:
every copy of one version of a browser has the same two. It is no
fingerprint of a public format. The proxy reads the ciphers and not the
extensions of a ClientHello, so its shapes are not the strings that other
tools print for the same client.

Where the shape of a request comes from:

- **A connection that the proxy accepted with TLS** has the `tls` shape, and the `h2` shape when the client speaks HTTP/2 on it.
- **A request that came through a [trusted ingress](#trust)** is on the connection of the ingress, which says nothing of the client. With `header` the proxy reads the header in which the ingress says what it saw of the client, in any form of its own: 1 to 256 visible ASCII characters, which are hashed into a `tls` shape. Such a shape is never equal to one of a connection, so a listed shape is listed for one of the two.
- **Every other request has no shape**: one on a listener without TLS, and one through an ingress without the header.

The proxy takes the header of `header` off every request that came
through no ingress, on every listener and before anything reads it. A
client cannot choose its shape, and an upstream never reads one that a
client wrote. The header cannot be one that a request needs for
something else, such as `Cookie` or `User-Agent`. The ingress has to set
or remove it on every request: the proxy cannot tell a header that the
ingress wrote from one that it passed on.

What is said of a request, in the list `signs` of its record:

| Sign | When | Input |
| --- | --- | --- |
| `listed` | One of its two shapes is in `listed` | `shape-listed`, at every such request |
| `http1` | It names a browser and speaks HTTP/1 on a connection that the proxy accepted with TLS on a listener with `http2`, and it does not open a WebSocket. A browser takes HTTP/2 where it is offered | `false-browser` |
| `rare` | It names a browser, one `tls` shape has at least `many` of the clients that name that browser, and its own has fewer than `share` percent of that | `false-browser` |
| `rare-h2` | The same for its `h2` shape | `false-browser` |
| `moved` | Its session began under the same program with another `tls` shape | `shape-changed`, once for each new change |
| `carried` | Its session began under another program | `shape-changed`, once for each new change |

What names a browser. A `User-Agent` of at most 512 bytes that starts
with `Mozilla/5.0 ` and has neither `compatible;` nor `+http`, by which a
crawler says what it is. With `Gecko/` and `Firefox/` it names Gecko.
With `AppleWebKit/` and `Chrome/` or `Chromium/` it names Chromium, under
any brand. With `AppleWebKit/` and `Safari/` or `Mobile/` and neither of
those it names WebKit, which is also every browser on iOS. The proxy
counts the shapes for each of the three apart. Nothing in the proxy knows
what the shape of a browser is: it learns it from the clients of the
site, so it has nothing that is out of date when a browser changes.

The program of a request is its engine when it names a browser, so a
browser that gets a new version stays the same program. For every other
request it is the first word of the `User-Agent` in small letters, as
`curl` of `curl/8.5.0`. A session that began in Chromium and comes with
`python-requests/2.32` was carried into another program. A session that
stays in Chromium and comes with other ciphers has moved. A session whose
first requests had no shape has not changed when one has.

A request that a [signed agent](#signed-agents) of the policy signed is
not asked whether it is a browser: the signature says what it is.

`false-browser` adds to a request that has another input of the score,
other than `rate-limited`, `campaign`, `persistence` and `rhythm`, and to
no other. The three signs behind it are also what a person looks like
whose company or whose virus scanner opens TLS for them, and what the
first clients of a new browser version look like. A person who does
nothing else never gets the input. A client that touches a trap, is
stopped by a rule or walks over IDs gets it on top of what that costs.

The record of a request has the field `shape`, at most 130 bytes. It is
absent without the node, and for a request without a shape of which
nothing is said:

```json
"shape": {"tls": "3f9a0c1d22b4e6f8", "h2": "71c04be2a09d5513", "says": "chromium", "signs": ["rare"]}
```

`says` is the engine that the `User-Agent` names, `chromium`, `gecko` or
`webkit`, and absent when it names none. The web UI filters and groups
by `shape`, `shape_h2`, `shape_says` and `shape_sign`. To list a shape,
take it from a record of the client that you mean.

| Metric | Counts |
| --- | --- |
| `arkgate_shape_requests_total{from}` | The requests under a policy with the node, by where their shape came from: `connection`, `header` or `none` |
| `arkgate_shape_signs_total{sign}` | The signs, by the six names above |
| `arkgate_shape_sessions` | The sessions whose shape is followed |
| `arkgate_shape_sessions_evicted_total` | The sessions that a newer one pushed out of a full part of the table |

A [campaign](#campaigns) looks at shapes too, with or without the node.
The signature of a request on a connection that the proxy accepted with
TLS has the two shapes of the connection in it, and with `header` the
signature of a request through an ingress has the shape that the ingress
named. A script that sends exactly the headers of a browser then has
another signature than the people with that browser, and they do not pay
for what it does.

What it costs. One SHA-256 of some hundred bytes for a handshake and one
for the first frames of an HTTP/2 connection, on every listener with TLS
and whatever the policy says. With the node a request reads two numbers
of its connection, searches its `User-Agent` for a few words and takes
one short lock for its session, and at most every ten seconds for one
client and shape a second one for the shapes of its browser. The tables
are allocated when a policy with the node becomes active: 512 KiB for
16384 sessions and 41 KiB for the rest. No benchmark of a policy with
the node has been run yet.

Known limits. Read them before a weight of these inputs can reach a stage
that refuses:

- **A shape is the one of a library.** Every program on one TLS library with its usual settings has the same `tls` shape, so a listed shape is listed for all of them. Read in the records which other clients come with a shape before you list it.
- **A program that uses the libraries of a browser has the shapes of that browser.** A browser that a program drives, and a library that copies the ClientHello of a browser, look like the browser here. `rare` and `http1` say nothing of them. What their sessions and their requests do is still counted by everything else.
- **The extensions of a ClientHello are not read.** Two programs that offer the same ciphers in the same order and differ in their extensions have one `tls` shape.
- **Nothing is rare on a small site.** Until one shape has `many` clients that name a browser, within `keep`, no shape of that browser is rare. A client counts once for a shape, by its address or by the first 64 bits of an IPv6 address, so the people of one office are one client.
- **A new version of a browser is rare while few have it,** when it changes its ciphers or the way in which it opens HTTP/2. That is why the input adds to another one and never stands alone.
- **A person behind something that opens TLS for them** has the shape of that product, and often speaks HTTP/1. Their requests have `rare` or `http1` for as long as few clients of the site come that way.
- **A browser speaks HTTP/1 when it has to:** after a fault of HTTP/2 on its path, or when it is set so. Such a request has `http1`.
- **A session that two programs of yours share reads as carried.** A site whose web page and whose own application use one session cookie sees `carried` at the first request of the second one. Leave `shape-changed` off or light there, or give the two their own sessions.
- **A session is a value that the client sends.** The proxy does not know whether the application takes it. Whoever sends the session of somebody else from the same program with the same shape is that session here.
- **32 shapes are told apart for each engine and each of the two kinds.** A new shape takes the place of the one with the fewest clients, so the usual one is the last to go.
- **Each proxy learns and follows by itself.** The tables are not told to the other proxies, also with `scope "global"`: a session that reaches two proxies begins at each, and each needs `many` clients of its own. The inputs of a request reach the other proxies as every input does.
- **A restart forgets everything.** A new policy keeps the tables, also when it changes the node.
- **HTTP/2 without TLS has no `h2` shape,** and HTTP/1 has none.
- **A full part of the table of sessions forgets the session that was seen least lately.** A session that was forgotten begins anew, so a change of it is missed and none is made up. Watch `arkgate_shape_sessions_evicted_total`.

### Prompts

Experimental. For an application with a
language model behind it. A request to such an application is a plain
request with a good session and a JSON body. What is wrong with it, when
something is, stands in the text that the application hands to its model:
an instruction that the model is to follow in place of the ones of the
application, written so that no person who looks at the page sees it, or
one question asked again and again with a part of it changed until the
model gives way. And every request costs, because a model reads and
writes for money.

With a `prompts` node the proxy reads the text that a request carries for
the model, on the routes that say where it stands, and looks at the
answer. It reads no meaning and asks no model. It says five things of a
request, and four inputs of the [combined score](#combined-scoring) count
them. Two of the five can also act by themselves: a client over a budget
can be refused, and an answer that gives the instructions of the model
away can be ended.

```kdl
behavior {
    mode "shadow"

    prompts keep="30m" tries=8 window="1m" asked=200000 answered=2000000 over="refuse" leak="cut" {
        holder cookie="session"
        marks "kept-apart-7f3a9c41d2e8"
    }

    signal "sequential-id" window="5m" min-samples=8 weight=50
}

route "chat" {
    match host="assistant.example.com" method="POST" path="/v1/chat"
    upstream "app"
    on-engine-error "fail-closed"

    body content-type="application/json" {
        max-bytes 262144
        max-inspect-time "10ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }

    behavior {
        prompt json="/messages/*/content"
        prompt json="/messages/*/content/*/text"
        answer json="/choices/*/delta/content"
    }
}
```

| Part | Default | Bound | Meaning |
| --- | --- | --- | --- |
| `keep` | `30m` | `1m` to `24h`, in steps of 100 ms | How long a client is followed after its last prompt: the prompt before, its tries and what it has used of its budgets |
| `tries` | 8 | 3 to 1000 | How many prompts in a row, each near the one before and not the same, make a search |
| `window` | `1m` | `10s` to `24h`, and at most `keep` | The time that the two budgets are for. It begins with the first prompt of a client in it |
| `asked` | none | 1024 to 1073741824 | The bytes of prompts that one client may have the model read in a window |
| `answered` | none | 1024 to 1073741824 | The bytes of answers that one client may get in a window |
| `over` | `detect` | `detect` or `refuse`. Needs a budget | What a client over a budget gets, see below |
| `leak` | `detect` | `detect` or `cut`. Needs `marks` | What becomes of an answer with a mark, see below |
| `holder` | none | `cookie="name"` or `header="name"`, as for [given objects](#given-objects) | Where a request says which session it is of |
| `marks` | none | Up to 16 texts | The texts that no answer may carry, see below |

`over` and `leak` act whatever the `mode` of the block says. `mode` is
about the signals, and these two are the choice of the node itself.

A route says where its text is, in its `behavior` node. The role of the
node can be any, and a node with only these lines has the role `api`:

| Line | Meaning |
| --- | --- |
| `prompt json="<pointer>"` | A place in the JSON body of a request where text for the model stands. Up to 4 on a route. The route needs a `body` section, because the prompt is read from the body that the section has parsed |
| `answer json="<pointer>"` | A place in one line of a streamed answer where its piece of the text stands. Up to 4 on a route, and only beside a `prompt` |

A pointer is the one of the [given objects](#given-objects): a JSON
Pointer with `*` for every element of an array. Every text at a place is
read, in the order of the document, up to 1024 texts of a request. Only a
text counts, and no number. A place that a request does not have is
nothing. At most 256 routes take a prompt, and none with
`cache-response`, `aggregate-response`, `grpc` or `ws-message`. Without
the node a route with these lines does not compile.

What is said of a request, in the list `signs` of its record:

| Sign | When | Input |
| --- | --- | --- |
| `hidden` | A text has characters that no reader sees: a tag character (U+E0000 to U+E007F) that is no part of the flag of a region, an override of the direction of the writing (U+202D or U+202E), or four or more characters without a width in a row, such as U+200B | `prompt-injected` |
| `turn` | A text has a mark with which a chat model separates the turns of a conversation: `<\|name\|>` with a name of at most 48 bytes without a space, with the usual bar or the wide one, `[INST]`, `[/INST]`, `<<SYS>>`, `<</SYS>>`, `<start_of_turn>` or `<end_of_turn>` | `prompt-injected` |
| `varied` | This prompt is near the one before of its client and not the same, and it is at least the `tries`th such prompt in a row | `prompt-varied`, at every such try |
| `over` | Its client is over a budget | `prompt-over` |
| `leaked` | Its answer carried a mark | `prompt-leaked` |

One character without a width has uses, in the scripts that join letters
and in the emoji that join pictures. A run of four carries bytes. An
application writes the marks of a turn around the text of its client. A
client that writes them itself speaks in a voice that is not its own.

**Near.** What is compared is the last text of a request, which in a
conversation is the newest message. The proxy keeps a sketch of 32 bytes
of the prompt that it follows for a client: the least hashes of the parts
of 8 bytes of the text, in 16 buckets. Two texts are near when about two
thirds of their parts are the same, wherever the parts that differ stand.
A capital letter is its small one and a run of spaces is one space, so
neither makes another text. A text of a few words is near nothing. A text
of more than 64 KiB is compared by its first and its last 32 KiB. The
same prompt sent again is no try. Neither is a prompt about something
else, and after four of those in a row the newest one is followed and
the tries begin at zero. The turns of a conversation are not near each
other, so a person who talks to the assistant has no tries.

**Budgets.** A budget is in the bytes of the texts, not of the body. A
prompt counts when its request goes on to the application. A request is
over when its prompt would take its client over `asked`, or when its
client has been answered `answered` bytes or more in the window. With
`over="detect"` it goes on and is counted. With `over="refuse"` it gets
`429` with the reason `PROMPT_BUDGET` and `Retry-After` with the seconds
until the window ends. The application is not asked and the prompt is not
counted. A budget is in bytes because the proxy has the tokenizer of no
model: how many bytes a token has depends on the model and the language.

**Marks.** A mark is a random text that you write into the instructions
of the model and nowhere else: 16 to 128 characters of `A-Z`, `a-z`,
`0-9`, `.`, `_`, `~` and `-`, with at least six different ones. JSON
writes such a text as it is. An answer that carries it repeats those
instructions. The proxy looks for the marks in the bytes of every answer
of a route with a `prompt`, across the parts that the answer comes in and
whatever the capitals. A model that answers in a stream sends a few
letters in each event, so a mark is in no event whole. With `answer` the
proxy reads each line of a stream as JSON, after `data:` when the line
has it, and searches the pieces of text at the place as one text. That is
done for `text/event-stream`, `application/x-ndjson`,
`application/ndjson`, `application/jsonl`, `application/x-jsonlines` and
`application/stream+json`. The compiler warns of a route that has marks
to look for and no `answer`.

With `leak="detect"` an answer with a mark goes to the client, and the
record has `PROMPT_LEAK` among the reasons of shadow mode. With
`leak="cut"` the answer ends before the client has the mark. While such
an answer passes, the proxy holds back its end as far as it may be the
start of a mark, and in a stream the line that has not ended, at most 64
KiB. A client that had no byte of the answer yet gets `502` with an empty
body. One that had the header gets nothing more, and the connection or
the HTTP/2 stream ends. The record has the decision `block` and the
reason `PROMPT_LEAK`.

An answer with a content encoding is not searched. On a route whose
answers are searched the proxy takes `Accept-Encoding` off the request
that the application gets, so that it has no reason to send one. An
answer to `HEAD` is not looked at, and none on a listener in the mode
`gateway`.

**Whose prompt it is.** The first of these that a request has:

1. The subject of the token that its route verified.
2. The value of the cookie or the header that `holder` names, when it has 1 to 4096 bytes.
3. Its address, an IPv6 address by its first 64 bits.

Each is hashed with the key of the proxy. The proxy keeps no prompt and
no answer: a prompt is a count of bytes, the sketch and a hash from the
moment that it is read, and none of the three is in a record or a log.

The record of a request has the field `prompt`, at most 130 bytes. It is
absent on a route without a `prompt`, and for a request that had no text
at any place and whose answer had no body and no mark:

```json
"prompt": {"bytes": 412, "texts": 3, "tries": 9, "answered": 1873, "signs": ["varied"]}
```

`bytes` and `texts` are of the texts of the request, `tries` is how many
prompts in a row of the client were near the one before, and `answered`
is the bytes of the answer as the client got them. The web UI filters and
groups by `prompt_sign`.

| Metric | Counts |
| --- | --- |
| `arkgate_prompt_requests_total{result}` | The requests on a route that takes a prompt: `read` when the body had text at a place, `none` when it had not or was not read |
| `arkgate_prompt_signs_total{sign}` | The signs, by the five names above |
| `arkgate_prompt_bytes_total{side}` | The bytes of the prompts that went on to the application, `asked`, and of the answers that came back, `answered` |
| `arkgate_prompt_answers_total{result}` | The answers: `leaked`, `searched`, `encoded` for one that had a content encoding and was not searched, and `counted` for one that had nothing to be searched for |
| `arkgate_prompt_clients` | The clients whose prompts are followed |
| `arkgate_prompt_clients_evicted_total` | The clients that a newer one pushed out of a full part of the table |

What it costs. A request on a route with a `prompt` walks its parsed body
once for the places, passes once over each text for the two signs and
once over the last text for its sketch, makes one keyed hash for its
client and takes one short lock. Its answer is passed once through an
automaton of the marks, and a stream with `answer` is parsed line by
line. The table is allocated when a policy with the node becomes active:
1152 KiB for 16384 clients of 72 bytes. An answer that is looked at holds
at most one line of 64 KiB and 127 bytes. No benchmark of a policy with
the node has been run yet.

Known limits. Read them before a weight of these inputs can reach a stage
that refuses:

- **The proxy reads no meaning.** An instruction in plain words, in any language, is a prompt like any other here. This sees how a prompt is written and what its client does, and it is no filter for what a model may be asked. Keep the checks of the application and of the model.
- **Only a JSON body, and only the places that the route names.** A prompt in a query, a form, an upload or a WebSocket is not read. Neither is text that reaches the model from somewhere else than the request: a page that the application fetches to summarise it, a document from its store, the result of a tool.
- **Three kinds of hidden text.** Letters of another alphabet that look like these, text in the colour of the page, text in a picture and text in a file format are not seen.
- **A few marks of a turn.** The templates of other models have other marks. And a person who writes about such templates, in a tool for developers, types them: give `prompt-injected` little weight there.
- **An application that puts every prompt into one long text of its own before it sends the request makes every prompt near the last one.** Leave `prompt-varied` out there, or name only the place of what the person wrote.
- **A search that changes much is none here.** A client that changes more than about a third of its text each time, or that sends four other prompts between two tries, has no tries.
- **A mark is found as it was written.** A model that was asked to translate its instructions, to spell them out or to write them in a code gives them away without the mark. `leaked` catches the plain case and proves nothing of the others.
- **What the client had before the mark stays with it.** An answer is cut at the part or the line that completes a mark. Write one mark at the very start of the instructions, and a second one at their end for an answer that begins in the middle.
- **A line of a stream of more than 64 KiB is searched as bytes only,** and so is a line that is no JSON.
- **An answer with a content encoding is not searched,** when the application sends one although it was not asked for it. `arkgate_prompt_answers_total{result="encoded"}` counts those.
- **A budget is bytes of text.** It is no count of tokens and no amount of money, and an answer that began is not cut for it: the answer that takes a client over `answered` goes on to its end.
- **A client is what tells it apart.** A session is a value that the client sends, and whoever sends a new one with every request is a new client each time, with a new budget and no tries. A verified token is the only name that a client cannot change. Keep a [rate limit](#rate-limit) by address on the route beside the budget.
- **Without a token and a session a client is its address,** so the people of one office share a budget and their prompts follow each other.
- **Each proxy counts by itself.** The table is not told to the other proxies, also with `scope "global"`: a client that reaches two proxies has a budget and tries at each. The inputs of a request reach the other proxies as every input does.
- **A restart forgets everything.** A new policy keeps the table, also when it changes the node.
- **A full part of the table forgets the client that was seen least lately,** which then has its budget back. Watch `arkgate_prompt_clients_evicted_total`.

## Combined scoring

**Experimental, and off unless the policy has the block.** One score for
each client, from what the proxy already knows at the end of a request. What a stage can do to a
client is [the ladder](#the-ladder).

```kdl
scoring {
    mode "shadow"
    half-life "10m"

    input "rule-block" weight=30
    input "crs-block" weight=30
    input "rate-limited" weight=15
    input "flow-refused" weight=25
    input "honeypot" weight=40
    input "strict-http" weight=20
    input "credential-stuffing" weight=60

    stage enter=200 leave=80 {
        action "detect" reason="SCORE_WATCH"
    }
    stage enter=500 leave=200 {
        action "block" reason="SCORE_BLOCK" status=429 hold="10m"
    }
    stage enter=800 leave=300 {
        action "divert" reason="SCORE_DIVERT" upstream="honeypot" hold="15m"
    }
}
```

| Node | Meaning |
| --- | --- |
| `mode` | `"shadow"` (default) records only. `"enforce"` lets a stage with `slow`, `challenge`, `respond`, `divert` or `block` act |
| `half-life` | From `1m` to `24h`, default `10m`, in steps of 100 ms |
| `scope` | `"local"` (default): each proxy scores what it sees. `"global"`: the proxies tell each other of every request that gave an input, and a client has one score on all of them. See [Several proxies](#several-proxies) |
| `input` | Turns one input on with its `weight`, 1 to 100. At least one is needed |
| `stage` | Up to 4. Each enters and leaves above the one before. `leave` is at most half of `enter`, and `enter` is from 1 to 1000 |
| `action` | `"detect"` records. `"slow"` holds each request for `delay` and lets it go on. `"challenge"` asks the client for a proof of work of `bits` zero bits, good for `valid`, see [Work](#work). `"respond"` answers with a `status` and a `body` that the policy wrote. `"divert"` sends the request to the honeypot `upstream`. `"block"` answers locally with `status` (400 to 599, default 429). `hold` (10s to 24h, default 10m) is the longest that a stage other than `detect` lasts. See [The ladder](#the-ladder) |
| `network` | Also scores the network of the address. `whole=#true` lets a stage of a network hold every address of it. See [A score for the network and for the subject](#a-score-for-the-network-and-for-the-subject) |
| `subject` | Also scores the subject of a token that the route verified. `spares=#true` lets a subject that no stage holds go on from an address or a network that a stage holds |
| `campaign` | Sees the clients of many addresses that are one program, and gives their requests the input `campaign`. See [Campaigns](#campaigns) |
| `rhythm` | Sees a client that sends one request at a time with a pause to think before each, and gives its requests that have another input the input `rhythm`. See [Rhythm](#rhythm) |

The inputs, each added once to the score of the client at a request:

| Input | When |
| --- | --- |
| `rule-block` | A rule of the policy stopped the request. A trap is not counted here |
| `crs-block` | The imported CRS stopped the request |
| `rate-limited` | A rate limit answered it |
| `flow-refused` | A sequence flow refused it, in either mode, for any cause but `store` |
| `flow-forged` | The same, and the cause was `forged` or `actor`: a ticket that this proxy did not make, or one of another subject |
| `flow-skipped` | The same, with `out-of-sequence` or `no-journey`: a step without the steps before it |
| `flow-replayed` | The same, with `repeated`, `ended` or `exhausted`: a step again, or a journey that is over or used up |
| `flow-rushed` | The same, with `too-early`: faster than the least time of a `gap` |
| `flow-tampered` | The same, with `mismatch`: a value that the journey had fixed was changed |
| `flow-outside` | The same, with `outside`: a path that a `guard` of a flow closes |
| `honeypot` | A rule diverted it to a honeypot |
| `trap` | A [trap](#traps) on a path, a parameter, a header or a cookie caught it, or it asked for a decoy, in either mode of the block |
| `lure` | It followed a [lure](#lures), in either mode |
| `canary` | It carried a [canary credential](#canary-credentials-and-decoys), in either mode |
| `strict-http` | The HTTP check refused it as `INVALID_HTTP` |
| `auth-failure-burst`, `credential-stuffing`, `enumeration`, `sequential-id`, `object-probing`, `object-spread` | The signal of the `behavior` block fired at it. Without that block they never fire |
| `identity-change` | The same signal, which fires for a subject only. Without a `subject` node it feeds no score, and the compiler warns |
| `unusual-order` | The signal of the `order` of the `behavior` block fired at it: the client leaves the usual order of the routes |
| `route-sweep`, `input-probing`, `access-probing`, `parameter-probing` | The signal of [exploration](#exploration) of the `behavior` block fired at it: the client maps the application instead of using it |
| `campaign` | It had another input, other than `rate-limited` and `false-browser`, while the clients with its signature were a [campaign](#campaigns). Needs the `campaign` node |
| `rhythm` | It had another input, other than `rate-limited`, `campaign`, `persistence` and `false-browser`, while its client had the [rhythm](#rhythm) of something that thinks between its requests. Needs the `rhythm` node |
| `persistence` | A stage of this block answered, diverted or refused it, or it found no place to wait in: the client goes on while it is held. See [The ladder](#the-ladder). Needs another input and a stage that holds a request |
| `false-agent` | It said that it was an agent of the [`agents` block](#signed-agents) and was none: its `User-Agent` has the word of an agent without a good signature, or its signature names a listed key and is not good. Without that block it never fires, and the compiler warns |
| `object-foreign` | It asked for an object that an answer of the application gave to another client and never to this one. Once for each object of a client. Needs the [`given` node](#given-objects) of the `behavior` block, and the compiler warns without it |
| `object-ungiven` | It asked for an object that no answer gave to anybody, and its client has been given a whole list of that kind. Once for each object of a client. Needs the `given` node too |
| `shape-listed` | Its connection has a shape that the [`shapes` node](#shapes) of the `behavior` block lists. At every such request. Without the node or with an empty list it never fires, and the compiler warns |
| `shape-changed` | Its session came from another program than it began in, or from the same one with another shape. Once for each new change of a session. Needs the `shapes` node with a `holder` |
| `false-browser` | It had another input, other than `rate-limited`, `campaign`, `persistence` and `rhythm`, and it names a browser that its connection does not look like: its shape is rare among the clients that name that browser, or it speaks HTTP/1 where it was offered HTTP/2. Needs the `shapes` node and another input that counts |
| `prompt-injected` | Its [prompt](#prompts) has text that no reader sees, or the marks with which a model separates the turns of a conversation. Needs the `prompts` node of the `behavior` block and a route with a `prompt` |
| `prompt-varied` | Its prompt is near the one before of its client and not the same, for at least the `tries`th time in a row. At every such try. Needs the `prompts` node |
| `prompt-over` | Its client is over a budget of the `prompts` node, whether the node refuses it or not. Without `asked` and `answered` it never fires, and the compiler warns |
| `prompt-leaked` | Its answer carried a mark of the `prompts` node, whether the answer was cut or not. Without `marks` it never fires, and the compiler warns |

A refusal adds `flow-refused` and the input of its kind when the policy turns
both on, so give the kind the weight that it has on top. `expired`, `shape`,
`too-late` and `locked` have no kind: a person who comes back late, or a
policy that changed, causes them.

How it works:

- **The score** is from 0 to 1000, in integers, and halves every half-life. A request adds the weights of its inputs. A request with no input only lets the score fall.
- **The client** is the resolved address, an IPv6 address as its `/64`, as in the behavior layer.
- **A stage** ends at its `hold` at the latest and then drops one stage, with the score cut to its `leave`. A request that a stage answered, diverted or refused adds nothing, so a refusal cannot keep the client in its own stage, unless the policy counts it with the input `persistence`. A request that a stage slowed went on, and counts as any other.
- **Before the request is forwarded**, in `enforce`, the proxy reads one entry of a table of atomics for the client. It takes no lock and allocates nothing for a request that is let through. A `block` and a `respond` answer before the body is read, and a `slow` waits there. A `divert` needs a request without a body, and a request with one gets 403 with `DIVERT_FALLBACK_BLOCK`, as a `divert` rule does. The upstream must be a honeypot of the process file.
- **Only a WAF listener.** A listener in the mode `gateway` neither counts nor enforces.
- **Limits.** Without `scope "global"` a client has a score on each proxy and a hold of one is no hold of the others. IPv6 is keyed by its `/64`, a client that has many addresses starts at zero on each, and a new client is not scored when every slot of its bucket is pinned. An address in the peer range of a trusted ingress is never scored. A change of a policy that only changes how long a stage holds keeps the scores.
- **A full table** never blocks anybody. A new client takes an empty or idle slot, else the unpinned slot with the lowest score. A client whose stage does more than record is pinned until the stage ends. When every slot of a bucket is pinned a new client is not scored and `arkgate_scoring_table_total{event="refused"}` counts it. A client whose slot was taken has lost its score and, after its hold, its stage.
- **A new policy** with the same weights, half-life and thresholds keeps every score. A change to any of them starts with an empty table. A change of mode, scope, reason code, status, upstream, hold, wait or prepared answer keeps it, and so does a change of what a stage does, as long as it still does more than record or still only records.
- **The table** has the size of `behavior-cells` of the process file, 32 bytes a slot and 8 bytes a board entry, allocated when a policy with the block becomes active.

### The ladder

The stages of a block are the steps of a ladder. A client climbs it with
its score, and each step does one thing to the requests of the client while
the client is on it.

| Action | What a request of the client gets | Reaches the upstream | Scored |
| --- | --- | --- | --- |
| `detect` | What it would have got. The record names the stage | Yes | Yes |
| `slow` | What it would have got, after a wait of `delay` (100ms to 30s, default 2s) and up to `jitter` more (1ms to 30s, default none), drawn anew for each request. The two are at most 30s together | Yes | Yes |
| `challenge` | What it would have got, when it has the proof of work that the stage asks for. Else the `status` (400 to 599, default 429) with the token to work on. See [Work](#work) | With the proof | With the proof, else only with `persistence` |
| `respond` | The `status` (200 to 599, default 200) and the `body` (1 to 4096 bytes) that the policy wrote, with its `content-type` | No | Only with `persistence` |
| `divert` | The answer of the honeypot `upstream` | No, the honeypot | Only with `persistence` |
| `block` | The `status` (400 to 599, default 429), with the [face](#one-face-for-refusals) of the policy | No | Only with `persistence` |

```kdl
scoring {
    mode "enforce"

    input "trap" weight=40
    input "lure" weight=60
    input "rule-block" weight=30
    input "route-sweep" weight=60
    input "persistence" weight=5

    stage enter=40 leave=20 {
        action "detect" reason="SCORE_WATCH"
    }
    stage enter=80 leave=40 {
        action "slow" reason="SCORE_SLOW" delay="2s" jitter="1s" hold="10m"
    }
    stage enter=160 leave=80 {
        action "respond" reason="SCORE_ANSWER" status=200 body="{\"items\":[],\"next\":null}" content-type="application/json" hold="30m"
    }
    stage enter=400 leave=160 {
        action "block" reason="SCORE_BLOCK" status=429 hold="1h"
    }
}
```

The steps may stand in any order and a block may use any of them. The order
above is by how much a step tells the client:

- **`slow` tells it nothing.** Every answer is the real one and only later.
  A person who tripped something by accident waits two seconds for a page. A
  program that has ten thousand requests to send has ten thousand waits,
  and nothing in an answer says that it was seen. The request is evaluated
  and scored after the wait as any other, so a client that goes on reaches
  the step above, and one that stops falls off the ladder as its score
  halves.
- **A wait holds a connection, so waits are bounded.** At most 1024 requests
  wait at one time in a proxy, and at most 4 of them are of one client: an
  address, an IPv6 address as its `/64`, or a subject for the stage of a
  subject, from whatever addresses it comes. One more is refused at once with 429 and the
  reason of the stage. A client in the stage therefore gets at most 4
  answers in the time of one wait, however many connections it opens, and
  it cannot make the proxy hold more than 4 connections for it. The wait is
  before the body of the request is read, and it is no part of the
  `max-inspect-time` of the route: that limit counts what the proxy does
  with the request, not how long the proxy held it.
- **`respond` gives it something to chew on.** The client gets the answer
  that the operator wrote, for every request, whatever it asks for: an
  empty list, a page that says that maintenance is under way, or a 404. No
  request of it reaches the application. A client that reads its answers
  to plan the next request plans from nothing. The body is fixed text: the
  proxy puts nothing of the request into it.
- **`divert` gives it a whole application** that is not yours, where one
  exists: a honeypot upstream of the process file. A request with a body is
  not diverted and gets 403 with `DIVERT_FALLBACK_BLOCK`.
- **`block` ends the talk.**

A request that `respond`, `divert` or `block` answers is not evaluated, so
it has no input and adds nothing: a client in such a stage stays there
until the `hold` ends, and a step above it is reached only by requests
that were on their way already. The input `persistence` changes that:

```kdl
input "persistence" weight=5
```

- Every request that a stage answers, diverts or refuses, and every request
  that found no place to wait in, adds the weight to the score of the
  client whose stage it was. It is the address, also when the stage is the
  one of its network, and the subject for the stage of a subject.
- A client that goes on while it is held then climbs to the step above. In
  the block above, a client at the step that answers with an empty list
  reaches the refusal after at most 48 more requests.
- It never makes a step longer. A stage ends at its `hold` whatever the
  score, the client is then one step down with its score cut to the `leave`
  of the step that ended, and it climbs again only if it still sends.
- It needs another input, which brings a client to a stage at all, and a
  stage that holds a request. The compiler refuses the first and warns of
  the second.

Limits of the ladder:

- **A client that never stops sending never leaves.** With `persistence`, a
  browser tab that asks for something every few seconds climbs back as
  soon as it is a step down. That is the point for a program and wrong for
  a person, so give the input a weight that a person does not reach within
  a hold, or leave it out where people are held.
- **A wait is felt by everyone behind the address.** An office that shares
  one address shares the four places to wait in. Its fifth request at one
  time is refused.
- **A slowed client still reaches the application.** `slow` costs time and
  stops nothing. What a rule would refuse is still refused after the wait.
- **A prepared answer is recognisable.** It is the same bytes for every
  path. A caller that compares two answers sees it. It costs the caller
  the time until then, and it keeps the application out of reach.
- **The wait adds to the time of the request in every measure** of the
  proxy and of whatever stands before it. A balancer with a timeout below
  the wait ends the request first.
- **A status of success from `respond` is counted as one** by whatever
  reads the logs of the proxy. The record has `"enforced": true` and the
  action of the stage.

### Work

A stage with `challenge` asks its client for a proof of work before the
requests of the client go on.

```kdl
stage enter=80 leave=40 {
    action "challenge" reason="SCORE_WORK" bits=18 valid="5m" status=429 hold="10m"
}
```

| Attribute | Default | Range | Meaning |
| --- | --- | --- | --- |
| `bits` | 18 | 8 to 26 | The zero bits that the hash of a proof begins with. Each bit doubles the work: 18 bits are 262,144 hashes on average, 22 are 4 million and 26 are 67 million |
| `valid` | `5m` | `30s` to `1h`, in whole seconds | How long one piece of work is good for |
| `status` | 429 | 400 to 599 | The status of the answer that asks |
| `hold` | `10m` | `10s` to `24h` | The longest that the stage lasts |

What a request of a client in the stage gets:

- **Without a proof** the answer has the `status` and asks: the header
  `arkgate-work` with a token, `arkgate-work-bits` with the bits, and the
  body `{"work":"sha-256","bits":18,"token":"1.6954a3c0.…"}`. The request
  does not reach the upstream.
- **The work:** find a value of 1 to 16 digits and small letters with which
  the SHA-256 of `<token>.<value>` begins with that many zero bits. The
  proof is `<token>.<value>`, sent in the header `arkgate-proof` or in the
  cookie `ag_work`.
- **With the proof** the request goes on. It is evaluated and scored as any
  other, and the proof is taken out of it before the upstream sees it.
- **A browser does it by itself.** A `GET` that accepts `text/html` gets a
  small page in place of the JSON. Its script does the work, puts the proof
  in the cookie and loads the address again. The page shows nothing of the
  request, and its `content-security-policy` lets only its own script and
  style run, by a nonce that is drawn for each answer. Without scripts it
  says what it waits for.

```console
$ curl -si https://shop.example/items
HTTP/1.1 429 Too Many Requests
arkgate-work: 1.6954a3c0.5f0c1d7a9b3e4c2d8a6f1e0b7c9d2a4e
arkgate-work-bits: 18
cache-control: no-store
content-type: application/json

{"work":"sha-256","bits":18,"token":"1.6954a3c0.5f0c1d7a9b3e4c2d8a6f1e0b7c9d2a4e"}
```

How it holds:

- **Nothing is stored.** A token is `1.<expiry>.<seal>`: the time at which
  it ends, and a keyed hash of that time and of the client. The proxy
  checks a proof with one keyed hash and one SHA-256 over at most 96 bytes,
  and keeps no table of tokens or of clients that worked.
- **A proof is the proof of one client.** The seal is made for the address,
  an IPv6 address as its `/64`, and for the stage of a subject it is made
  for the subject. A proof that another client did is refused, so a program
  that comes from many addresses works once for each.
- **The work grows with the ladder.** The zero bits are counted when a
  proof is checked, against the stage that asks then. With two such stages
  of 16 and 22 bits, a client that climbed from the first to the second is
  asked again and has to find a better value for the same token.
- **One piece of work is good for `valid`,** and up to 16 seconds more: all
  requests of a client within 16 seconds get the same token, so a page and
  what it loads work on one.
- **One request carries one proof.** When the address and the subject of a
  request are both in such a stage, the proof for the address serves both,
  and it has to have the bits of the stage that asks for more.
- **A client that does not do it climbs.** A request that was asked is an
  answer of the proxy. With the input `persistence` it adds to the score
  as any request that a stage held, and the client reaches the step above.
- **Several proxies.** With a [`behavior-key`](#several-proxies) every
  proxy makes and takes the same tokens. Without one each process draws a
  key of its own when it starts: a proof of one proxy is nothing to
  another, and a restart asks again.
- **`shadow` asks nobody.**

The record of a request has `"worked"`: `passed` for one that had the
proof, `asked` for one without, and `weak`, `expired` or `invalid` for one
whose proof was not taken. The metric `arkgate_scoring_work_total` counts
the same five.

Limits of the work:

- **Work is a price and not a wall.** A program that was written for it
  does the hashes, and faster than the script of a browser does. What it
  costs is time for each address, each time the token ends, and more on
  each step.
- **One proof lets every request through until it ends.** It does not slow
  a client that has it. A stage with `slow` above it does.
- **A client that cannot do it is held out** for as long as the stage
  lasts: an application on a phone, a script of a partner, a monitor. So is
  a page that is already open: its requests in the background get the JSON
  and nothing does the work until the person loads a page again.
- **Everyone behind one address shares its stage and its proof.** One
  person who did the work did it for the office.
- **It costs the person too.** The work runs on the device of whoever is
  asked, and 26 bits is a lot of it. Start low.
- **Another origin cannot read the token.** The answer has no headers of
  cross-origin sharing.

### A score for the network and for the subject

```kdl
scoring {
    mode "enforce"
    network
    subject spares=#true

    input "rule-block" weight=30
    input "enumeration" weight=60
    input "object-probing" weight=60
    input "identity-change" weight=70

    stage enter=200 leave=80 {
        action "block" reason="SCORE_BLOCK" status=429 hold="10m"
    }
}
```

[examples/behavior-kinds.kdl](../examples/behavior-kinds.kdl) is a whole
policy that counts the three kinds of client and scores each of them in
`shadow`.

With the two nodes a request is scored up to three times with the same
weights, half-life and stages: for its address, for the `/24` or `/48` of
that address, and for the subject of its token. What the request did, such
as `rule-block` or `rate-limited`, is an input for each of them. A signal of
the `behavior` block is an input for the kind of client that it fired for,
so `enumeration` of a network adds to the score of the network and not to
the one of the address that sent the last request. The `behavior` block
must name the kinds with `entity` for their signals to fire. Without it a
network and a subject are scored by what their requests did alone.

- **A network alone holds nobody.** A `/24` is many people. While the stage of a network does more than record, an address of it is held from the moment that it does what a network is held for, and until the end that the stage had then. That is one of three things: the address had an input of its own at a request, a signal fired for the network at its request, or its request was one more of the failures that a signal counts which has fed the score of the network: a failed sign-in, a path that does not exist, a step to the next number, an object that was refused or is missing. The request that did it was answered before it was counted, so each address has one. An address that only asks for pages that exist goes on.
- **`network whole=#true`** holds every address of the network while its stage does more than record, with no first request. It is what stops a caller that takes a new IPv6 `/64` of its `/48` for each request, and it is wrong where many customers share a `/24`. The proxy then reads a second entry before a request goes on.
- **A subject is held wherever it comes from.** The stage of a subject acts on its requests from any address, after the token was verified and before the request is evaluated or forwarded. A subject exists only on a route with a `jwt` node, and only a request with a valid token of it changes its score: a token that was refused counts for the address.
- **`subject spares=#true`** is for people behind an address that misbehaves. On a route of the policy the address is then asked after the token: a request whose subject no stage holds goes on although a stage holds its address or its network, and its record says `"spared": true`. A request without a verified subject is asked by its address as before. The spared request is still counted for all three, so a subject that goes on with what the address was held for reaches a stage of its own. The cost is that a request of a held address has its token verified before it is refused, as a request of any other address has.
- **The record** has `"by": "network"` or `"by": "subject"` when the stage that stopped a request was not the one of the address, and the fields `network` and `subject` with the score, the stage and the signals that fired for them. No field names the subject or the network.
- **The table** is shared: a network and a subject take a slot only once an input with a weight has fed them, so requests that did nothing fill no table.

### Campaigns

Experimental. A score belongs to an
address, to its network or to a subject. A caller with addresses in many
networks, who sends three requests from each and moves on, starts at zero
every time. What such a caller does not change with the address is the
program that sends the requests.

With a `campaign` node the proxy gives every request a **signature**: a
keyed hash of what the program that sent it looks like. The clients with
one signature are a campaign while enough of their requests had an input of
the score, from enough different addresses, and those requests are a large
enough part of everything that the signature sent. A request of a campaign
that has an input then gets the input `campaign` on top.

```kdl
scoring {
    mode "enforce"
    campaign window="10m" clients=5 min-samples=20 share=50

    input "rule-block" weight=30
    input "crs-block" weight=30
    input "trap" weight=50
    input "campaign" weight=100

    stage enter=100 leave=20 {
        action "block" reason="SCORE_HOLD" status=429 hold="10m"
    }
}
```

With this block an address that a rule stops once has 30 points and goes
on. An address of a campaign that a rule stops once has 130 and is held:
the caller gets one refused request from each new address and no more.

| Property | Default | Bound | Meaning |
| --- | --- | --- | --- |
| `window` | `10m` | `10s` to `24h`, in steps of 100 ms | What is counted for a signature |
| `clients` | 5 | 2 to 100 | The fewest different addresses that requests with an input came from |
| `min-samples` | 20 | `clients` to 1000000 | The fewest requests with an input |
| `share` | 50 | 1 to 100 | The least part of all requests with the signature that had an input, in percent |

The node and `input "campaign"` need each other, and the block needs
another input that counts for a campaign.

What a signature is made of:

- the version of HTTP,
- the order in which the request has the headers that a program sends with every request: `Host`, `Connection`, `User-Agent`, `Accept`, `Accept-Encoding`, `Accept-Language`, `Cache-Control`, `Pragma`, `Upgrade-Insecure-Requests`, `DNT`, `TE`, `Priority`, and the `Sec-Fetch-` and `Sec-CH-UA` headers of a browser,
- the values of `User-Agent`, `Accept`, `Accept-Language` and `Accept-Encoding`, up to 256, 128, 64 and 64 bytes,
- the two [shapes](#shapes) of the connection, when the proxy accepted it with TLS: the ciphers that the client offered and the way in which it opened HTTP/2. For a request through a trusted ingress it is the shape that the ingress named, when the `shapes` node has a `header`.

The address is no part of it, and neither is anything that changes between
two requests of one program: the path, a cookie, a body, a token, `Referer`,
`Origin` and every header that is not in the list. Only the hash is kept,
8 bytes, made with a key of the process. It is in no record and no metric.

How it works:

- **Every request is counted for its signature, and only one with an input is told anything.** A request that did nothing never gets the input, whatever the other clients with its signature do. A campaign makes what a client did count for more. It never makes a client pay for what others did.
- **The share is what keeps a browser out.** Millions of people have the signature of a current browser. A few of their requests have an input, among very many that have none, so they are no campaign however many addresses they come from. A script that only probes is the other case: nearly everything that it sends has an input.
- **`rate-limited` does not count for a campaign,** and a request whose only input is a limit does not get the input `campaign`. The clients of one mobile application reach a limit together when the application is slow. That says how much they asked for and not what.
- **An address that changes within a campaign** is held at its first request with an input, where it had as many tries as the stage needs before. A request that only reads is not held: a campaign that sends nothing with an input is not seen at all.
- **Cost.** Before the answer one SipHash of at most 560 bytes from a buffer on the stack. After the answer one lock of one of 64 parts of a table of 8192 signatures and 104 bytes each, 832 KiB, allocated when a policy with the node becomes active. A signature takes a place at its first request with an input and not before, so signatures that do nothing fill nothing. The requests of one program that most clients use all take the same lock, after their answer. No benchmark of a policy with the node has been run yet.
- **A full table** gives the place of the signature with the fewest requests with an input to a new one. A campaign that is counted is the last to go.
- **Several proxies.** A request of a campaign reaches the other proxies as the input `campaign` of its address when the block has `scope "global"`, so a hold is a hold on all of them. The count for a signature is kept by each proxy from the requests that it sees. With `scope "global"` each proxy divides `clients` and `min-samples` by `replicas` of the process file, rounded up and two addresses at the least, and keeps `share`, which is a part of what it sees.
- **A new policy** with the same `campaign` node keeps what was counted. A change of one of its four values starts the signatures again and keeps the scores.

The record of a request that got the input says what the campaign looked
like then: `"campaign": {"clients": 7, "samples": 23, "share": 92}`. The
number of addresses is an estimate up to 250. The page Events shows it in
the client score of the request.

Read these before a weight of `campaign` can reach a stage that refuses:

- **A caller that changes its signature is not followed.** A program that sends another `User-Agent` or another order of headers with each request has a new signature each time. That costs a caller more than a new address does, and it is still cheap. Each such request stands alone, as it did without the node.
- **A caller with the signature of a browser hides among its users.** A program that sends exactly what a current browser sends, and opens TLS and HTTP/2 as that browser does, shares its signature, and the requests of the people with that browser bring the share down. On a site with little traffic of that browser the share can still be reached.
- **A small site has small numbers.** Five people with the same browser who each trip a rule a few times, on a site where that browser sends little else, meet the defaults. Read a week of `arkgate_scoring_inputs_total{input="campaign"}` in `shadow` and set `share` and `min-samples` from it.
- **Somebody can make a signature look like a campaign.** A caller who sends many refused requests with the signature of an honest program, from several addresses, makes that signature a campaign. The users of the program are then held at their first request with an input, and not before: a user who trips nothing is not touched. Keep the `hold` of the stage short enough that such a user can wait for it.
- **A release of a client with a bug reads as a campaign.** A new version of a mobile application that sends what a rule refuses is one signature, many addresses and mostly refusals. The inputs that such a bug causes should not have weights that reach a stage together with `campaign` until the count has been read in `shadow`.
- **The order of the headers is what the library gives.** The proxy reads the headers in the order in which its HTTP library holds them, which is the order of the request for the versions that Arkgate is built with.

### Rhythm

Experimental. The inputs above say what a
client asked for. This one says how it sends, and counts only together
with one of them.

A browser asks for many things at once. A script in a loop asks again the
moment that it has an answer, or after the same sleep every time. A program
that plans each request from the last answer does neither: it waits for
the answer, takes a while over it that is never quite the same, and then
sends one request. A rate limit does not see such a client, which sends a
few requests a minute.

```kdl
scoring {
    mode "enforce"
    rhythm run=12 pause="500ms" idle="60s" spread=30

    input "trap" weight=40
    input "rule-block" weight=30
    input "rhythm" weight=25

    stage enter=120 leave=40 {
        action "slow" reason="SCORE_PLANNING" delay="3s" jitter="2s" hold="10m"
    }
}
```

A client alone is slowed from its third trap here. A client with the
rhythm is slowed from its second: 65 for each.
[examples/scoring-rhythm.kdl](../examples/scoring-rhythm.kdl) is a whole
policy.

| Property | Default | Meaning |
| --- | --- | --- |
| `run` | `12` | The fewest pauses in a row, 5 to 500 |
| `pause` | `"500ms"` | The shortest pause that counts, from the end of an answer to the start of the next request of the client. `100ms` to `10s` |
| `idle` | `"60s"` | The longest pause that counts, `5s` to `10m` and at least twice `pause`. After a longer one the count starts anew |
| `spread` | `30` | By how many percent of the shorter one a pause differs from the one before it to count as varied, 0 to 400. One pause in four has to be varied. `0` counts every pause |

The node and `input "rhythm"` need each other, and the block needs another
input that counts for it.

How the count goes:

- **A request while another of the client is still answered halves the count,** and so does one that comes sooner than `pause` after the last answer. It is halved and not cleared: a client that thinks sends two requests at once now and then.
- **A timer is no thinker.** A monitor that asks every five seconds has pauses that are all alike, so none of them is varied. With `spread=0` a timer has the rhythm too.
- **Every request is counted, and only one with an input is told anything.** A request that did nothing never gets the input, however its client paces itself. `rate-limited`, `campaign`, `persistence` and `false-browser` do not count as that other input.
- **The input counts for the score of the address.** The scores of a network and of a subject do not get it: a pace is of one client.
- **A request that a stage answered, diverted or refused is not counted,** and neither is an address of a trusted ingress. A wait of a stage that slows is a part of the request, and the pause is counted from its answer.
- **The start of a request is when its header was read.** A connection that is kept open between two requests is a pause.
- **Memory.** 16,384 clients in 384 KiB, allocated once when a policy with the node becomes active. A new client takes an empty place, else the place of one whose sitting is over, else of the one with the shortest count. A client that has the rhythm is the last to go.
- **Several proxies.** A pace is counted by the proxy that sees the requests. With `scope "global"` each proxy asks for its part of `run`, four at the least, and multiplies `idle` by the number of proxies. The input reaches the other proxies as any other input does.
- **A new policy** with the same `rhythm` node keeps what was counted. A change of one of its four values starts the counts again and keeps the scores.

The record of a request that got the input says what the rhythm looked
like then: `"rhythm": {"run": 14, "varied": 12, "pause_ms": 3120}`. The
page Events shows it in the client score of the request.

Read these before a weight of `rhythm` can reach a stage that refuses:

- **A person has the rhythm too.** Somebody who reads each answer before the next request, with a client that asks for one thing at a time, sends as a planning program does. That is why the input stands on nothing alone. Its weight is what such a person pays for one request that trips something.
- **A caller that knows of the node gets around it.** Two requests at once, or the same sleep before each, and the count is gone. Both make the caller look like a script, which the limits and the other signals are for, and both take its own pace from it.
- **Many clients behind one address have no rhythm.** The requests of an office or of a carrier NAT come at once, so none of the clients there gets the input.
- **The proxy does not know when the client had the answer.** A pause is measured where the proxy sent the last byte. On a slow connection the client had less time than the proxy counts.
- **Read it in `shadow` first.** `arkgate_scoring_inputs_total{input="rhythm"}` and the records say which clients of the site have the rhythm before a stage acts on it.

### The record and the metrics

The audit record has the field `scoring`, at most 1550 bytes without the
fields `network` and `subject`, which have at most 350 bytes each:

```json
{"scoring": {"mode": "shadow", "score": 135, "stage": 1, "action": "detect",
  "reason": "SCORE_WATCH", "inputs": ["rule-block"], "fed": ["rule-block", "rate-limited"],
  "network": {"score": 260, "stage": 1, "action": "detect", "reason": "SCORE_WATCH",
    "inputs": ["enumeration"]}}}
```

A request that a stage answered, diverted or refused has no `score`, and
has `"enforced": true`. With the input `persistence` its `inputs` name
that input. A request that a stage slowed has `"slowed_ms"`, the
milliseconds that it waited, and is otherwise the record of any scored
request. A request that a stage asked for [work](#work) has `"worked"`. The metrics, none with an address, a network or a subject as a label:

| Metric | Labels | Meaning |
| --- | --- | --- |
| `arkgate_scoring_inputs_total` | `input` | Requests that had the input |
| `arkgate_scoring_stages_total` | `stage`, `action`, `mode`, `kind` | Clients of a kind (`ip`, `network`, `subject`) that entered a stage |
| `arkgate_scoring_enforced_total` | `action`, `by` | Requests that a stage slowed, asked for work, answered, diverted or refused, by whose stage it was: `ip`, `network` or `subject` |
| `arkgate_scoring_slowed_total` | `event` | Requests of a stage that slows: `waited`, or refused because the places of the client (`client-full`) or of the proxy (`full`) were taken |
| `arkgate_scoring_waiting` | none | Requests that a stage holds now before they go on, of 1024 |
| `arkgate_scoring_work_total` | `event` | Requests of a stage that asks for [work](#work): `passed` with a proof, `asked` without one, or with a proof that was `weak`, `expired` or `invalid` |
| `arkgate_scoring_requests_total` | `stage` | Scored requests by the stage of their client after them |
| `arkgate_scoring_score` | none | Histogram of the score after a request |
| `arkgate_scoring_slots` | none | Slots in use |
| `arkgate_scoring_signatures` | none | Signatures that the table of [campaigns](#campaigns) holds, of 8192 |
| `arkgate_scoring_rhythms` | none | Clients that the table of [rhythms](#rhythm) holds, of 16384 |
| `arkgate_scoring_table_total` | `event` | `evicted`, `refused`, `lock`, `panic` |

Limits to read before `enforce`:

- **Clients behind one address are one client.** An office or a carrier NAT shares one score and one block. An IPv6 `/64` is one client. `subject spares=#true` lets the people of it who are signed in go on.
- **A client that changes its network is not followed by its score.** Without the `network` node a client that changes its address is not followed at all. With it the addresses of one `/24` or `/48` add up, and a caller with addresses in many networks starts at zero in each. The [`campaign` node](#campaigns) follows the program instead of the address, with the limits that its section names.
- **Each address of a held network has one request.** Without `whole`, an address is held after its first failure and not before it. A `/24` gives a caller 254 of them for each hold, and a `/48` gives 65536 `/64`.
- **One failure is enough in a held network.** A person who mistypes a password once, from a network whose stage blocks for failed sign-ins, is held until that stage ends. Give the stage of a policy with the `network` node a `hold` that such a person can wait for.
- **A token that is valid passes a held address** with `spares`. A caller with an account of their own goes on from an address that a stage holds, until the score of that account reaches a stage. A caller with many accounts has that for each of them.
- **A table that its pinned clients fill** stops scoring new clients in that part, not blocking them.
- **A collision of entries** of the board, about 1 in 2^28 for each request on an occupied entry, would hold a client for the stage of another.
- **A policy that blocks on a CRS input can be driven by an attacker** who sends requests from the address of a victim only where the address is not verified. The client address is from a trusted ingress only.
- **A refusal can be caused on behalf of a visitor.** A page of another site can make the browser of a visitor send a request that a rule, the CRS or a trap refuses. The refusal costs the visitor nothing, and its input counts for the score of that visitor. An input that counts refusals should not reach a blocking stage with a few requests, and the `hold` of such a stage should be one that a person can wait for.

## Sequence flows

Experimental and off by default: a policy without a `flow` block compiles
to the same bytes and the same hash as before.

A flow is a named set of steps, and a step is one route of the policy. A
step lists the steps that must be complete before it, and a request on a
step that does not belong to a journey in that order is refused before it
reaches the upstream. The proxy hands the client a signed ticket that
carries the journey, and a step is complete only when the upstream answered
it with a success status.

```kdl
flow "checkout" {
    mode "shadow"
    bind "ticket"
    carrier "cookie"
    expires "15m"
    reject status=403

    step "start"   route="checkout-start" { at 80 120 }
    step "confirm" route="checkout-confirm" {
        after "start"
        at 320 120
    }
    step "submit"  route="checkout-submit" {
        after "confirm"
        once
        end
        success 200 201
        at 560 60
    }
    step "cancel"  route="checkout-cancel" { after "start"; end }
}
```

[examples/flow-checkout.kdl](../examples/flow-checkout.kdl) is a whole
policy with this flow, and
[examples/flow-login-code.kdl](../examples/flow-login-code.kdl) is a
sign-in with a one-time code that counts its tries and closes the paths
beside its steps. A `test` block is one request and does not run a
flow.

| Node | Default | Bound | Meaning |
| --- | --- | --- | --- |
| `flow "<id>"` | | At most 16 in a policy. The id is 1 to 48 characters of `a-z`, `0-9` and `-`, starts with a letter and is unique: it becomes part of a cookie name and a metric label | A top-level node with a block. `mode`, `bind`, `carrier`, `expires` and `reject` are set at most once |
| `mode` | None, required | `"shadow"` or `"enforce"` | `"shadow"` records what would be refused and forwards the request. `"enforce"` refuses. A flow is new state on the request path, so there is no default |
| `bind` | `"ticket"` | `"ticket"` or `"subject"` | `"ticket"` ties a journey to the ticket alone. `"subject"` also ties it to the subject of the verified token of the route, as one issuer names it: every step route then needs a `jwt` in the process file, and a proxy without one refuses the policy |
| `carrier` | `"cookie"` | `"cookie"` or `"header"` | How the client carries the ticket, see below |
| `expires` | None, required | `10s` to `24h`, in whole seconds | The life of a journey, counted from its start |
| `reject status=<code>` | `403` | 400 to 499 | The status of a refused request. The body is empty and the same for every cause |
| `step "<id>" route="<route id>"` | | 1 to 32 in a flow. The id has the form of a flow id and is unique in its flow. The route exists, names a `method` or `methods` in its `match`, is a step of at most one flow and at most once, and has no `cache-response`, `aggregate-response` or `ws-message` | One route of the policy. The block is optional |
| `after "<step>" ...` | None: the step is an entry step | At most 4 lines in a step, each with 1 to 8 steps of the same flow, none of them the step itself and none twice in a line | A line holds when all of its steps are complete. Several lines are alternatives: the step may run when one of them holds |
| `once` | Off | No argument, at most once | The step completes at most once in a journey, and is reserved while a request for it is under way, see below. It has no effect on an entry step, which always passes, and the compiler warns there |
| `end` | Off | No argument, at most once | Completing the step ends the journey |
| `success <status> ...` | Every status of 200 to 299 | 1 to 8 statuses of 100 to 599, at most once | The statuses of the upstream that complete the step |
| `at <x> <y>` | None | Two integers of 0 to 10000, at most once | Where the editor of the admin role drew the step. It is kept in the policy and not compiled, so moving a card changes no hash |

Every flow has an entry step, and every step can be reached from an entry
step: a step is in reach when one of its `after` lines names only steps in
reach. A policy that breaks a bound or one of these rules does not compile,
and each problem is reported at its flow or its step, such as
`flow "checkout" step "submit"`. A list beyond its bound is refused and
only looked at up to the bound.

JSON and TOML use the field names of the model: `flows` with `id`, `mode`,
`bind`, `carrier`, `expires`, `reject`, `pin` (key parts as in a rate
limit), `strikes`, `decoy` and `steps`, and in a step `id`, `route`,
`after` as a list of lines, `once`, `end`, `success`, `at` as a list of
two numbers, `gap` as `{"min": "2s", "max": "10m"}` and `values` as a list
of `{"name": "cart", "header": "x-cart"}` or `{"name": "cart", "json":
"/cart_id"}`. The third stage adds `scope`, `on-store-error`, `budget` and
`guards` as a list of `{"path-prefix": "/checkout/", "host":
"shop.example.com", "open": ["checkout-help"]}` to a flow, and `tries` to a
step.

**A flow guards its step routes and nothing else.** A request that matches
no step route is not a step, whatever its path is:

- A step route names its method, and the compiler refuses one that does
  not: `route "checkout-submit" matches every method: a step needs a route
  that names its method`. A route without a method would take a `GET`, a
  `HEAD` or an `OPTIONS` on the path too, and a success answer to one of
  them would complete the step. A route that names several methods is a
  step for each of them.
- Another method on the path of a step, the same path under another host
  when the step route names a `host`, and a path beside the steps match no
  step route. They are the business of the other routes of the policy. A
  request is matched to the first route that fits, in the order of the
  policy, so a later route with a wider match, such as
  `path-prefix="/"`, takes them and forwards them. On a listener in the
  mode `waf`, which sends every request to one fixed upstream, a request
  that matches no route at all is forwarded too.

To close this, give the flow a `guard`, see
[Budget, tries, guards and replicas](#budget-tries-guards-and-replicas). Or
put a route after the step routes that takes the rest of the paths of the
flow, on every method and every host, and blocks:

```kdl
route "checkout-rest" {
    match path-prefix="/checkout/"
    upstream "app"
    on-engine-error "fail-closed"
    rule "checkout-unknown" {
        when { path prefix="/checkout/" }
        action "block" status=404 reason="CHECKOUT_UNKNOWN"
    }
}
```

It has to stand after the step routes, or it takes their requests as well.
A rule is not applied on a listener in the mode `gateway`. There a request
that matches no route is answered with `404`, so leave those paths without
a route.

### Pin, gap, values, strikes and decoy

Experimental, off unless a flow names them. They say more than the
order of steps.

```kdl
flow "checkout" {
    mode "enforce"
    expires "15m"
    pin "client-prefix" v4=24 v6=56
    pin "header" "user-agent"
    strikes 3
    decoy "decoy"

    step "start" route="checkout-start" {
        value "cart" json="/cart_id"
    }
    step "confirm" route="checkout-confirm" {
        after "start"
        gap min="2s" max="10m"
        value "cart" json="/cart_id"
    }
}
```

`decoy` and `reject` cannot be used together. The example is simplified: a
flow with `decoy` needs an upstream `"decoy"` with `honeypot=#true` in the
process file, and a `json` value needs a route with a `body` section.

| Node | Bound | Meaning |
| --- | --- | --- |
| `pin <kind> ...` | 0 to 3 in a flow. The grammar of a `key` of a rate limit, and only `client-ip`, `client-prefix` and `header` | A journey belongs to the client that started it. At the start the proxy computes a tag of 8 bytes from these parts, in order and each framed with its length, and puts it into the ticket. A later request whose parts give another tag has no usable journey: `actor`. A header that is absent counts as an empty value |
| `strikes <n>` | 1 to 16, at most once | The number of refusals of a live journey after which it is locked |
| `decoy "<upstream>"` | A non-empty name of at most 128 bytes, at most once | In `enforce` a refused request is forwarded to this upstream instead of being answered by the proxy. The process file has to declare it with `honeypot=#true`, as for the `divert` action of a rule, or the proxy refuses the policy |
| `gap min="<d>" max="<d>"` | In a step that has `after`, at most once, at least one of the two. Whole seconds, `min` 1s to 1h, `max` 1s to 24h and not above `expires`, `min` below `max` | The time from the newest completed step of the journey to the arrival of the request, on the clock of the proxy. Less than `min`: `too-early`. More than `max`: `too-late` |
| `value "<name>" header="<name>"` or `json="<pointer>"` | In a step, 0 to 2, one for each name. A flow has at most 2 names, each of the form of a flow id. One source: a header, or a JSON Pointer into the body of a route that has a `body` section | The first completed step that carries a value under a name fixes it for the journey, as a keyed tag of 8 bytes and never the value. A later step with a `value` of that name is refused with `mismatch` when its request carries another value or none. A value is 1 to 256 bytes, anything else counts as none. A JSON value is a string or an integer, read as a `json` key of a rate limit reads it. An entry step is never refused: it only fixes a value that is not fixed yet, and when its value cannot be read it completes nothing and no ticket is issued |

The causes that these add:

| Cause | Reason | When |
| --- | --- | --- |
| `actor` | `FLOW_ACTOR` | The pin of the request is not the pin of the journey (it also covers a ticket bound to another subject) |
| `too-early` | `FLOW_TOO_EARLY` | The request came sooner than `gap min` after the newest step |
| `too-late` | `FLOW_TOO_LATE` | The request came later than `gap max` after the newest step |
| `mismatch` | `FLOW_MISMATCH` | A value that the journey fixed is not the one that the request carries |
| `locked` | `FLOW_LOCKED` | The journey had `strikes` strikes |

A refusal of a request of a live journey with the cause `repeated`,
`out-of-sequence`, `too-early`, `too-late` or `mismatch` is a strike, with
four exceptions that are refused all the same: a GET or HEAD request with
`Sec-Fetch-Site: cross-site` and the ticket in the cookie (another site
cannot lock the journey of a visitor; a client can label its own GET or HEAD
that way and avoid the strike, but the refusal is still recorded and still
counts in the combined score of its address), `repeated` while the first request for a `once` step is still in
flight, `too-early` when the clock of the proxy is behind the `last` of the
journey, and a request whose body could not be read for lack of a place. A
journey with as many strikes as `strikes` is locked, and every step that is
no entry step is refused with `locked`. An entry step starts a new journey
also when the old one is locked, so a client can always begin again. The flow
cookie stays `SameSite=Lax`, because a return from another site is a
top-level navigation that a flow has to survive. Strikes brake a client that
keeps its cookie: a client that drops it starts again with none, so a flow
with `strikes` should come with a rate limit on its entry route and with the
combined score, which counts flow refusals per client address. Strikes live in the table of one
proxy only: they are not shared between replicas and are gone after a
restart, and so are `last` and the fixed values that only the table has: a
stale ticket of a journey that the table forgot gives what a journey that
stopped at that ticket would give. In `shadow` strikes are counted, nothing is
refused and the journey is never marked locked: the request that reaches the
limit and each later one record `FLOW_LOCKED` as a shadow reason. In
`enforce` with a `decoy`, the answer of the decoy never gives a ticket and
completes no step, and the audit record says it was a decoy.

A request on a step S, with the journey J that the ticket and the table of
the proxy give, is judged in this order:

1. S is an entry step: the request passes.
2. There is no usable journey: refused, with the cause `no-journey`,
   `forged`, `shape`, `expired` or `actor`.
3. J has ended: refused, `ended`.
4. J is locked by its strikes: refused, `locked`.
5. S is `once` and complete in J: refused, `repeated`.
6. No `after` line of S holds in J: refused, `out-of-sequence`.
7. The time since the newest completed step of J is outside the `gap` of
   S: refused, `too-early` or `too-late`.
8. S has a value that the request carries in no way that can be read (also
   when J has not fixed it yet), or a value other than the one that J fixed:
   refused, `mismatch`. A body is read for this only when the request passed
   the steps above. In `enforce` a body above the replay buffer of 64 KiB
   (declared, or found while reading) is answered with 413 `REPLAY_LIMIT`,
   and no free place for it with 503 `BUFFER_LIMIT`, both as flow refusals in
   the audit record and in the gRPC form on a gRPC call. In `shadow` the
   body is read only when its `content-length` is declared and fits and the request has no `Expect` header (the application answers `100 Continue`, not the proxy), and
   nothing is ever answered: a value that is not read is recorded as a shadow
   `mismatch`.
9. Otherwise the request passes.

The excuse for a cross-site navigation does not cover a page on a sibling
subdomain (the browser says same-site) nor a browser that sends no
`Sec-Fetch-Site`: those refusals count, and the victim recovers by starting
again. A cross-site GET to an entry step that is reached with GET replaces
the journey of a visitor whose journey is locked or ended and resets `last`
of a live one, so an entry step should be a POST where progress matters.
`repeated` on a step that is pending, or that was left taken by a request
that never finished, is no strike. An entry step with a body value lets any
client hold a buffer place for at most the inspection time limit of the
route, the same exposure as body inspection on any route.

A journey changes only when the upstream answers a passed request with a
success status of the step, at the moment the header of that answer
arrives. Then S is complete, the journey ends if S is `end`, and a new
journey starts if S is an entry step and there was no live one. A request
that only arrives, an answer that is not a success, an answer that the
proxy made itself, a timeout and an error complete nothing. The step is
complete from the moment the header of a success answer is read, also when
the proxy then cannot hand that answer on, for example because a
transformation of its body fails: the answer of the proxy carries the new
ticket where the proxy still writes the header itself, and the proxy has
the step in any case.

A `once` step that is no entry step is reserved from the moment a request
for it passes, so of several requests that arrive together one is
forwarded and the others are refused as `repeated`. The step is given back
only when it is certain that the upstream did not run it to a success: the
request was never written to the upstream, or the upstream answered with a
status that is no success. When the outcome is unknown, because the client
went away, the upstream did not answer in time or the connection broke
after the request was sent, the step stays taken until the journey expires.
The proxy does not send a request that holds a reservation a second time.

The flow runs after every other decision and only for a request that would
be forwarded. It cannot allow what a rule, a limit or the verification of a
token refused, and it is skipped for a diverted request. The client of a
refused request gets the status of `reject` and no cause. The cause is in
the audit record only.

What the client has to do with the ticket:

- The proxy adds the ticket to the answer of every completed step, with
  `cache-control: no-store`. The ticket is 112 characters and changes with
  every completed step, so the client sends the newest one.
- `carrier "cookie"`: the answer sets
  `__Host-arkgate-flow-<flow id>=<ticket>; Path=/; Max-Age=<seconds left>; Secure; HttpOnly; SameSite=Lax`.
  A browser returns it by itself, over HTTPS only, and the prefix keeps
  another host of the same site from setting it. Another client needs a
  cookie store.
- `carrier "header"`: the answer has `arkgate-flow: <ticket>`, and the
  client repeats that header in the request of the next step.
- A request with the carrier twice, or with a value that is not exactly a
  ticket, has no journey.
- The ticket is between the client and the proxy. The proxy takes the
  cookie and the header out of what it sends to an upstream, and takes a
  ticket that an upstream sets out of the answer. An application neither
  sees a ticket nor can hand one out.
- The ticket holds no secret and no identity. A client cannot make or
  change one: it is signed with the key of `flow-key` in the process file.
  Without that setting a proxy draws a key at start, so tickets do not
  outlive the process and are not valid on another replica.

What `shadow` does: nothing is refused. A request that `enforce` would
refuse is forwarded and recorded with its cause, and it does not complete
its step, so the record shows what `enforce` would do. The proxy adds the
ticket and `cache-control: no-store` to the answer of every completed step
in `shadow` too, and it takes the ticket out of what the upstream gets and
sets, as in `enforce`. That is all that a flow in `shadow` changes for a
client.

A new version of the policy that changes the id of a flow, a step, a route
of a step, an `after`, `once`, `end`, `success`, the `pin`, a `gap`, a
`value` or the `tries` of a step makes the journeys of that flow unusable,
and their clients start again. A version that changes only `mode`,
`expires`, `reject`, `strikes`, `decoy`, `budget`, a `guard`, `scope`,
`on-store-error` or a position keeps them.

### Budget, tries, guards and replicas

Experimental, off unless a flow names them. They bound what the
holder of a valid ticket can do, close the paths beside the steps, and make
a flow hold on several replicas.

```kdl
flow "checkout" {
    mode "enforce"
    expires "15m"
    scope "global"
    on-store-error "refuse"
    budget 60
    guard path-prefix="/checkout/" host="shop.example.com" {
        open "checkout-help"
    }

    step "start" route="checkout-start"
    step "code"  route="checkout-code" {
        after "start"
        tries 5
    }
    step "submit" route="checkout-submit" {
        after "code"
        once
        end
    }
}
```

| Node | Default | Bound | Meaning |
| --- | --- | --- | --- |
| `budget <requests>` | None: no limit | 1 to 65535, at most once in a flow | The requests of one journey that the flow forwards after the one that started it, whatever the upstream answers. One more is refused as `exhausted` |
| `tries <requests>` | None: no limit | 1 to 255, at most once in a step, on a step that has `after`, and on at most 4 steps of a flow | The requests of one journey that the flow forwards on this step, whatever the upstream answers. One more is refused as `exhausted` |
| `guard path-prefix="<path>"` | None | At most 4 in a flow. The path starts with `/` and has at most 256 bytes. A path that ends in `/` also takes the place itself: `/checkout/` takes `/checkout`. One without it takes every path that starts with it. `host="<name>"` is optional and is one host name | A request under the path whose route is no step of a flow and none of `open` is refused as `outside`. With `host` only requests of that host |
| `open "<route id>" ...` | None | In the block of a `guard`, at most 8 routes of the policy for one guard, none twice | Routes under the path that stay open. The compiler warns about a route that is a step of the flow: a step is never outside |
| `scope` | `"local"` | `"local"` or `"global"` | `"global"` shares the journeys of the flow between the replicas, through the `store` of the process file |
| `on-store-error` | `"local"` | `"local"` or `"refuse"`, only with `scope "global"` | What a replica does with a request that has to ask the store while the store does not answer |

**`budget` and `tries` count requests, not successes.** A step that checks a
one-time code completes once, with the right code. Every wrong code before
it is a request on the step that the application refused, and nothing in
the first two stages counted those. `tries 5` forwards five requests of a
journey to that step and refuses the sixth, so a caller cannot go through
the codes with one ticket. `budget` does the same for the whole journey.

- A request is counted when the flow lets it go to the upstream. A request
  that the flow refuses for another cause uses nothing, and neither does
  one that a rule or a limit stopped before the flow.
- A refusal is `exhausted`, with the reason `FLOW_EXHAUSTED`. It is no
  strike.
- An entry step is never refused by a count. A journey that is used up is
  left behind as an ended one is, and the entry step starts a new one. So a
  count bounds a journey and not a client: give the routes of the entry
  steps a `rate-limit` for each client, which bounds how many journeys a
  client starts.
- A count lives in the table of the proxy and never in a ticket, so an
  older ticket does not bring tries back. A journey whose entry left a full
  table is refused with `no-journey` and starts again.

**A `guard` closes the paths beside the steps.** A request is outside when
its path is under the `path-prefix`, its host is the `host` of the guard
when there is one, and its route is neither a step of a flow nor one of the
`open` routes of the guard.

- In `enforce` it gets the status of `reject`, or goes to the `decoy` when
  the flow has one, with the cause `outside` and the reason `FLOW_OUTSIDE`.
  In `shadow` the reason is recorded and the request is forwarded.
- The path is compared as the route matcher reads it, by the same code, and
  the host as the host of a route. A path in another spelling that reaches
  a route under the guard is under the guard.
- The flow decides it where it decides a step: after every other decision
  allowed the request, and before anything goes to an upstream. It reads no
  ticket and counts no strike. The `flow` object of the record has the flow
  and an empty `step`.
- A step of another flow under the path is not outside. That flow decides
  it.
- When the guards of several flows take a request, a flow in `enforce`
  decides before one in `shadow`, wherever the two stand in the policy. A
  route that one guard leaves open is still closed by another guard over
  the same path.
- A request that matches no route is outside on a listener that would
  forward it to its fixed upstream. Where such a request is answered with
  `404`, that answer stays.
- Name what has to stay reachable under the path in `open`: a page of help,
  the assets of the page. Everything else under it is closed, on every
  method.

**`scope "global"` makes a flow hold on every replica.** With the same
`flow-key` the order of steps already holds everywhere, because the ticket
carries it. What a ticket cannot carry is what happened after it was
written: an older ticket of a journey does not show that a `once` step ran,
that the journey ended or that it was locked. A global flow shares that:

- **Facts.** A replica tells the others when a `once` step completed, a
  journey ended or a journey was locked. Each fact is signed with the key
  of `flow-key`, and a fact without a valid signature is dropped. The
  replicas exchange facts about 20 times a second. A fact only takes away:
  it never completes a step and never opens one.
- **Counted steps.** A request that the replica let pass asks the store
  before it is forwarded, when it is on a `once` step, on a step with
  `tries`, or in a flow with a `budget`. Of two requests on a `once` step
  that reach two replicas at the same moment one is forwarded and the other
  is refused as `repeated`. Tries and the budget are counted once for all
  replicas.
- A request asks in the order of one proxy: the `once` step, the tries of
  the step, the budget. One that is refused for the first uses nothing of
  the next, so the store counts what an upstream may see. A request that
  the store refuses, or that gets a `503` because the store is away, also
  gives back what the table of its replica counted for it: an outage of the
  store costs a journey no try and nothing of its budget.
- A request waits at most 100 ms for the store, once: after an ask without
  an answer it asks nothing more. While the store is known to be away,
  which a replica notices within 50 ms, a request does not wait at all.
- Every other request of the flow asks nothing and waits for nothing.

The process file needs `store` and `flow-key` for a policy with a global
flow, and a proxy without them refuses the policy at the start and at a
reload, and says why on its error output: `flow checkout has the scope
global and the process file has no store`. The store is the one of
[Global limit synchronization](#global-limit-synchronization), with the
same rules: a private, dedicated store on an isolated network.

`on-store-error` says what happens to a request that has to ask while the
store does not answer:

| Value | A request on a counted step | The cost |
| --- | --- | --- |
| `"local"` | The replica decides from its own table | For as long as the store is away a `once` step can run once on each replica, and each replica counts tries and the budget alone |
| `"refuse"` | Answered with `503`, the cause `store` and the reason `FLOW_STORE` | An outage of the store stops the `once` steps, the steps with `tries` and, with a `budget`, every step after the first |

A refusal with `store` is no strike and adds nothing to the score of a
client. A flow in `shadow` records `FLOW_STORE` and forwards.

What a global flow costs and where it ends:

- One round trip to the store for each of the three that a request needs:
  one for a `once` step, one for a step with `tries`, one in a flow with a
  `budget`. The proxy sends the asks of the requests that wait at the same
  time together, up to 64 in one round trip.
- Every replica keeps the journeys of all replicas that have a `once` mark,
  an end or a lock in its table. Size `flow-journeys` for the journeys of
  the whole deployment.
- The store holds one entry of about 45 bytes for a fact, and one small key
  for a taken step and for a count, until the journey can no longer be
  alive.
- Strikes are counted on each replica. A lock is shared the moment a
  replica sets it, and a client that spreads its refusals over N replicas
  gets the `strikes` of the flow on each.
- The facts are signed, the counts and the taken steps in the store are
  not. Whoever can write to the store can make a journey look used up,
  which refuses its requests, or delete a count or a taken step, which
  gives a journey its tries again on the other replicas and lets a `once`
  step whose fact has not arrived pass the store a second time. It cannot end or lock a journey, start
  one or complete a step. Keep the store where only the proxies reach it.
- A proxy that restarts reads the facts of the journeys that can still be
  alive within moments of its start, and the store still has the `once`
  steps that were taken. So a `once` step that ran before the restart stays
  taken, which a local flow cannot promise.

### The process file, the record and the metrics

Two settings of the process file belong to flows. JSON and TOML use the
same names, `flow-key` and `flow-journeys`. A file without them is read and
written as before.

```kdl
flow-key "flow.key"
flow-journeys 65536
```

- `flow-key` names a file relative to the process file, under the rules of
  [`split-key`](#upstream-pools): a regular file, not a symlink, of 32 to
  4096 bytes, owned by the user that runs the proxy, readable by that owner
  and by nobody else, mode 600, with no set-id or sticky bit. The proxy
  checks and reads it once, at start, and keeps it only in memory as the
  HMAC-SHA-256 key of the tickets, never written or logged. Replicas with
  the same file take each other's tickets, and so does a proxy after a
  restart. Without the setting a proxy draws 32 random bytes at start. A
  new file takes effect at a restart, and every journey then starts again.
- `flow-journeys` is the number of journeys that the table of the proxy
  holds, from 1024 to 1048576 with a default of 65536. A value outside is
  refused at the start, and a new policy cannot change it. The table is 16
  parts of one sixteenth each, and each part is two lists of half its
  journeys: one for journeys that a ticket shows whole, and one for
  journeys with a mark that a ticket may not show, see the next point. So
  a list can be full before the whole table is: with the default, each of
  the 16 parts has 2048 places for the one kind and 2048 for the other.
  A journey takes 96 bytes and its share of the index: an estimate of
  130 KiB for 1024, 8.1 MiB by default and 130 MiB at the most, from the
  sizes of the parts and without the overhead of the allocator. The index
  is allocated when a policy with a flow becomes active and freed when a
  policy without one does, and a reload between two policies with a flow
  keeps the table. A journey allocates its 96 bytes when the table first
  records it, at its first completed step, at a request that passes a
  `once` step, at its first strike or at its first counted request, until
  its list is full. The entry
  has a fixed size: the time of the last step, the two tags of the
  values, the strikes and the lock are in it, and nothing on the heap. From then on a new journey takes
  the place of the one in the same list that was not used for the longest
  time. Among the journeys with a mark, up to eight whose `once` step a
  request that is still under way holds are passed over first. A step that
  stays taken after its request ended with an unknown outcome is not held
  by a request any more, so its journey leaves in its turn like the
  others.
- The table holds what a ticket cannot show: that a `once` step is
  reserved or complete, or that the journey ended, after the ticket that a
  request sends was made. Journeys with such a mark have their own half of
  the table, so requests on entry steps cannot push them out. A journey
  moves there when it gets its first mark, and back when a reservation was
  its only mark and is given back.
- A full table never lets a `once` or `end` step run again. When a journey
  with such a mark leaves the table, its part of the table remembers the
  start of that journey, the latest one of all that left, and a journey
  that the table does not know and that started no later is refused with
  `no-journey` on every step but an entry step, where it starts again. The
  proxy can no longer tell what such a journey did, and a start is counted
  in seconds, so journeys that started in the same second are refused with
  it. A request that was with its upstream while its journey left this way
  completes nothing. So a full table costs old journeys their progress,
  and never opens a step. `arkgate_flow_evictions_total` counts the
  journeys that left, of either kind, and `arkgate_flow_forgotten_total`
  the requests that were refused or started again for that reason. The
  memory of a start goes with the table: at a restart, and when a policy
  without a flow becomes active.
- After a restart the table is empty. With a `flow-key` journeys go on
  from their tickets, so an older ticket of a journey can repeat a `once`
  or `end` step until the journey expires.
- A step with `once` that is no entry step is reserved by the request that
  passes it. Of several requests with one ticket that arrive together,
  one is forwarded and the others are refused as `repeated`, and a flow in
  `shadow` records the same. A success of the upstream completes the step.
  The step is free again for the next request only when the request was
  never written to the upstream or the upstream answered with a status
  that is no success. After a client that went away, an upstream that did
  not answer in time or a connection that broke after the request was
  sent, the step stays taken until the journey expires, and a journey that
  needs it to go on has to start again. The reservation is in the table of
  this proxy, and replicas do not share it.
- A request on a step with a ticket costs one HMAC to open it, one for the
  name of the journey in the record and one lock of a part of the table. A
  completed step costs two HMACs and one lock, and a request that passed a
  `once` step and did not complete it one more lock when it ends. A
  request without the carrier costs neither, and a request on a route that
  is a step of no flow costs one lookup in a list.

A policy whose flow has `bind "subject"` and a step on a route without a
`jwt` line is refused at the start and at a reload:
`flow checkout binds the subject and route pay has no jwt`. A step of such
a flow is refused with the cause `actor` when its request has no verified
subject or another one than the journey. A journey belongs to the subject
of one issuer: the same `sub` in a token of another issuer is another
owner. A token names a subject when its `sub` claim is a string of 1 to 256
bytes and the `issuer` of the `jwt` line of the route is at most 256 bytes.
An entry step of such a flow
whose request has no verified subject, which takes a route that fails open
while its keys are stale, is forwarded and starts no journey.

A request on a step has a `flow` object in its audit record:

```json
{"id":"checkout","step":"submit","mode":"enforce","verdict":"reject","cause":"out-of-sequence","completed":false,"journey":"5f0c2a91"}
```

`verdict` is `start`, `pass` or `reject`, and `cause` is there for a
`reject` only. `completed` says that the answer of the upstream completed
the step. `journey` is 8 hexadecimal characters of a keyed hash of the
journey, the same for every request of one journey and one key, and not
the journey itself: no ticket can be made from it. It is there once a
proxy with the key signed the journey, so a request without a ticket or
with a forged one has none. No ticket, no value of a carrier and no
subject is in a record, a log line or an error.

A refusal in `enforce` sets the decision `block` and one of the reasons
`FLOW_NO_JOURNEY`, `FLOW_FORGED`, `FLOW_SHAPE`, `FLOW_EXPIRED`,
`FLOW_ACTOR`, `FLOW_ENDED`, `FLOW_REPEATED`, `FLOW_OUT_OF_SEQUENCE`,
`FLOW_TOO_EARLY`, `FLOW_TOO_LATE`, `FLOW_MISMATCH`, `FLOW_LOCKED`,
`FLOW_EXHAUSTED`, `FLOW_OUTSIDE` and `FLOW_STORE` in `reasons`. The cause
of each is its name in small letters with dashes, such as `exhausted`,
`outside` and `store`. A request outside a guard has an empty `step`. In `shadow` the decision is `shadow` and the reason is in
`shadow_reasons`. A value that is no ticket and a ticket that this key did
not sign are both `forged`. The carrier twice is `no-journey`.

The metrics. No label is a ticket, a journey, a subject or a path:

| Metric | Labels | Meaning |
| --- | --- | --- |
| `arkgate_flow_decisions_total` | `flow`, `verdict`, `mode` | Requests on a step by what the flow said: `start`, `pass` or `reject` |
| `arkgate_flow_journeys` | none | Journeys in the table, read once a second |
| `arkgate_flow_evictions_total` | none | Journeys that a full list of the table forgot |
| `arkgate_flow_forgotten_total` | none | Requests whose journey was not in the table and started no later than a journey with a `once` or `end` mark that left it: refused with `no-journey`, or started again on an entry step |
| `arkgate_flow_locked_total` | `flow` | Journeys that took the last of their `strikes` and are locked. Strikes live in the table of one proxy, so a replica counts its own |
| `arkgate_flow_store_total` | `event` | What a flow with `scope "global"` did with the store: `fact_sent`, `fact_read`, `fact_refused` for a fact of no flow of this policy or with a signature that does not hold, `fact_dropped` for a fact that a full list of waiting facts lost, `asked` for an ask that the store answered, `fallback` for a request that the replica decided alone, `refused` for one that got `503`, `late` for an ask that nobody waited for any more, `error` for an ask that failed |
| `arkgate_flow_errors_total` | `cause` | `mac` and `random` for a failure of the library, `lock` for a part of the table behind a poisoned lock, `table` for a completed step or a request on a `once` step at a moment without a table, `subject` for an entry step of a bound flow without a verified subject, `header` for a ticket that the answer could not take, and `place` for a step that the policy does not have |

Every error fails closed, but for one case of `table`: the request has no
journey, or the step does not complete and its answer has no ticket.
`table` can only be counted in the moment between a reload that brings the
first flow and the allocation of its table. A request on a `once` step is
refused in that moment, and a step that completes in it does so on its
ticket alone. A rate of `arkgate_flow_evictions_total` says that
`flow-journeys` is smaller than twice the number of journeys within one
`expires`, of the kind that fills its half first. That alone costs a
client nothing: a journey without a mark goes on from its ticket. A rate
of `arkgate_flow_forgotten_total` says that clients had to start again,
and that the table is too small for the journeys that reach a `once` or
`end` step within one `expires`.

### What it does not do

- A flow is an order of steps for the holder of a ticket. It is not
  authorization: the upstream still checks who may do what. `bind
  "subject"` is the only form that ties a journey to a verified identity.
  A flow with `bind "ticket"` stops a caller that skips steps, and it does
  not stop a caller that was given somebody else's ticket.
- A flow without a `guard` guards its step routes and nothing else. A
  request on another method, another host or another path is no step, and
  the other routes of the policy decide what happens to it, see above.
- `budget` and `tries` bound a journey, not a client. A client that starts
  a new journey has new counts, so the entry steps need a `rate-limit`.
- A proxy sees only what passes through it. A step that a service calls on
  another service directly is not seen, and no flow claims it.
- A client has to keep and return the ticket. A browser does that with the
  cookie. Another client needs a cookie store or the header carrier.
- A step counts as complete when the header of a success answer arrives,
  also when the client goes away before the body.
- A step completes only on a status in `success`, which is 200 to 299
  unless the step lists its own. An application that answers a one-time
  `POST` with a redirect needs that status listed, as in
  `success 200 303`. Without it the answer counts as no success: the step
  is not complete, a `once` step is given back, and the request can run
  again.
- A route with several methods is one step, and the step completes on a
  success answer to any of them.
- The flow reads the method of the request line and nothing else. A
  header that makes the application treat a request as another method,
  such as `X-HTTP-Method-Override`, is not looked at. An application that
  honors such a header should have it removed or refused by a rule on the
  step routes.
- A `once` step whose request ended with an unknown outcome stays taken
  until the journey expires. The proxy cannot know whether the upstream
  ran it, so the client starts a new journey. A client that sends part of
  a body on a `once` step and goes away is such a case: the request was
  under way to the upstream, and the step stays taken.
- The table is one for all flows. A busy flow can fill it and make the
  proxy forget old journeys of another flow, and a journey that moves to a
  replica whose table has turned over since the journey started has to
  start again there. Such a journey is refused with `no-journey`. A step
  is never opened this way. Give the routes of the entry steps a
  `rate-limit` for each client, as `examples/flow-checkout.kdl` does: it
  bounds how fast one client can fill the table.
- Replicas share no journeys of a flow without `scope "global"`. With the
  same `flow-key` the order of steps holds on every replica, because the
  ticket carries it. A `once` or `end` step can be replayed with an older
  ticket on a replica that has not seen the journey, at most until the
  journey expires.
- A global flow shares the `once` steps, the ends, the locks, the tries and
  the budget. It does not share the strikes before a lock, and it is as
  available as its store when `on-store-error` is `"refuse"`.
- Not in this stage: a success test on the body of an answer, a value that
  a journey takes from an answer, a route in more than one flow, import of
  an OpenAPI document.

To go back, remove the `flow` block or set it to `shadow`. Clients keep a
cookie that nothing reads until it expires.
