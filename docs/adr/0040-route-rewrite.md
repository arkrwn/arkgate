# 0040. Request header and path rewrite on a gateway route

- Status: Proposed
- Date: 2026-12-18

## Context

A gateway often has to adapt a request before an upstream sees it: add a
trusted identity header, drop a client header, or move an upstream behind a
new path prefix. Doing this in the WAF would hide the original request from
inspection. Doing it before route selection would change which route and
which rule set apply. Both are unacceptable.

This record covers the first item of #175 after CORS: an opt-in,
experimental `rewrite` block on a route, for request headers first and the
upstream path second.

## Decision

### Configuration

KDL:

```kdl
route "api" {
    match path-prefix="/api"
    upstream "app"
    on-engine-error "fail-closed"
    rewrite {
        request-header "X-Forwarded-User" set="gateway"
        request-header "X-Client-Secret" remove
        host "api.internal"
        path strip-prefix="/api" prepend-prefix="/v2"
    }
}
```

The same model is available as JSON and TOML through the shared serde
model. `host` is optional. `path` is optional. A `rewrite` block without an
entry is refused.

### Order in the request pipeline

1. Strict HTTP validation and identity resolution, unchanged.
2. Route selection on the original request. A rewrite never changes which
   route matched.
3. JWT verification and the WAF and rate limit decision on the original
   request. Inspection always sees what the client sent.
4. The upstream request hook rewrites the copy that the upstream will
   receive. The response inspection path, which fetches the upstream itself,
   applies the same rewrite to its own copy.

The audit record describes the original request, before the rewrite.

### Header rules

- `set` replaces every existing value of that header with one value.
- `remove` deletes every value.
- Names are case-insensitive. A name may appear once per block.
- These names are always refused: hop-by-hop headers (`Connection`,
  `Keep-Alive`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`,
  `Trailer`, `Transfer-Encoding`, `Upgrade`), `Content-Length`, and any
  pseudo header such as `:authority`.
- `Host` is refused in `request-header`. Only the dedicated `host` entry can
  change it.
- Names that Arkgate writes upstream are refused: `x-arkgate-client-ip`,
  `x-forwarded-for`, `forwarded`, `x-real-ip`, `true-client-ip`,
  `cf-connecting-ip`, `cf-connecting-ipv6`, `x-client-ip` and the source
  header of each configured ingress. Identity resolution runs first, so a
  rewrite could otherwise override the client identity or be overwritten
  without a warning.
- A value with a control character, CR, LF or NUL is refused.
- At most 16 header edits, a name of at most 255 bytes, a value of at most
  1024 bytes, and 8 KiB in total. `host` is at most 255 bytes.

### Path rules

- `strip-prefix` removes an exact prefix from the start of the path, and
  fails the rewrite when the path does not start with it.
- `prepend-prefix` adds a prefix after stripping.
- The query string is untouched. The result must still start with `/`.
- Each prefix is at most 1024 bytes, must start with `/`, must not contain
  `..`, and the combined result is bounded to 4096 bytes.
- The path used for route selection, JWT and WAF never changes.

### Failure behavior

A rewrite that cannot be applied, for example a missing strip prefix,
answers 500 and records the reason in the audit record. It never falls back
to forwarding the original request.

## Consequences

Upstreams can rely on the rewritten request, while inspection, routing and
audit keep the client's view. Operators must not use this as an access
control: a removed header is still what the WAF inspected, and a set header
is not an authentication result. The feature is experimental and off by
default until the release notes say otherwise.

Header values live in the policy text. Every viewer of the web UI, the
version history, a proposal and the snapshot sent to proxies sees them. Do
not put credentials or other secrets in a rewrite. A future record can add
references to secrets if that is needed.
