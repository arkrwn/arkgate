# 0045. Response cache

- Status: Accepted
- Date: 2026-12-19

## Context

[Issue 175](https://github.com/arkrwn/arkgate/issues/175) lists a response
cache among the experimental gateway features, and section 14.4 of
[DESIGN.md](../../DESIGN.md) sets its frame: the WAF decides first, the key
is explicit, and an answer of the wrong kind is not stored.

A cache in front of an application adds two ways to hurt its users. With
poisoning, an attacker gets an answer stored that others then receive. With
deception, an attacker gets a private answer of a victim stored under an
address that the attacker can read. Both come from a cache and an
application that disagree about which requests are the same and which
answers are public. This decision therefore prefers a miss to a doubt.

## Decision

A route can store answers of its upstream in the memory of the proxy and
serve them again. It is off by default and experimental under
[release.md](../release.md).

```kdl
cache-response {
    ttl 60
    max-bytes 262144
    content-type "application/json"
    vary "accept-language"
}
```

- `ttl` is required, in seconds, from 1 to 3600.
- `content-type` is required, 1 to 8 media types without parameters.
- `max-bytes` is the largest stored body. It defaults to 262144 and is at
  most 1048576.
- `vary` names up to 8 request headers whose values are part of the key.

Only listeners in the mode `gateway` or `waf+gateway` cache, as with the
other gateway features.

### Order

Validation of the request, the identity, the WAF and the rate limits run on
every request, before the lookup. A blocked request never reaches the
cache, a hit is counted and audited like any request, and rules in shadow
mode see every request. A hit saves the upstream, not the inspection.

### Which requests take part

A request takes part when all of this holds. Any other request goes to the
upstream as without a cache, and its answer is not stored.

- The method is `GET`.
- It has no `Authorization` and no `Cookie`, and the route found no identity
  for it. There is no setting that changes this in the first version.
- It has no `Range` and no conditional header such as `If-None-Match`.
- Its path and query together are at most 8192 bytes.

`Cache-Control` and `Pragma` of a request are ignored. A client cannot ask
for a fresh answer, since that would let anybody keep the upstream busy.

### Key

The version of the policy, the name of the route, the host that the proxy
accepted, the path and the query as bytes, and the values of the headers in
`vary`.

Path and query are not normalized for the key. Two spellings that the
upstream may treat as one are two entries. That costs hits and cannot join
two requests that the upstream tells apart.

A new version of the policy starts with an empty cache, because the version
is in the key. That is also the way to empty it. There is no purge by
address in the first version.

### Which answers are stored

All of this must hold:

- The status is `200`.
- The media type is one of `content-type`. An answer of another kind under
  the same address is the mark of deception, and it is passed on unstored.
- The body is complete and within `max-bytes`.
- There is no `Set-Cookie`.
- `Cache-Control` has none of `private`, `no-store` and `no-cache`.
- `Vary` is absent or names only headers of `vary`. `Vary: *` is never
  stored.
- The body is not encoded. The upstream request carries
  `Accept-Encoding: identity`, as with a transformation.

An entry lives for `ttl`, or shorter when the answer says so with
`s-maxage` or `max-age`. `Expires` is ignored. An entry is never served
after its time, and there is no revalidation and no stale answer.

With response rules or a transformation on the route, the stored answer is
the one that the client got: after the rules passed it and after the
transformation. A blocked or refused answer is never stored.

### Limits

`cache-memory` in the process file of a proxy bounds all entries of that
proxy together, 64 MiB by default. When it is full, the entry that was used
longest ago goes. Each proxy has its own cache, and a restart empties it.

### What a hit looks like

The stored status, headers and body, with an `Age` header. Headers that
belong to one connection are not stored. The audit record gets a field
`cache`: `hit`, `stored`, `miss` or `bypass:<cause>`, and metrics count the
same.

### Storage

A store of its own in `arkgate-proxy`, not `pingora-cache`. The proxy
already holds a whole answer for response rules and transformations, the
order above and the key are the point of the feature, and `pingora-cache`
would be a new direct dependency whose fit for them has not been assessed.
The store sits behind a small interface, so that this can be decided again.

## Consequences

- Two requests that differ in a header outside the key get the same answer.
  An upstream that answers differently by such a header and does not say so
  in `Vary` can be poisoned through it. The check of `Vary` protects only
  with an upstream that is honest about it. The documentation has to say
  this, and `vary` has to list every header that the upstream looks at.
- Many misses for one address at the same time all reach the upstream. The
  first version does not join them.
- Hits are fewer than with a cache that normalizes addresses, serves stale
  answers or stores more statuses. Each of these needs its own decision.
- No answer for a signed-in client is cached, so the feature helps public
  and anonymous traffic only.
- Memory per proxy grows by up to `cache-memory`.
- The feature leaves the experimental state under the rules of issue 175:
  end to end tests that include poisoning and deception with local
  fixtures, a drill, a soak run, and a benchmark for policies without it.
