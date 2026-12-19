# 0048. The cache takes only requests whose headers it knows

- Status: Accepted
- Date: 2026-12-20

## Context

[ADR 0045](0045-response-cache.md) keeps a request with `Authorization` or
`Cookie` out of the response cache, because an answer for somebody who is
signed in is theirs alone. A review of the code before it was used found
that this names two ways to be signed in out of many. An upstream may know
its client by `X-API-Key`, by a token in a header of its own, or by a
header that an ingress in front of the proxy sets. The answer for one
client would have been stored and given to the next one without the key.

The same gap lets a client change an answer for all. Upstreams build links
from `X-Forwarded-Host`, serve another address for `X-Original-URL`, and
take another method from `X-HTTP-Method-Override`. None of these is in the
key. Some upstreams also answer from the body of a `GET`.

The proxy cannot know which headers its upstream reads.

## Decision

This adds to ADR 0045 and takes nothing from it.

1. A request takes part only when each of its headers is in `vary` of the
   route, or is one of a fixed list that a plain fetch of a public address
   has: `Host`, `Accept`, `Accept-Encoding`, `Accept-Language`,
   `User-Agent`, `Referer`, `Cache-Control`, `Pragma`, `Connection`,
   `Content-Length`, `DNT`, `Priority`, `Upgrade-Insecure-Requests`, `Via`,
   `Traceparent`, `Tracestate`, `TE`, `Keep-Alive`, `Proxy-Connection`,
   the `Sec-Fetch-` headers, `Sec-CH-UA`, `Sec-CH-UA-Mobile`,
   `Sec-CH-UA-Platform`, `Sec-GPC`, `Sec-Purpose`, and the four about
   the address of the client, which the proxy removes or writes itself. `Origin`
   is in the list on a route with a `cors` block. Any other header is a
   bypass with the cause `header`.
2. A `GET` with a body is a bypass with the cause `body`: by a
   `Content-Length` other than `0`, by `Transfer-Encoding`, or by a body
   that was read, which over HTTP/2 needs neither header.
3. An answer is stored only when its end is known: one `Content-Length`
   that is a number, or chunks as the last transfer encoding. A directive
   of `Cache-Control` that is not written as the standard says, such as
   `no-cache; no-store`, keeps an answer out. An answer with `Content-Range`, with `private`,
   `no-store` or `no-cache` in `Surrogate-Control` or `CDN-Cache-Control`,
   or with a quote in `Cache-Control` is not stored.
4. An answer that its head keeps out of the cache is not held in memory
   for the cache.

## Consequences

- An operator who wants requests with a header of their own cached lists
  that header in `vary`. That is a decision by somebody who knows the
  upstream.
- Behind an ingress that adds headers to every request, such as
  `X-Forwarded-Proto`, the cache does nothing until those are in `vary`.
- An upstream that refuses a request by a header of the fixed list, such
  as `Sec-Fetch-Site`, does not see a hit. A route with such an upstream
  lists that header in `vary`.
- Still a matter of the upstream: an answer that depends on the address of
  the client or on a header of the fixed list without saying so in `Vary`.
  `vary "x-arkgate-client-ip"` makes the address part of the key.
