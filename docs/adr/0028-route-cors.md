# 0028. Experimental CORS on a gateway route

- Status: Proposed
- Date: 2026-12-17

## Context

Browsers ask permission to read cross-origin responses. A preflight carries
the intended method and header names without the actual bearer token.
A proxy and an upstream can otherwise give conflicting answers.

## Decision

Only an explicit route cors block enables this experimental feature, and
only on gateway and combined listeners. Keep route selection unchanged.
Require OPTIONS when the route restricts methods. After strict HTTP checks,
only OPTIONS with Origin and Access-Control-Request-Method on such a route
skips JWT. Apply the request WAF and rate limits before answering it locally.
Never forward it, even on a failed check. Return 204 for a match and 403
otherwise. Other requests retain normal authentication and enforcement.

Use exact serialized HTTP(S) origins or a lone wildcard without credentials.
Bound each list to 32 entries of at most 255 bytes. Max age is in seconds,
from 0 through 86400. The same model serves all three formats.

On forwarded responses replace upstream Access-Control-* fields. Preserve
Vary and add Origin for exact lists even on a miss or absent Origin.
Preflights also vary on the requested method and headers.

## Consequences

CORS controls browser access to responses. It does not protect the upstream
from requests. WAF blocks and authentication errors stay outside CORS.
A WAF-only listener warns when it ignores CORS. The experimental syntax
and behavior can change or disappear in any release.
