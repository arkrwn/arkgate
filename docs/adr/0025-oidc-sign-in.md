# 0025. OpenID Connect sign-in for the admin role

- Status: Accepted
- Date: 2026-12-16

## Context

[ADR 0022](0022-admin-role.md) identifies authors and approvers by name.
An identity provider can change an email address or reuse a display name.
The browser also leaves our site during sign-in.

## Decision

Allow one configured issuer alongside local accounts. Use the
[authorization code flow](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth)
with [S256 PKCE](https://www.rfc-editor.org/rfc/rfc7636#section-4.2).
Keep up to 16 pending attempts per peer address and 256 in total for
five minutes each. Reserve separate capacity for password checks.
Bind the state, nonce and verifier to a random HttpOnly, Secure, host-only
SameSite=Lax cookie. Consume the attempt before exchanging the code.
Only a consumed attempt can generate a failed sign-in audit entry.
Report failures using fixed diagnostic text on stderr without provider data.
Only the most recent attempt in a browser can complete. The normal session
cookie stays Strict. The callback always returns a successful browser to
the root of the admin UI.

Use explicit HTTPS endpoints and trust the configured CA bundle. Read
the client secret from a file. Send it only to the token endpoint using
client_secret_basic. Accept RS256 ID tokens with a known signing key,
the configured issuer, the client as sole audience, valid times and the
original nonce. Fetch keys on demand at most once per minute, including
after a failed fetch. Reject unknown keys and expired cache contents.
Bound replies to 256 KiB and five seconds of reading. Require a complete
declared length, a complete chunked message or a TLS close notification
for a reply without a length.

Use the prefix `oidc:` and the SHA-256 digest in lowercase hex of a compact
JSON array containing issuer and subject. Local names cannot contain a colon.
For audit display only, record the claimed subject and email or preferred
username. Remove control characters and keep up to 128 characters per field.
Map one signed string or array claim to configured group values. The
defaults are the role names. Ignore unrelated values and require a match.
Every authenticated identity can read. Every session
uses the same approval, audit and CSRF checks.

## Consequences

Roles stay fixed for the session. A removed person can keep acting for
up to 30 minutes after sign-in, even with constant activity. Restarting
the admin process revokes all sessions. Upstream logout is separate.
An operator must avoid giving the same human two distinct identities
that could together approve a change. A key rotation can delay new
sign-ins for up to one minute. Local accounts keep working during outages.
