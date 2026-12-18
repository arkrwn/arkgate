# 0032. Personal access tokens and API compatibility

- Status: Accepted
- Date: 2026-12-18

## Context

Programs need credentials that can be revoked independently without sharing
an operator's password or turning a browser session into a permanent grant.

## Decision

Local accounts may issue expiring, individually rate limited bearer tokens.
Store only a SHA-256 digest of a random 256-bit secret. Recheck the account
and credential generation on every request. OIDC grants expire separately
and cannot issue tokens. Journal issuance and revocation.
Per token, log use at most once per hour and scope refusals once per minute,
keeping those timers and the last use in memory.

Read is the default. Write adds proposals only, subject to the owner's roles.
Only people can decide proposals. Browser writes still require Origin and CSRF.

Once documented, the /api/v1 contract allows additive changes. Removing or
changing documented fields, behavior or authentication requires a new version.
MCP will use these same grants. ADR 0033 will specify the protocol revision.

## Consequences

A credential reset invalidates every token of that account. Programs must
keep the secret when issued and rotate it before expiry.
