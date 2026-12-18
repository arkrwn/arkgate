# 0033. MCP on the admin HTTPS listener

- Status: Accepted
- Date: 2026-12-18

## Context

An agent should read the same state as a program and submit proposed changes
without receiving an operator's browser credentials or approval rights.

## Decision

Serve revision 2025-11-25 of the Model Context Protocol at `/mcp` using
[Streamable HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).
Use one JSON response per request. There is no event stream, resumable
session, server request or notification from the server.

Require a personal bearer token, including for initialization and discovery.
The tools form a fixed list. They use the API router, account roles, token
limits and audit rules in [ADR 0032](0032-access-tokens.md). Tool schemas
come from the same description as the web UI.

## Consequences

Clients configure a token out of band. They must treat returned values as
untrusted data. A proposal still needs a different person to approve it.
The admin process needs no additional listener, database or dependency.
