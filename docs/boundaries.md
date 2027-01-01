# Operating boundaries

What to know before you rely on Arkgate for something. The
[configuration reference](config-kdl.md) has the settings that these lines
name.

- **Identity.** Configure trusted ingress peers before relying on forwarded
  addresses. Public listeners require mutual TLS. Route JWT checks use
  RS256 and a local JWKS refreshed in the background. Applications remain
  responsible for authorization.
- **Bodies.** JSON and URL-encoded form inspection support explicit limits.
  Set route behavior for oversized and unparseable bodies. The current
  proxy replay buffer is 64 KiB. A diversion with a body falls back to a block.
- **Overload.** Past a limit on requests in inspection the proxy refuses new
  ones with 503 and `INSPECT_OVERLOAD` on a route that fails closed. A short
  stall of the machine can be enough for that. A fail-open route forwards them
  without inspection instead. Size it for half the held rate and limit
  connections in front of it, because open connections have no limit of their own.
- **HTTP/2.** Experimental and off by default. A TLS listener can set
  `http2=#true` to offer `h2` and `http/1.1` through ALPN, with bounds on
  concurrent streams, pending resets, header size and idle time. Cleartext
  listeners remain HTTP/1.1. See [listener settings](config-kdl.md#process-listeners). Each stream
  has its own head deadline. An incomplete head receives GOAWAY with
  `ENHANCE_YOUR_CALM` before the connection closes, while new connections and
  responses that already completed are unaffected.
- **WebSocket.** The handshake is inspected. The messages after it are
  inspected only on a route with an experimental `ws-message` block, see
  [WebSocket message inspection](config-kdl.md#websocket-message-inspection).
  Other protocol upgrades are not forwarded. A route that inspects responses
  forwards no upgrade.
- **Rate limits.** Local GCRA enforcement supports bursts and a retry delay.
  Optional Redis coordination is asynchronous and can admit excess requests.
  Read the [store failure semantics](config-kdl.md#global-limit-synchronization).
- **Recovery.** The file-mode proxy retains signed snapshots and a local
  signing key in its state directory. Restrict access to that directory.
  Geographic rules require matching operator-supplied MMDB files.
- **Observability.** JSON audit records on stdout include the request ID,
  the trace ID that the client got in `x-arkgate-trace`, policy generation, decision, matched rules, reasons and timing. The
  Prometheus listener binds to loopback. The dev container uses port 9090.
