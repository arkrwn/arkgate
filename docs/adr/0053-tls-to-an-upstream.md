# 0053. TLS to an upstream

- Status: Accepted
- Date: 2026-12-20

## Context

Every connection from the proxy to an upstream is plain HTTP/1.1. That
holds while the upstream is on the same host or on a network that nobody
else can read. An upstream in another zone, behind a service mesh or at a
provider asks for TLS, and whoever sits between the two can today read
and change every request and answer.

TLS that does not verify its peer protects against nobody who can change
traffic. [docs/secure-coding.md](../secure-coding.md) therefore has no
setting that turns verification off, and this decision does not add one.

The proxy is built on Pingora 0.9.1 with OpenSSL. What that version does
was read in its source, in `pingora-core-0.9.1/src`:

- The name that is verified is the SNI of the peer, one value for both
  (`connectors/tls/boringssl_openssl/mod.rs`, lines 207 to 225).
- A peer with an empty SNI is not verified at all (same file, lines 200
  to 206).
- The key of the connection pool is a hash over the address, the scheme,
  the SNI, the verification settings and a `group_key`
  (`upstreams/peer.rs`, lines 777 to 791). The certificate authorities of
  a peer are not in it.
- The authorities of a peer replace the system roots for that connection
  (`connectors/tls/boringssl_openssl/mod.rs`, lines 164 to 170).
- The lowest protocol version of the connector is TLS 1.0 and no setting
  of a peer changes it (same file, lines 104 to 108).
- `connected_to_upstream` runs before a byte of the request is written,
  and a failure there drops the connection
  (`pingora-proxy-0.9.1/src/proxy_h1.rs`, lines 214 to 227).

## Decision

This adds to the upstreams of the process file. A file without the new
block behaves as before, byte for byte on the wire.

1. **Syntax.** An `upstream` of the process file can have a `tls` block
   with `server-name "name"`, which is required, and `ca "file"`, which is
   optional. JSON and TOML use an object `tls` with `server-name` and
   `ca`. The path is relative to the process file. Any other child or
   field is refused.
2. **Verification is always on.** The chain, the validity period and the
   name are checked on every handshake. There is no setting for less, not
   for a test and not for loopback. An upstream with a certificate of its
   own authority names that authority in `ca`. A setting that turns the
   check off is used once for a test and then stays, and an attacker in
   the path needs nothing else.
3. **The name.** `server-name` is the name that is verified and the name
   that is sent as SNI. It comes from the process file only: never from
   `Host`, never from any other part of a request, and never from a
   snapshot. It is a DNS name: 1 to 253 characters, labels of letters,
   digits and hyphens, no hyphen at an end of a label, no underscore, no
   wildcard, no trailing dot, and not an IP address. It is kept in lower
   case. An empty name is refused when the file is read and again when a
   connection is prepared, because Pingora would not verify such a peer.
4. **Host.** What the upstream gets as `Host` does not change: the value
   of the client, or `honeypot.invalid` for a decoy. An upstream that
   routes by `Host` and one that routes by SNI may so see two names. That
   is what an operator who fronts several names with one certificate
   wants, and the experimental `rewrite` of a route can set another
   `Host`.
5. **Trust.** With `ca`, only the certificates of that file are trusted
   for the upstream, and the system roots are not. Without it, the system
   roots as OpenSSL finds them are used.
6. **The CA file.** PEM only, a regular file of at most 65536 bytes with
   1 to 32 certificates. It is read at start, where a missing or broken
   file stops the proxy, and once a second after that, in the thread that
   reloads the policy. The kind of the file is asked by its path before
   it is opened, and again on the open handle, because to open a pipe
   waits for its other end without a limit. A link is followed. A file
   that is missing, too large, not PEM, empty or not a regular file is
   refused, the last good set stays in use, the log says so once
   for a series and the gauge `arkgate_upstream_ca_refused` of that
   upstream is 1. The process file itself is read at start only, as
   before.
7. **Protocol.** TLS 1.2 or 1.3, with ALPN `http/1.1` only. HTTP/2 to an
   upstream is out of scope. Pingora cannot set the lowest version for
   one peer, so the proxy checks the version of every connection to a TLS
   upstream before it writes a byte of the request, and closes a
   connection with less. A connection to a TLS upstream that carries no
   TLS state is closed the same way. The OpenSSL that is built in refuses
   TLS 1.0 and 1.1 at its default security level as well.
8. **Reuse.** A pooled connection is reused only for the same upstream,
   server name and set of authorities. Address, scheme, SNI and the
   verification settings are in the key of Pingora. The authorities are
   not, so the proxy sets `group_key` to the first 8 bytes of a SHA-256
   over the name of the upstream, the server name and the content of the
   CA file. A connection that was verified for one name or by one
   authority is so never used for another, and a new CA file takes
   effect for every new connection. Connections of the old set are not
   taken again and close when their idle time ends.
9. **Failure.** A handshake that fails, a certificate that is refused, a
   version below TLS 1.2 or an upstream that answers in plain HTTP is a
   502 through the existing error path with the reason
   `UPSTREAM_TLS_ERROR` in place of `PROXY_ERROR`. A diversion keeps its
   own answer, 403 with `DIVERT_FALLBACK_BLOCK`, and its record has
   `UPSTREAM_TLS_ERROR` as a second reason for the operator. A connect or
   a handshake that takes too long is `PROXY_ERROR`, because Pingora
   reports both as a connect that timed out
   (`connectors/tls/boringssl_openssl/mod.rs`, lines 250 to 258) and
   never produces its handshake timeout. Nothing is sent in
   plain: the scheme of a peer comes from the process file, and there is
   no path that tries again without TLS. The handshake shares the
   3 seconds of the connect deadline.
10. **Snapshots.** In this stage TLS is a matter of the process file. A
    snapshot has no field for it, so its format does not change and an
    older proxy reads it as before. An upstream of a snapshot is plain. A
    snapshot is refused as a whole, and the last good one stays, when one
    of its upstreams has the name of a file upstream with `tls`, also in
    another case or with spaces around it, or the IP address of one, on
    any port and also written as an IPv4 address inside IPv6. The admin
    role must not be able to move a TLS upstream, or a second name for its
    host, to where the proxy speaks plain. Carrying `server-name` in the
    snapshot would let whoever approves a policy choose the name that is
    trusted, and needs a decision about the format first.

    What remains: on a listener whose routes come from the snapshot, the
    admin role chooses which upstream a route uses. It can route to
    another plain upstream, of the file or of the snapshot, at another
    address. The proxy cannot know that two addresses are one host. TLS
    protects the connection to the upstream that is named. It is not a
    control on the admin role.
11. **Shared addresses.** Two upstreams of the file may have the same
    address when both have `tls`, their server names differ, and both are
    honeypots or neither is, as with several names behind one TLS
    endpoint. A honeypot never shares an address with an application.
    Every other pair with one address is refused as before.
12. **Every path.** One function builds the peer for an upstream, and it
    is the only place that does. It serves the proxy flow of Pingora,
    WebSocket tunnels through it, the fetch of a held answer, the cache
    and a diversion to a decoy. A decoy with `tls` is verified like any
    upstream.
13. **Records.** The audit record has no new field. A failure is the
    reason above, which `arkgate_decisions_total` counts. The new gauge
    is `arkgate_upstream_ca_refused{upstream}`. No certificate, key or
    path goes into a record, a metric or an answer.
14. **Later.** A client certificate for the upstream, HTTP/2 to an
    upstream, TLS settings in a snapshot and pinning one certificate are
    separate decisions.

## Threats

| Threat | Answer |
| --- | --- |
| Downgrade to plain | The scheme is fixed in the process file. No retry without TLS. A snapshot cannot take the name or the host of a TLS upstream, with the limit of point 10. A connection without TLS state is closed before the request |
| The name comes from the client | SNI and verification name are the configured value. No request value reaches the peer settings |
| A connection is reused for another name | The pool key has the SNI and the `group_key` of point 8 |
| The CA file is changed on disk | Whoever can write it decides whom the proxy trusts, as with the process file. Keep it writable by the operator only. A half written file is refused and the last good set stays, so replace it with a rename |
| A large or hostile chain | The file is bounded by point 6. The chain of the upstream is bounded by the limits of OpenSSL: its maximum certificate list size and its verification depth. Arkgate adds none of its own |
| Old protocol versions | Point 7 |
| A pipe or device as CA file | Point 6: refused before it is opened. Between the question and the open only somebody who can write the directory can change the file |
| Reload at a bad moment | A request keeps the set it started with. A swap is one atomic pointer. Old pooled connections are not reused |
| A slow handshake | The connect deadline of 3 seconds covers it |

## Consequences

- Rollback is to remove the `tls` block and start the proxy again. The
  upstream is then plain as before.
- A name that is not in the certificate, an expired certificate and a
  missing authority fail every request to that upstream with 502. That is
  the point, and the operator sees `UPSTREAM_TLS_ERROR`.
- OpenSSL matches wildcard certificates and falls back to the common
  name only for a certificate without DNS names. These are its defaults.
- A change of `server-name` needs a restart. A new CA file does not.
- The check of point 7 completes a handshake with an old version before
  it closes. No request data is sent on it.
- The pool key of Pingora is 64 bits wide. That is a property of the
  framework for plain upstreams too.
- The system roots were not exercised by a test, because a test must not
  leave the local setup. A test shows that a private authority is not
  trusted without `ca`.
