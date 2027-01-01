# pingora-proxy 0.9.1 with one change

This folder is the crate `pingora-proxy` 0.9.1 as crates.io publishes it
(SHA-256 of the archive
`8e3d5670490740405ecc8c6f75c3fcbce4d24f7adaffb355ca44550e7918e358`, commit
`f86ffda5d3ae5c3baf5125682138b33b26c01b08` of
<https://github.com/cloudflare/pingora>), by Cloudflare, Inc. under the Apache
License 2.0 (`LICENSE`). Arkgate builds with it through `[patch.crates-io]` in
the root `Cargo.toml`.

Two things differ from the archive:

- `src/proxy_h1.rs` has the change below and a notice at its top
- This file was added

`../pingora-proxy-0.9.1-upgrade-race.patch` is the change as a patch, to read
it and to apply it to a fresh copy.

## The change

An HTTP/1 request with `Connection: Upgrade` has no body before the 101, so
the downstream half of the proxy sends the end of an empty body to the
upstream half. The upstream half waits for two things at once: the response
of the upstream, and what the downstream half sends. When the 101 was read
first, the end of that empty body came second, with the connection already
upgraded, and the rule "an upgraded request is terminated when either side is
done" closed both sides right after the handshake. Both were ready in the
same poll when the upstream answered within microseconds, and the choice
between them is random.

The end of the body before the upgrade is a `HttpTask::Body` with the end
flag. Everything that the client sends after the 101 is a
`HttpTask::UpgradedBody`. So the upstream half now tells the two apart: the
end of a `Body` after the upgrade does not end the connection, and the end of
an `UpgradedBody`, or a closed pipe, still does.

## To drop it

When a release of Pingora has the fix: remove this folder, the patch file,
the `[patch.crates-io]` blocks in `Cargo.toml` and `fuzz/Cargo.toml`, the
`vendor` lines of the two container build files, and run `cargo update -p
pingora-proxy` in both workspaces.

## To move it to another version

Unpack the archive of that version here, apply the patch file, and keep the
notice at the top of `src/proxy_h1.rs`. Check the SHA-256 of the archive
against `Cargo.lock` before the change of this folder.

## What it costs

`cargo deny` reads advisories for crates of a registry. This crate now comes
from a path, so an advisory for `pingora-proxy` is not reported by the tool.
The release checklist in `docs/release.md` has a line to look for one by hand.
