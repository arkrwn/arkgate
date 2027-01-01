# Releases

## Versions

Arkgate follows [Semantic Versioning](https://semver.org/). The crates, the
Helm chart and the image share one version.

Before 1.0.0 a new minor version may change the policy format, the process
files, the admin API or the stored state. The changelog then says what to
do. A patch version never needs a change on your side. Only the latest minor
version gets fixes.

## Experimental features

A feature that is marked experimental is off unless a policy or process file
turns it on, and its documentation says so. It can change or go away in any
release. It becomes a normal feature when it has end to end tests, limits for
everything that a client can make grow, a drill for its failures, and has run
in the soak test. Its name then stays the same.

The checks that protect traffic apply to experimental features too. A request
that the WAF refuses never reaches them.

## Updates

Releases can be skipped. Update the admin role first and the proxies after
it, because a proxy refuses a snapshot that it does not understand and keeps
the one it has.

## What is published

A version is published as the source in this repository, with a tag.
**No binary and no image is published yet.** Build the binary as the
[README](../README.md#build-it-from-source) shows, or let the
[Compose profile](../deploy/compose/README.md) build an image.

A build needs glibc 2.34 or later where it runs. OpenSSL is built into the
binary, because Pingora asks for that. An update of the system does not
change it, so a security fix of OpenSSL needs a new build of Arkgate.

## Dependencies

`cargo deny check` refuses known vulnerabilities, yanked versions, sources
other than crates.io, and licences outside the list in `deny.toml`. Run it
after you change a dependency. An exception needs a written reason. A
vulnerability in a dependency or in the base image is a reason for a patch
release.

`pingora-proxy` comes from `vendor/pingora-proxy`, not from crates.io:
[ARKGATE.md](../vendor/pingora-proxy/ARKGATE.md) in that folder says what
was changed and why. `cargo deny` does not report an advisory for a crate
from a path. **Before a release, look for an advisory for `pingora-proxy` by
hand** in the [advisory database](https://rustsec.org/packages/pingora-proxy.html)
and in the security advisories of the Pingora repository, and look whether a
new release of Pingora has the fix, so that the folder can go.
