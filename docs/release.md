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

## What a release contains

| Artifact | Content |
| --- | --- |
| `arkgate-<version>-linux-<arch>.tar.gz` | The binary for `amd64` or `arm64`, examples, and the licences of everything in it |
| `arkgate-<version>-linux-<arch>.cdx.json` | The components as a CycloneDX list |
| `SHA256SUMS` | Checksums of the files above |
| `ghcr.io/arkrwn/arkgate:<version>` | The same binaries in an image for both architectures |

The binaries need glibc 2.34 or later. OpenSSL is built into them, because
Pingora asks for that, and `arkgate-<version>-linux-<arch>.cdx.json` names its
version as `openssl-src`. An update of the system does not change it, so a
security fix of OpenSSL needs a new release of Arkgate.

## Verify

Files and image carry a build provenance attestation that names the commit
and the workflow. With the GitHub CLI:

```bash
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify arkgate-0.1.0-linux-amd64.tar.gz --repo arkrwn/arkgate
gh attestation verify oci://ghcr.io/arkrwn/arkgate:0.1.0 --repo arkrwn/arkgate
```

## Make a release

1. Set the version in `Cargo.toml` and `deploy/helm/arkgate/Chart.yaml`, run
   `cargo check` for `Cargo.lock`, and give the changelog a dated section.
   `scripts/check-release.py v<version>` compares all of them.
2. Merge that pull request and tag the commit on `main` with a signed tag:
   `git tag -s v<version> -m v<version>`.
3. Push the tag. The workflow checks the versions and the dependencies,
   tests the release build on both architectures, uploads the image, attests
   everything and leaves a draft release.
4. Try the artifacts of the draft, then publish it.

A run of the workflow without a tag does the same without any upload.

## Dependencies

`cargo deny check` refuses known vulnerabilities, yanked versions, sources
other than crates.io, and licences outside the list in `deny.toml`. It runs
for each change of a dependency and once a day. An exception needs a
written reason. A vulnerability in a dependency or in the base image is a
reason for a patch release.
