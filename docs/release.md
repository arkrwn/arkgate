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
| `arkgate-<version>-linux-<arch>.cdx.json` | The crates in the binary as a CycloneDX list |
| `arkgate-<version>-image-<arch>.cdx.json` | The packages of the image as a CycloneDX list |
| `release-metadata.json` | What the release was built from, see [below](#what-a-build-can-be-compared-with) |
| `SHA256SUMS` | SHA-256 checksums of the files above |
| `ghcr.io/arkrwn/arkgate:<version>` | The same binaries in an image for both architectures |

The binaries need glibc 2.34 or later. OpenSSL is built into them, because
Pingora asks for that, and `arkgate-<version>-linux-<arch>.cdx.json` names its
version as `openssl-src`. An update of the system does not change it, so a
security fix of OpenSSL needs a new release of Arkgate.

## Verify

No signing key is stored anywhere. The release workflow proves to Sigstore
that it is this workflow at this tag, gets a certificate that lives for
minutes, and the signature is written to a public log. So each check below
asks who signed, not only whether a signature is there.

The checksums show that a download is complete. They come from the same page
as the files, so they say nothing about who made them:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

Every file of a release, also `SHA256SUMS`, the CycloneDX lists and
`release-metadata.json`, and the image carry a build provenance attestation
that names the commit and the workflow. With the GitHub CLI:

```bash
gh attestation verify arkgate-0.1.0-linux-amd64.tar.gz --repo arkrwn/arkgate \
  --signer-workflow arkrwn/arkgate/.github/workflows/release.yml
gh attestation verify oci://ghcr.io/arkrwn/arkgate:0.1.0 --repo arkrwn/arkgate \
  --signer-workflow arkrwn/arkgate/.github/workflows/release.yml
```

The image is also signed with cosign, from the release after 0.1.0-rc.3 on.
The identity is the workflow at the tag of the version. Use cosign 3 or
later:

```bash
cosign verify ghcr.io/arkrwn/arkgate:0.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/arkrwn/arkgate/.github/workflows/release.yml@refs/tags/v0.1.0
```

A tag of an image can be moved, a digest cannot. Run what you verified: take
the digest from the output or from the release page and use
`ghcr.io/arkrwn/arkgate@sha256:...` in your deployment.

### Read the component lists

The lists are CycloneDX JSON. `arkgate-<version>-linux-<arch>.cdx.json` has
the crates that are compiled into the binary, from `Cargo.lock`, for that
target. `arkgate-<version>-image-<arch>.cdx.json` has the Debian packages of
the image. The binary in the image is the one of the archive, so both lists
together describe the image. With `jq`:

```bash
jq -r '.components[] | "\(.name) \(.version)"' arkgate-0.1.0-linux-amd64.cdx.json
jq -r '.components[] | select(.name == "openssl-src") | .version' arkgate-0.1.0-linux-amd64.cdx.json
jq -r '.components[] | "\(.name) \(.version)"' arkgate-0.1.0-image-amd64.cdx.json
```

A scanner for vulnerabilities that reads CycloneDX takes the files as they
are. The image in the registry also carries the list that Docker makes at
build time, in SPDX form:
`docker buildx imagetools inspect ghcr.io/arkrwn/arkgate:0.1.0 --format '{{ json .SBOM }}'`.

### What a build can be compared with

`release-metadata.json` records the commit and its time, the SHA-256 of
`Cargo.lock`, and for each target the versions of `rustc` and `cargo`, the
image of the build machine and the checksums of the archive and of the binary
in it. For the image it records the digest and the digest of the Debian base
image that the build took.

A release is built with `--locked`, with the compiler version that
`.github/workflows/release.yml` names, and with `SOURCE_DATE_EPOCH` set to the
time of the commit. The archive is packed in a fixed order with fixed owners
and times, so the same binary gives the same archive.

Nothing builds a release twice and compares the results, so Arkgate does not
claim that a binary or an image can be reproduced bit for bit. Likely reasons
for a difference are the path of the build directory in the binary, the
packages of the build machine, which GitHub updates, and the C compiler that
builds OpenSSL. The file times inside the layers of the image are those of the
build. The attestation, not a rebuild, is what ties a file to its commit.

## Make a release

1. Set the version in `Cargo.toml` and `deploy/helm/arkgate/Chart.yaml`, run
   `cargo check` for `Cargo.lock`, and give the changelog a dated section.
   `scripts/check-release.py v<version>` compares all of them. For a newer
   compiler change `RUST_TOOLCHAIN` in `.github/workflows/release.yml` in a
   pull request of its own, which builds and tests with it.
2. Merge that pull request and tag the commit on `main` with a signed tag:
   `git tag -s v<version> -m v<version>`.
3. Push the tag. The workflow checks the versions and the dependencies,
   tests the release build on both architectures, uploads the image, signs
   it, attests everything and leaves a draft release.
4. Try the artifacts of the draft, then publish it.

A run of the workflow without a tag does the same without any upload.

## Dependencies

`cargo deny check` refuses known vulnerabilities, yanked versions, sources
other than crates.io, and licences outside the list in `deny.toml`. It runs
for each change of a dependency and once a day. An exception needs a
written reason. A vulnerability in a dependency or in the base image is a
reason for a patch release.
