# The image of a release. It holds the same binaries as the archives, which
# the release workflow puts into bin/<architecture>. To build from source use
# deploy/compose/Dockerfile.
FROM debian:bookworm-slim
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 10001 -g 10001 -m 0700 /state /store /trust
COPY bin/${TARGETARCH}/arkgate /usr/local/bin/arkgate
COPY LICENSE ATTRIBUTION.md THIRD-PARTY.txt /usr/share/doc/arkgate/
USER 10001:10001
ENTRYPOINT ["arkgate"]
