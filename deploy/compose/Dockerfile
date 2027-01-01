FROM rust:1-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake libssl-dev pkg-config ca-certificates
WORKDIR /build
COPY Cargo.lock Cargo.toml ./
COPY crates ./crates
COPY rules ./rules
COPY vendor ./vendor
# PROFILE is dev for the local pilot and release for the prod profile.
ARG PROFILE=dev
RUN CARGO_PROFILE_DEV_DEBUG=0 cargo build -j 3 --locked -p arkgate-cli --profile "$PROFILE" \
    && cp "target/$([ "$PROFILE" = dev ] && echo debug || echo "$PROFILE")/arkgate" /arkgate

FROM debian:bookworm-slim AS runtime
RUN install -d -o 10001 -g 10001 -m 0700 /state /store /trust
COPY --from=build /arkgate /usr/local/bin/arkgate
USER 10001:10001
ENTRYPOINT ["arkgate", "serve", "--role", "all", "/config/arkgate.kdl"]

# The country database of the demo traffic: documentation ranges only.
FROM debian:bookworm-slim AS demo-geo
RUN apt-get update && apt-get install -y --no-install-recommends python3
COPY tools/demo/live-map-demo.py /live-map-demo.py
RUN python3 /live-map-demo.py geo /country.mmdb

# The dev profile also gets a policy with the OWASP Core Rule Set. The rules
# are fetched here and are not part of Arkgate.
FROM runtime AS dev
USER root
# The volume with the key of the two proxies that count together.
RUN install -d -o 10001 -g 10001 -m 0700 /fleet
COPY --from=demo-geo /country.mmdb /geo/country.mmdb
ADD --checksum=sha256:a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e \
    https://github.com/coreruleset/coreruleset/releases/download/v4.25.2/coreruleset-4.25.2-minimal.tar.gz /tmp/crs.tar.gz
COPY deploy/compose/dev/policy.kdl /policy/policy.kdl
RUN tar -xzf /tmp/crs.tar.gz -C /tmp \
    && arkgate import-crs /tmp/coreruleset-4.25.2/rules/*.conf > /policy/crs.json \
    && arkgate test /policy/policy.kdl && rm -rf /tmp/*
USER 10001:10001

# Without a target this file builds the plain image.
FROM runtime
