FROM rust:1-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake libssl-dev pkg-config ca-certificates
WORKDIR /build
COPY Cargo.lock Cargo.toml ./
COPY crates ./crates
# PROFILE is dev for the local pilot and release for the prod profile.
ARG PROFILE=dev
RUN CARGO_PROFILE_DEV_DEBUG=0 cargo build -j 3 --locked -p arkgate-cli --profile "$PROFILE" \
    && cp "target/$([ "$PROFILE" = dev ] && echo debug || echo "$PROFILE")/arkgate" /arkgate

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 \
    && rm -rf /var/lib/apt/lists/* && install -d -o 10001 -g 10001 -m 0700 /state /store /trust
COPY --from=build /arkgate /usr/local/bin/arkgate
USER 10001:10001
ENTRYPOINT ["arkgate", "serve", "--role", "all", "/config/arkgate.kdl"]
