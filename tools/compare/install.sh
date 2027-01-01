#!/bin/sh
# Everything that scripts/compare.py measures, on a new Debian 12 machine
# with an amd64 CPU. Run it as root from the root of the checkout, on a
# machine that is made for the run and deleted after it: it installs
# packages and removes two of them.
#
# Every download is pinned. The archives of go.dev and KrakenD are checked
# against the checksum that their project publishes, and a Git checkout is
# checked against its commit id.
set -eu

RUST_TOOLCHAIN=1.101.0
GO_VERSION=1.27.5
GO_SHA256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
CRS_REVISION=b9818c3718bc75b99403aed6c4b23773004c5412
KRAKEND_VERSION=3.0.8
KRAKEND_SHA512=441ff26e6123e2a2a1f0294a0df6e06e87fce909803fa99e145cad0ec37ee5a081e1ad9e0bed53fe8f9255064562cae8dbb556b597cbdc97390340e3b2314746
MODSECURITY_TAG=v3.0.19
MODSECURITY_COMMIT=3e7c72a5da28805b9b39b1f08da86eebe4b48aa1
CONNECTOR_TAG=v1.0.6
CONNECTOR_COMMIT=a09a58221eff802d6afd61665fa248cc20a74152
# The source of the NGINX that Debian 12 installs, for the headers that the
# connector is built against.
NGINX_VERSION=1.22.1
NGINX_SHA256=9ebb333a9e82b952acd3e2b4aeb1d4ff6406f72491bab6cd9fe69f0dea737f31

test "$(id -u)" = 0 || { echo "run this as root on a machine made for the run" >&2; exit 1; }
test -f scripts/compare.py || { echo "run this from the root of the checkout" >&2; exit 1; }
ROOT=$(pwd)
WORK=${COMPARE_WORK:-/opt/arkgate-compare}
mkdir -p "$WORK" "$ROOT/target"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    build-essential cmake pkg-config libssl-dev ca-certificates curl git procps python3 nginx \
    automake autoconf libtool libpcre2-dev libpcre3-dev libxml2-dev libyajl-dev libcurl4-openssl-dev \
    liblmdb-dev zlib1g-dev > /dev/null
# The package starts a server on port 80. The run starts its own copies.
if command -v systemctl > /dev/null && systemctl is-active --quiet nginx; then
    systemctl disable --now nginx
fi
# ModSecurity 3.0.9 of Debian 12 does not read the pinned rule set, so the
# library and the connector come from the releases of the project.
apt-get remove -y -qq libnginx-mod-http-modsecurity libmodsecurity3 > /dev/null 2>&1 || true

curl --proto '=https' --tlsv1.2 -fsS https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain "$RUST_TOOLCHAIN" > /dev/null
. "$HOME/.cargo/env"

curl -fsSLo "$WORK/go.tgz" "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
echo "${GO_SHA256}  $WORK/go.tgz" | sha256sum -c -
rm -rf /usr/local/go
tar -C /usr/local -xzf "$WORK/go.tgz"
export PATH="/usr/local/go/bin:$PATH" GOTOOLCHAIN=local

checkout() {
    # A directory, a repository, what to fetch, and the commit it has to be.
    rm -rf "$1"
    git init -q "$1"
    git -C "$1" fetch -q --depth 1 "$2" "$3"
    git -C "$1" checkout -q FETCH_HEAD
    test "$(git -C "$1" rev-parse HEAD)" = "$4"
}

checkout "$WORK/crs" https://github.com/coreruleset/coreruleset.git "$CRS_REVISION" "$CRS_REVISION"

curl -fsSLo "$WORK/krakend.tgz" \
    "https://github.com/krakend/krakend-ce/releases/download/v${KRAKEND_VERSION}/krakend_${KRAKEND_VERSION}_amd64_generic-linux.tar.gz"
echo "${KRAKEND_SHA512}  $WORK/krakend.tgz" | sha512sum -c -
rm -rf "$WORK/krakend"
mkdir "$WORK/krakend"
tar -xzf "$WORK/krakend.tgz" -C "$WORK/krakend"
cp "$WORK/krakend/usr/bin/krakend" "$ROOT/target/krakend"

checkout "$WORK/modsecurity" https://github.com/owasp-modsecurity/ModSecurity "refs/tags/$MODSECURITY_TAG" "$MODSECURITY_COMMIT"
(
    cd "$WORK/modsecurity"
    git submodule update -q --init --recursive --depth 1
    ./build.sh > "$WORK/modsecurity-build.log" 2>&1
    ./configure --prefix=/usr/local/modsecurity --with-pcre2 > "$WORK/modsecurity-configure.log" 2>&1
    make -j"$(nproc)" > "$WORK/modsecurity-make.log" 2>&1
    make install > /dev/null 2>&1
)
echo /usr/local/modsecurity/lib > /etc/ld.so.conf.d/modsecurity.conf
ldconfig

checkout "$WORK/connector" https://github.com/owasp-modsecurity/ModSecurity-nginx "refs/tags/$CONNECTOR_TAG" "$CONNECTOR_COMMIT"
curl -fsSLo "$WORK/nginx.tgz" "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz"
echo "${NGINX_SHA256}  $WORK/nginx.tgz" | sha256sum -c -
rm -rf "$WORK/nginx-${NGINX_VERSION}"
tar -xzf "$WORK/nginx.tgz" -C "$WORK"
(
    cd "$WORK/nginx-${NGINX_VERSION}"
    export MODSECURITY_INC=/usr/local/modsecurity/include MODSECURITY_LIB=/usr/local/modsecurity/lib
    ./configure --with-compat --add-dynamic-module="$WORK/connector" > "$WORK/nginx-configure.log" 2>&1
    make modules -j"$(nproc)" > "$WORK/nginx-make.log" 2>&1
    cp objs/ngx_http_modsecurity_module.so "$ROOT/target/ngx_http_modsecurity_module.so"
)

cd "$ROOT"
(cd tools/bench && go build -o ../../target/bench .)
(cd tools/coraza-diff && go build -o ../../target/coraza-proxy ./proxy)
cargo build --release --locked --manifest-path tools/compare/pingora/Cargo.toml --target-dir target/compare
cp target/compare/release/pingora-plain target/pingora-plain
cargo build --release --locked -p arkgate-cli --bins

echo
echo "Installed. Start the run with:"
echo "  ulimit -n 65536 && python3 scripts/compare.py $WORK/crs"
