#!/bin/bash
set -euxo pipefail
cd "$HOME"
sudo apt-get update -qq >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cmake pkg-config procps linux-perf >/dev/null
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable >/dev/null 2>&1
curl -sSfL https://go.dev/dl/go1.24.0.linux-amd64.tar.gz | sudo tar -C /usr/local -xz
export PATH="$HOME/.cargo/bin:/usr/local/go/bin:$PATH"
rustc --version; go version; perf --version || true
echo SETUP-DONE
