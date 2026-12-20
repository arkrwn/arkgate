#!/bin/bash
set -euxo pipefail
cd "$HOME"
export PATH="$HOME/.cargo/bin:/usr/local/go/bin:$PATH"
git clone -q https://github.com/arkrwn/arkgate.git src
git -C src worktree add -q --detach "$HOME/a" bddd7e8fc0c9de6979740e0a120db8bba52b2624
git -C src worktree add -q --detach "$HOME/a1" e561ab75b24c99508d013ad9eda935a7b6c37b38
git -C src worktree add -q --detach "$HOME/t1" c6a16b3
git -C src worktree add -q --detach "$HOME/m" 48432cac8b9c5b8c3b9c1a886718eba3e7c4efc9
git clone -q https://github.com/coreruleset/coreruleset.git crs
git -C crs checkout -q b9818c3
mkdir -p bin up
(cd m/tools/bench && go build -o "$HOME/bin/bench" .)
cp upstream.go up/main.go && (cd up && printf 'module upstream\n\ngo 1.24\n' > go.mod && go build -o "$HOME/bin/upstream" .)
one() { (cd $1 && cargo build --release -p arkgate-cli --bins --locked 2>&1 | tail -1) && mkdir -p bin/$1 && cp $1/target/release/arkgate bin/$1/arkgate; }
one m & one a & wait
one a1 & one t1 & wait
bin/a/arkgate import-crs crs/rules/*.conf > import.json
for v in a a1 t1 m; do git -C $v rev-parse HEAD; sha256sum bin/$v/arkgate; done
date -u +%FT%TZ
echo BUILD-DONE
