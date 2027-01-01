#!/usr/bin/env bash
# Runs the admin role, two proxies and a small upstream on loopback, with
# synthetic traffic, to try the web UI. Stop it with Ctrl+C.
#
#   scripts/admin-demo.sh [directory]
#
# The directory keeps the state between runs. Passwords are random and are
# written to passwords.txt in it, readable only by you.
set -euo pipefail
cd "$(dirname "$0")/.."
dir=${1:-"$HOME/.local/state/arkgate-demo"}
port=${ARKGATE_DEMO_PORT:-9443}
bin=${ARKGATE_BIN:-target/release/arkgate}
[ -x "$bin" ] || cargo build --release -p arkgate-cli
bin=$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")
umask 077
mkdir -p "$dir/files" "$dir/www"
cd "$dir"

cat > files/policy.kdl <<'KDL'
schema-version 1

route "search" {
    match method="POST" path="/search"
    upstream "app"
    on-engine-error "fail-closed"
    body content-type="application/json" {
        max-bytes 16384
        max-inspect-time "5ms"
        on-oversize "block" status=413
        on-unparseable "block" status=400
    }
    rule "page-size" {
        when {
            json "/size" gt=100
        }
        action "block" status=422 reason="PAGE_SIZE"
    }
}

route "shop" {
    match path-prefix="/"
    upstream "app"
    on-engine-error "fail-open"
    rule "old-client" mode="shadow" {
        when {
            header "user-agent" prefix="OldShop/"
        }
        action "block" status=403 reason="OLD_CLIENT"
    }
}

test "a normal search passes" {
    request method="POST" path="/search" body="{\"size\":20}"
    expect "allow"
}

test "a large page is blocked" {
    request method="POST" path="/search" body="{\"size\":5000}"
    expect "block" reason="PAGE_SIZE"
}
KDL
echo "demo upstream" > www/index.html

cat > admin.kdl <<KDL
state "admin"
store "store"
files "files"
initial "files/policy.kdl"
bind "127.0.0.1:$port"
proxy name="proxy-a" metrics="127.0.0.1:19191"
proxy name="proxy-b" metrics="127.0.0.1:19192"
KDL
for one in "a 19181 19191" "b 19182 19192"; do
    read -r name listen metrics <<< "$one"
    cat > "proxy-$name.kdl" <<KDL
managed store="store" key="admin/signing.pub"
state "state-$name"
metrics "127.0.0.1:$metrics"
threads 1
listener bind="127.0.0.1:$listen" mode="waf" fixed="app"
upstream name="app" address="127.0.0.1:19180"
KDL
done

if [ ! -f passwords.txt ]; then
    for one in "editor editor" "approver approver" "viewer viewer"; do
        read -r name role <<< "$one"
        password=$(openssl rand -hex 12)
        "$bin" account admin.kdl set "$name" --role "$role" <<< "$password" > /dev/null
        echo "$name $password" >> passwords.txt
    done
fi

pids=()
# A proxy that gets SIGTERM drains for minutes. The state survives a kill.
stop() { trap - EXIT INT TERM; kill -KILL "${pids[@]}" 2> /dev/null || true; wait 2> /dev/null || true; }
trap stop EXIT
trap 'exit 0' INT TERM
python3 -m http.server 19180 --bind 127.0.0.1 --directory www > /dev/null 2>&1 & pids+=($!)
"$bin" serve --role admin admin.kdl > admin.log 2>&1 & pids+=($!)
for _ in $(seq 50); do [ -f store/active.json ] && break; sleep 0.2; done
for name in a b; do
    "$bin" serve "proxy-$name.kdl" > "proxy-$name.log" 2>&1 & pids+=($!)
done
sleep 1
kill -0 "${pids[@]}" 2> /dev/null || { cat admin.log proxy-*.log >&2; exit 1; }

echo "Web UI:     https://localhost:$port/ (self-signed certificate, see admin.log for its fingerprint)"
echo "Accounts:   $dir/passwords.txt"
echo "Stop with Ctrl+C."
while true; do
    for listen in 19181 19182; do
        url="http://127.0.0.1:$listen"
        for _ in 1 2 3 4; do curl -s -m 2 -o /dev/null "$url/" || true; done
        [ $((RANDOM % 3)) = 0 ] && curl -s -m 2 -o /dev/null -A "OldShop/1.0" "$url/" || true
        [ $((RANDOM % 4)) = 0 ] && curl -s -m 2 -o /dev/null -H "content-type: application/json" \
            -d '{"size":5000}' "$url/search" || true
    done
    sleep 1
done
