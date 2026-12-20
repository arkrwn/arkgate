#!/bin/bash
# run.sh <phase> <rounds> <variants> <novel: 1|0>
# The order rotates by one place per round. A variant that ends in "c" is
# that build with a cache-response block on the route.
set -uo pipefail
PHASE=$1; ROUNDS=$2; read -r -a V <<< "$3"; NOVEL=$4
RATE=${RATE:-2000}; CONNS=${CONNS:-1000}; DUR=${DUR:-60}; WARM=${WARM:-10}
BIN=$HOME/bin; RES=$HOME/results; WORK=$HOME/work
mkdir -p "$RES" "$WORK"
FIRST=$(cat "$HOME/first" 2>/dev/null || echo 0)
EXTRA=""; [ "$NOVEL" = 1 ] && EXTRA="--novel"
pgrep -x upstream >/dev/null || { nohup "$BIN/upstream" 127.0.0.1:18100 >/dev/null 2>&1 & sleep 1; }
N=${#V[@]}
for round in $(seq 1 "$ROUNDS"); do
  for i in $(seq 0 $((N - 1))); do
    v=${V[$(( (i + round - 1) % N ))]}
    home=$WORK/$PHASE-$v-$round; mkdir -p "$home/state"; cp "$HOME/import.json" "$home/"
    build=$v; cache=""
    if [ "${v: -1}" = c ]; then
      build=${v%c}
      cache=$'  cache-response {\n    ttl 60\n    max-bytes 262144\n    content-type "application/json"\n    vary "x-bench-kind"\n  }\n'
    fi
    printf 'schema-version 1\ncrs "import.json"\nroute "all" {\n  match path-prefix="/"\n  upstream "app"\n  on-engine-error "fail-closed"\n%s  crs { max-bytes 65536\n    max-inspect-time "2000ms"\n    on-incomplete "block" status=400 }\n}\n' "$cache" > "$home/policy.kdl"
    printf 'policy "policy.kdl"\nstate "state"\nmetrics "127.0.0.1:18300"\nlistener bind="127.0.0.1:18200" mode="waf+gateway"\nupstream name="app" address="127.0.0.1:18100"\n' > "$home/arkgate.kdl"
    (cd "$home" && exec "$BIN/$build/arkgate" serve --role all arkgate.kdl >/dev/null 2>&1) & PP=$!
    for k in $(seq 1 100); do
      curl -s -o /dev/null -m 1 127.0.0.1:18300/metrics && [ "$(curl -s -o /dev/null -m 1 -w '%{http_code}' 127.0.0.1:18200/api/ready)" = 200 ] && break
      sleep 0.2
    done
    "$BIN/bench" load --targets 127.0.0.1:18200 --rate $RATE --seconds $WARM $EXTRA --first $FIRST --connections $CONNS --queue=false --max-in-flight 20000 > /dev/null
    FIRST=$((FIRST + RATE * WARM))
    u0=$(curl -s 127.0.0.1:18100/__count)
    "$BIN/bench" load --targets 127.0.0.1:18200 --rate $RATE --seconds $DUR $EXTRA --first $FIRST --connections $CONNS --queue=false --max-in-flight 20000 > "$RES/$PHASE-$v-$round.json"
    FIRST=$((FIRST + RATE * DUR))
    u1=$(curl -s 127.0.0.1:18100/__count)
    echo $((u1 - u0)) > "$RES/$PHASE-$v-$round.upstream.txt"
    kill $PP; wait $PP 2>/dev/null
    echo "$FIRST" > "$HOME/first"
    echo "$(date -u +%T) $PHASE $v $round $(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(d['answered'],d['no_answer'],round(d['achieved_rps'],1),d['p50_ms'],d['p99_ms'],d['statuses'])" "$RES/$PHASE-$v-$round.json") upstream=$((u1 - u0))"
  done
done
echo "PHASE-DONE $PHASE"
