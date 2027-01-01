#!/bin/bash
# run.sh <phase> <rounds> <variants in order of an odd round> <novel: 1|0>
# An even round runs the variants in reverse order.
set -uo pipefail
PHASE=$1; ROUNDS=$2; VARIANTS=$3; NOVEL=$4
RATE=${RATE:-2000}; CONNS=${CONNS:-1000}; DUR=${DUR:-30}; WARM=${WARM:-10}
BIN=$HOME/bin; RES=$HOME/results; WORK=$HOME/work
mkdir -p "$RES" "$WORK"
FIRST=$(cat "$HOME/first" 2>/dev/null || echo 0)
EXTRA=""; [ "$NOVEL" = 1 ] && EXTRA="--novel"
pgrep -x upstream >/dev/null || { nohup "$BIN/upstream" 127.0.0.1:18100 >/dev/null 2>&1 & sleep 1; }
for round in $(seq 1 "$ROUNDS"); do
  order=$VARIANTS
  [ $((round % 2)) -eq 0 ] && order=$(echo $VARIANTS | tr ' ' '\n' | tac | tr '\n' ' ')
  for v in $order; do
    home=$WORK/$PHASE-$v-$round; mkdir -p "$home/state"; cp "$HOME/import.json" "$home/"
    build=$v; cache=""
    if [ "$v" = c ]; then
      build=b
      cache=$'  cache-response {\n    ttl 60\n    max-bytes 262144\n    content-type "application/json"\n    vary "x-bench-kind"\n  }\n'
    fi
    printf 'schema-version 1\ncrs "import.json"\nroute "all" {\n  match path-prefix="/"\n  upstream "app"\n  on-engine-error "fail-closed"\n%s  crs { max-bytes 65536\n    max-inspect-time "2000ms"\n    on-incomplete "block" status=400 }\n}\n' "$cache" > "$home/policy.kdl"
    printf 'policy "policy.kdl"\nstate "state"\nmetrics "127.0.0.1:18300"\nlistener bind="127.0.0.1:18200" mode="waf+gateway"\nupstream name="app" address="127.0.0.1:18100"\n' > "$home/arkgate.kdl"
    (cd "$home" && exec "$BIN/$build/arkgate" serve --role all arkgate.kdl >/dev/null 2>&1) & PP=$!
    for i in $(seq 1 100); do
      curl -s -o /dev/null -m 1 127.0.0.1:18300/metrics && [ "$(curl -s -o /dev/null -m 1 -w '%{http_code}' 127.0.0.1:18200/api/ready)" = 200 ] && break
      sleep 0.2
    done
    "$BIN/bench" load --targets 127.0.0.1:18200 --rate $RATE --seconds $WARM $EXTRA --first $FIRST --connections $CONNS --queue=false --max-in-flight 20000 > "$RES/$PHASE-$v-$round.warm.json"
    FIRST=$((FIRST + RATE * WARM))
    curl -s 127.0.0.1:18300/metrics | grep -E '^arkgate_cache' > "$RES/$PHASE-$v-$round.cache-before.txt"
    u0=$(curl -s 127.0.0.1:18100/__count)
    "$BIN/bench" load --targets 127.0.0.1:18200 --rate $RATE --seconds $DUR $EXTRA --first $FIRST --connections $CONNS --queue=false --max-in-flight 20000 > "$RES/$PHASE-$v-$round.json"
    FIRST=$((FIRST + RATE * DUR))
    u1=$(curl -s 127.0.0.1:18100/__count)
    curl -s 127.0.0.1:18300/metrics | grep -E '^arkgate_cache' > "$RES/$PHASE-$v-$round.cache-after.txt"
    echo $((u1 - u0)) > "$RES/$PHASE-$v-$round.upstream.txt"
    grep VmHWM /proc/$PP/status > "$RES/$PHASE-$v-$round.rss.txt"
    kill $PP; wait $PP 2>/dev/null
    echo "$FIRST" > "$HOME/first"
    echo "$(date -u +%T) $PHASE $v $round $(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(d['answered'],d['no_answer'],round(d['achieved_rps'],1),d['p50_ms'],d['p99_ms'],d['statuses'])" "$RES/$PHASE-$v-$round.json") upstream=$((u1 - u0))"
  done
done
echo "PHASE-DONE $PHASE"
