#!/bin/bash
# perf.sh: build m with ("mc") and without ("m") a cache block, repeated values.
set -uo pipefail
BIN=$HOME/bin; OUT=$HOME/perf; mkdir -p "$OUT"
pgrep -x upstream >/dev/null || { nohup "$BIN/upstream" 127.0.0.1:18100 >/dev/null 2>&1 & sleep 1; }
sudo sysctl -q kernel.perf_event_paranoid=-1 kernel.kptr_restrict=0 || true
L="--targets 127.0.0.1:18200 --rate 2000 --connections 1000 --queue=false --max-in-flight 20000"
for v in mc m mc m; do
  n=1; [ -e "$OUT/$v-1.metrics.txt" ] && n=2
  home=$HOME/work/perf-$v-$n; mkdir -p "$home/state"; cp "$HOME/import.json" "$home/"
  cache=""
  [ "$v" = mc ] && cache=$'  cache-response {\n    ttl 60\n    max-bytes 262144\n    content-type "application/json"\n    vary "x-bench-kind"\n  }\n'
  printf 'schema-version 1\ncrs "import.json"\nroute "all" {\n  match path-prefix="/"\n  upstream "app"\n  on-engine-error "fail-closed"\n%s  crs { max-bytes 65536\n    max-inspect-time "2000ms"\n    on-incomplete "block" status=400 }\n}\n' "$cache" > "$home/policy.kdl"
  printf 'policy "policy.kdl"\nstate "state"\nmetrics "127.0.0.1:18300"\nlistener bind="127.0.0.1:18200" mode="waf+gateway"\nupstream name="app" address="127.0.0.1:18100"\n' > "$home/arkgate.kdl"
  (cd "$home" && exec "$BIN/m/arkgate" serve --role all arkgate.kdl >/dev/null 2>"$home/stderr.log") & PP=$!
  for k in $(seq 1 100); do
    curl -s -o /dev/null -m 1 127.0.0.1:18300/metrics && [ "$(curl -s -o /dev/null -m 1 -w '%{http_code}' 127.0.0.1:18200/api/ready)" = 200 ] && break
    sleep 0.2
  done
  $BIN/bench load $L --seconds 10 > /dev/null
  if [ $n = 1 ]; then
    curl -sv -H 'X-Bench-Kind: get' -H 'User-Agent: arkgate-bench' -H 'Accept: application/json' '127.0.0.1:18200/api/items?page=2&sort=name' '127.0.0.1:18200/api/items?page=2&sort=name' > "$OUT/$v.curl.txt" 2>&1
    python3 "$HOME/probe.py" 20000 > "$OUT/$v.probe.json"
  fi
  $BIN/bench load $L --seconds 40 > "$OUT/$v-$n.load.json" & LP=$!
  sleep 4
  sudo perf record -e cpu-clock -F 1999 -g -p $PP -o "$OUT/$v-$n.data" -- sleep 30 > "$OUT/$v-$n.record.txt" 2>&1
  wait $LP
  curl -s 127.0.0.1:18300/metrics > "$OUT/$v-$n.metrics.txt"
  grep -E 'ctxt|Threads|VmHWM' /proc/$PP/status > "$OUT/$v-$n.status.txt"
  kill $PP; wait $PP 2>/dev/null
  sudo perf report -i "$OUT/$v-$n.data" --stdio --no-children --sort symbol -g none 2>/dev/null | grep -v '^$' | head -60 > "$OUT/$v-$n.self.txt"
  sudo perf report -i "$OUT/$v-$n.data" --stdio --no-children --sort dso -g none 2>/dev/null | grep -v '^$' | head -25 > "$OUT/$v-$n.dso.txt"
  sudo perf report -i "$OUT/$v-$n.data" --stdio --children --sort symbol -g none 2>/dev/null | grep -v '^$' | head -70 > "$OUT/$v-$n.children.txt"
  sudo rm -f "$OUT/$v-$n.data"
  echo "$(date -u +%T) perf $v $n $(python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(d['answered'],d['p50_ms'],d['p99_ms'])" "$OUT/$v-$n.load.json") $(head -c 300 $OUT/$v-$n.record.txt | tr '\n' ' ')"
done
echo PERF-DONE
