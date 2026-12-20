#!/bin/bash
cd "$HOME"; mkdir -p probe2
P=""
for i in $(seq 1 "$(nproc)"); do chrt -i 0 sh -c 'while :; do :; done' & P="$P $!"; done
for v in m mc m mc; do
  n=1; [ -e probe2/$v-1.json ] && n=2
  home=$HOME/work/spin-$v-1
  (cd "$home" && exec "$HOME/bin/m/arkgate" serve --role all arkgate.kdl >/dev/null 2>&1) & PP=$!
  for k in $(seq 1 100); do [ "$(curl -s -o /dev/null -m 1 -w '%{http_code}' 127.0.0.1:18200/api/ready)" = 200 ] && break; sleep 0.2; done
  python3 probe.py 20000 > probe2/$v-$n.json
  kill $PP; wait $PP 2>/dev/null
  echo "$v $n $(cut -c1-110 probe2/$v-$n.json)"
done
kill $P
echo PROBE2-DONE
