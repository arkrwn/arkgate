#!/bin/bash
# After the main rounds: the hit path with and without idle cores.
cd "$HOME"
while ! grep -q ALL-DONE run.log; do sleep 2; done
export DUR=30 WARM=10
./run.sh idle 2 "m mc" 0
P=""
for i in $(seq 1 "$(nproc)"); do chrt -i 0 sh -c 'while :; do :; done' & P="$P $!"; done
./run.sh spin 3 "m mc" 0
kill $P
echo EXTRA-DONE
