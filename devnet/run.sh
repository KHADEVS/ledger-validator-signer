#!/bin/bash
# A run of the test network with the keys the signer lists. Each key takes the place of a validator
# of the base genesis (genesis.sh): by default validators that sit in no sync committee, with
# SYNC=1 validators that sit on one seat of it. The first half of the keys go to Lodestar's
# validator client, the others to Lighthouse's. The genesis is two minutes ahead; the run follows
# the signer's validators for HOURS, then stops everything it started.
#   run.sh DIR NAME HOURS
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/params.sh"
: "${LIGHTHOUSE:?give the path of the Lighthouse binary in LIGHTHOUSE}"
DIR=$1; NAME=$2; HOURS=$3
RUN=$DIR/$NAME
say() { echo "$(date +%H:%M:%S)  $*"; }
[ -s "$DIR/base/genesis.ssz" ] || { say "no base genesis: run genesis.sh $DIR first"; exit 1; }
[ -e "$RUN" ] && { say "$RUN exists already: take another name"; exit 1; }
curl -s -m 2 "$BEACON/eth/v1/node/version" > /dev/null && { say "a beacon node already answers at $BEACON"; exit 1; }
mkdir -p "$RUN" || exit 1
trap 'kill $(jobs -p) 2>/dev/null' EXIT

KEYS=$(curl -s -m 30 -H "Accept: application/json" "$SIGNER/api/v1/eth2/publicKeys" \
       | "$PYTHON" -c 'import json, sys; print(" ".join(json.load(sys.stdin)))' 2>/dev/null)
COUNT=$(echo $KEYS | wc -w)
[ "$COUNT" -gt 0 ] || { say "the signer at $SIGNER lists no key"; exit 1; }
PICK=$("$PYTHON" "$HERE/genesis.py" pick "$DIR/base/genesis.ssz" "$COUNT" ${SYNC:+--sync}) || exit 1
VALIDATORS=$(echo "$PICK" | sed -n 1p); RANGES=$(echo "$PICK" | sed -n 2p)
say "$COUNT keys of the signer, in place of validators $VALIDATORS; $(echo "$PICK" | sed -n 3p)"
SWAPS=(); LODESTAR_KEYS=(); LIGHTHOUSE_KEYS=(); n=0
for v in $VALIDATORS; do
  n=$((n + 1)); key=$(echo $KEYS | cut -d' ' -f$n)
  SWAPS+=("$v=$key")
  if [ $n -le $(( (COUNT + 1) / 2 )) ]; then LODESTAR_KEYS+=("$key"); else LIGHTHOUSE_KEYS+=("$key"); fi
  echo "$v $key" >> "$RUN/validators.txt"
done
GENESIS=$(( $(date +%s) + 120 ))
"$PYTHON" "$HERE/genesis.py" make "$DIR/base/genesis.ssz" "$RUN/genesis.ssz" $GENESIS "${SWAPS[@]}" > "$RUN/genesis.log" \
  || { say "no genesis"; tail -3 "$RUN/genesis.log"; exit 1; }
say "genesis at $(date -d @$GENESIS +%H:%M:%S)"
bash "$HERE/node.sh" "$RUN" $RANGES &
for i in $(seq 120); do curl -s -m 2 "$BEACON/eth/v1/node/version" > /dev/null && break; sleep 1; done
say "beacon node: $(curl -s -m 5 "$BEACON/eth/v1/node/version")"
say "Lodestar's client: ${#LODESTAR_KEYS[@]} keys; Lighthouse's: ${#LIGHTHOUSE_KEYS[@]}"
bash "$HERE/vc_lodestar.sh" "$RUN" "$(IFS=,; echo "${LODESTAR_KEYS[*]}")" &
if [ ${#LIGHTHOUSE_KEYS[@]} -gt 0 ]; then
  bash "$HERE/vc_lighthouse.sh" "$RUN" "${LIGHTHOUSE_KEYS[@]}" &
fi
"$PYTHON" "$HERE/watch.py" "$RUN/watch.log" "$HOURS" $VALIDATORS
say "the watch ended; the logs are in $RUN"
