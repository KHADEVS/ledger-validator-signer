#!/bin/bash
# The base of the test network: the genesis that Lodestar's development mode makes for VALIDATORS
# validators (640 by default), whose keys come from the interop seed, and the network's config.
# Each run starts from it and writes its own genesis, with the signer's keys in a few places.
#   genesis.sh DIR
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/params.sh"
DIR=$1
[ -e "$DIR/base" ] && { echo "$DIR/base exists already"; exit 1; }
mkdir -p "$DIR" || exit 1
timeout 900 env -u LODESTAR "$LODESTAR" dev --genesisValidators "$VALIDATORS" --genesisTime 1900000000 --dataDir "$DIR/base-data" \
  --dumpTestnetFiles "$DIR/base" $PARAMS > "$DIR/genesis.log" 2>&1
[ -s "$DIR/base/genesis.ssz" ] && [ -s "$DIR/base/config.yaml" ] || { echo "no genesis: see $DIR/genesis.log"; exit 1; }
rm -rf "$DIR/base-data"
"$PYTHON" "$HERE/genesis.py" look "$DIR/base/genesis.ssz"
