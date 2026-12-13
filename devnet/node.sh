#!/bin/bash
# The network's beacon node: Lodestar's development mode, with its mock execution engine, signing
# with the interop keys of every validator in RANGES, which leave out the signer's.
#   node.sh RUN_DIR RANGE [RANGE ...]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/params.sh"
RUN=$1; shift
cd "$RUN" || exit 1
exec env -u LODESTAR "$LODESTAR" dev --dataDir "$RUN/node" --genesisStateFile "$RUN/genesis.ssz" --startValidators "$@" \
  --listenAddress 127.0.0.1 --rest.port 9596 --logFile none $PARAMS > "$RUN/node.log" 2>&1
