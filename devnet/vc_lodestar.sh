#!/bin/bash
# Lodestar's validator client for keys held by the signer.   vc_lodestar.sh RUN_DIR PUBKEY[,PUBKEY...]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/params.sh"
RUN=$1; cd "$RUN" || exit 1
exec env -u LODESTAR "$LODESTAR" validator --network dev --dataDir "$RUN/vc-lodestar" --beaconNodes "$BEACON" \
  --externalSigner.urls "$SIGNER" --externalSigner.pubkeys "$2" \
  --suggestedFeeRecipient "$FEE" --logFile none $PARAMS > "$RUN/vc-lodestar.log" 2>&1
