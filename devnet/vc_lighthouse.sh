#!/bin/bash
# Lighthouse's validator client for keys held by the signer.   vc_lighthouse.sh RUN_DIR PUBKEY [PUBKEY ...]
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/params.sh"
: "${LIGHTHOUSE:?give the path of the Lighthouse binary in LIGHTHOUSE}"
RUN=$1; shift
T="$RUN/lighthouse-testnet"; D="$RUN/vc-lighthouse"
mkdir -p "$T" "$D/validators" || exit 1
cp "$RUN/../base/config.yaml" "$T/config.yaml" && cp "$RUN/genesis.ssz" "$T/genesis.ssz" || exit 1
echo 0 > "$T/deposit_contract_block.txt"; echo 0 > "$T/deploy_block.txt"
sed -i "s/^GLOAS_FORK_EPOCH: .*/GLOAS_FORK_EPOCH: '${GLOAS_EPOCH:-18446744073709551615}'/" "$T/config.yaml"
{
  echo "---"
  for key in "$@"; do
    printf -- '- enabled: true\n  voting_public_key: "%s"\n  type: web3signer\n  url: "%s"\n' "$key" "$SIGNER"
  done
} > "$D/validators/validator_definitions.yml"
cd "$RUN" || exit 1
exec "$LIGHTHOUSE" vc --testnet-dir "$T" --datadir "$D" --beacon-nodes "$BEACON" \
  --suggested-fee-recipient "$FEE" --init-slashing-protection > "$RUN/vc-lighthouse.log" 2>&1
