# The settings of the test network, read by every script: the mainnet preset and its 12-second
# slots, the forks up to Fulu at genesis, Gloas at GLOAS_EPOCH when it is set and never otherwise.
: "${LODESTAR:?give the path of the Lodestar binary in LODESTAR}"
# Lodestar takes every variable whose name starts with LODESTAR for one of its options, and refuses
# LODESTAR itself as an option without a name: the scripts start it without that one.
export LODESTAR_PRESET=mainnet
VALIDATORS=${VALIDATORS:-640}
# The daemon, or a combiner. Lodestar's node takes port 9000 for its peers.
SIGNER=${SIGNER:-http://127.0.0.1:9400}
BEACON=http://127.0.0.1:9596
FEE=${FEE:-0x00000000000000000000000000000000000000aa}
PYTHON=${PYTHON:-python3}
PARAMS="--params.CONFIG_NAME lvsdevnet
 --params.GENESIS_FORK_VERSION 0x10000d1d --params.ALTAIR_FORK_VERSION 0x20000d1d
 --params.BELLATRIX_FORK_VERSION 0x30000d1d --params.CAPELLA_FORK_VERSION 0x40000d1d
 --params.DENEB_FORK_VERSION 0x50000d1d --params.ELECTRA_FORK_VERSION 0x60000d1d
 --params.FULU_FORK_VERSION 0x70000d1d --params.GLOAS_FORK_VERSION 0x80000d1d
 --params.GLOAS_FORK_EPOCH ${GLOAS_EPOCH:-18446744073709551615}"
