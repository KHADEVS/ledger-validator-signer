# A test network of its own

These scripts start an Ethereum test network on one Linux machine and give some of its validators to the signer: a Lodestar beacon node, with its mock execution engine, signs for every other validator, and Lodestar's and Lighthouse's validator clients do the signer's validators' duties through the daemon. Nothing is installed on the system and nothing leaves the machine: the node listens on 127.0.0.1 and has no peers.

The network has the mainnet preset and its 12-second slots, every fork up to Fulu from genesis, and Gloas from `GLOAS_EPOCH` when it is set.

## What it needs

- Lodestar's binary, in `LODESTAR`. Its development mode makes the genesis and runs the node.
- Lighthouse's binary, in `LIGHTHOUSE`.
- Python 3 with py_ecc (`pip install -r tests/requirements.txt`), for the genesis.
- The daemon in front of a device or the emulator, listening at `SIGNER` (`http://127.0.0.1:9400` by default; the node takes port 9000 for its peers).

## A run

```sh
export LODESTAR=/path/to/lodestar LIGHTHOUSE=/path/to/lighthouse
devnet/genesis.sh ~/devnet                       # prints the network's genesis_validators_root
D=daemon/target/release/validator-signer-daemon
$D --device usb --enable-network ROOT            # a press on the device
$D --device usb --start-new-key 0                # a press for each key
$D --device usb --start-new-key 1
$D --device usb --listen 127.0.0.1:9400 --keys 2 \
  --genesis-fork-version 0x10000d1d --genesis-validators-root ROOT --capella-fork-version 0x40000d1d &
devnet/run.sh ~/devnet first 2
```

`genesis.sh` writes the network's base: the genesis of 640 validators that Lodestar's development mode makes from the interop keys, and its config. It prints the network's `genesis_validators_root`, which the device is enabled for and the daemon is given, with the genesis and Capella fork versions, for registrations and exits. It is made once. A key that signed before, on this network or another, is started from its record instead (`--import-record` or `--start-key`, see the [main README](../README.md#the-daemon)).

`run.sh DIR NAME HOURS` asks the signer for its keys and puts each in the place of a validator of the base genesis: every copy of the validator's key is replaced, and the sync committees' aggregate keys are computed again. By default the validators picked sit in no sync committee, and those that propose early come first; with `SYNC=1` each sits on one seat of the committee. The genesis is two minutes ahead. The first half of the keys go to Lodestar's validator client, the others to Lighthouse's, and the run follows the signer's validators for `HOURS`: for each epoch, in which block each vote was included, whether each block they had to propose is on the chain, their sync committee messages and their rewards. At the end it stops what it started. Everything is in `DIR/NAME`.

The genesis tool reads the state as Lodestar's development mode writes it, for Fulu with the mainnet preset. Before it changes anything it computes the stored aggregate keys from the stored committees, so a state of another layout is refused rather than spoiled.

## With the emulator

The app in [Speculos](https://github.com/LedgerHQ/speculos) can take the device's place: give the daemon `--device 127.0.0.1:9999`, Speculos's APDU port, in each command above, and make the presses in Speculos's window or through its API. It answers in about 65 ms where the chip takes about a second. After such a run, `tests/interop.py DIR/NAME` checks that the files its two validator clients kept start the same keys on a fresh install of the app.

On 2026-12-13 the scripts ran as written for half an hour that way, the emulated device set up through the daemon's commands: both validators had their three votes in the next block and their block on the chain, and `tests/interop.py` passed with that run.

## Where these come from

They are the scripts of the runs in the [main README](../README.md#two-validator-clients), gathered without the parts that were only for those runs: the relay that timed each request, the exits and the clients that ran in the emulator only.
