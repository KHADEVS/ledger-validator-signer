# leanXMSS on the Nano S Plus

[Amendment 1](https://research.lido.fi/t/rfp-open-ethereum-validator-signers-for-on-prem-and-isolated-hardware/12209/21) of Lido's RFP requires signers to support leanXMSS, the hash-based signature Ethereum plans to use for validators in place of BLS ([EIP-8530](https://eips.ethereum.org/EIPS/eip-8530)). It asks device teams to measure signing speed first. This folder is that measurement: a test app that signs leanXMSS on a Nano S Plus, each signature checked against the reference code.

**A measuring tool, not a signer.** The app takes a test key over USB in the clear, signs random messages, and keeps the simplest record: one leaf that only goes up. The first key loaded binds the app to it. It takes no other key until it is reinstalled, which empties its flash, and its record stays through restarts and power cuts. It keeps one copy of that record, where the validator app keeps two. It is not part of the validator app, and it must never hold a key that matters.

## Results

On 2026-12-14, on a Nano S Plus with OS 1.7.0, version 0.0.3 of the app. The leanXMSS is leanEthereum/leanVM at [`bd4218f`](https://github.com/leanEthereum/leanVM/tree/bd4218f781fdc46e7eab227d458946c710bd1bdf), `leanXMSS:n18:h32:w4v72T147`. The test key covers leaves 0 to 1023: a pruned key, whose public key is not the specification's, but each signature costs the same work. Each signature was checked with `lean_xmss::verify` and compared with `lean_xmss::sign`.

| | |
| --- | --- |
| Signatures | 30, all verified, each byte-identical to the reference signer's |
| Device, per signature, USB included | 271.4 ms median, 270.5 to 274.8 |
| …the start, with its flash write | 9.0 ms |
| …the one-time key opened, with its flash write | 191.8 ms |
| …1,314 bytes out, in 6 exchanges | 70.5 ms |
| First signature after loading the key | 271.9 ms: the device rebuilds nothing |
| Host's search, one thread of a Ryzen 7 5700X | 21.3 ms median, 72.8 ms at most |
| leanVRF secret of a slot | 5.8 ms, 161 ms or 315 ms, at the start, the middle or the end of its batch of 1,024 |
| Full keys, one thread of the same computer | about 35 hours for leanXMSS, 31 minutes for leanVRF, extrapolated from keys over 2^20 leaves (31.0 s and 0.45 s) |

The app also passed twelve checks of what it must refuse and what it must give again. It refused:

- another message at a leaf already signed;
- a leaf below it;
- a second message at a leaf only started;
- a randomizer whose digest is not a codeword, and one past the bound;
- another admissible randomizer at a leaf signed;
- a key other than the one it is bound to.

It gave back the same first randomizer for the same message, and the same signature for the same randomizer. After a new start of the same message, it took only the randomizer it had recorded. In the emulator the same run gives the same results, at the emulator's speed.

### A pulled cable

A Nano S Plus takes its power from the USB cable. The app then signed one leaf after another: 104 signatures, leaves 90 to 193, all verified and byte-identical to the reference signer's. Signed this way, each took 339 ms at the median from its start to its last byte read, the host's search included, run as a new process each time (280 to 492 ms). The cable was pulled by hand while the host was sending the randomizer of leaf 194. Back on, with the app open:

- it still refused another key;
- its record held leaf 194, reserved for its message and not signed;
- it refused another message at leaf 194, and leaf 193;
- for the same message at leaf 194 it gave the same first randomizer as before the cut;
- it signed leaf 194 at the least randomizer, and then refused another admissible one;
- the next 10 leaves were signed, verified and byte-identical to the reference's.

The cut did not fall during a flash write, so it does not show what a cut in the middle of one leaves. The app keeps one copy of its record; the validator app keeps two for that reason, and its tests apply that damage to the emulator's saved flash.

The runs are in [`runs/`](runs/):
- [`2026-12-14-chip-1.txt`](runs/2026-12-14-chip-1.txt): version 0.0.1, 20 signatures at 271.8 ms. It reserved the leaf at the end, not at the start: see below.
- [`2026-12-14-chip-2.txt`](runs/2026-12-14-chip-2.txt): version 0.0.2, 30 signatures at 271.5 ms. It forgot its record when a key was loaded again.
- [`2026-12-14-chip-3.txt`](runs/2026-12-14-chip-3.txt): version 0.0.3, the table above.
- [`2026-12-14-chip-3-sign.txt`](runs/2026-12-14-chip-3-sign.txt), [`-steps.txt`](runs/2026-12-14-chip-3-steps.txt) and [`-check.txt`](runs/2026-12-14-chip-3-check.txt): the pulled cable. The steps are what the host logged, and flushed to disk, as it went: each start with its message and first randomizer, and each randomizer the device took.
- [`2026-12-14-keygen.txt`](runs/2026-12-14-keygen.txt): the key generation times.

## How

A leanXMSS signer tries about 130,000 randomizers until the message digest is a codeword. The chip hashes about 850 Keccak permutations a second, so that search alone would take about 155 s. The digest's input holds no secret, so the host does the search:

1. The device reserves the leaf for the message in flash, then gives its first randomizer, which the signature reveals anyway.
2. The host searches.
3. The device checks the codeword, writes the randomizer to flash, and opens its one-time key: one SHAKE256 call and 147 chain steps.

At most one codeword per leaf ever leaves the device. The host can choose among about 16 admissible randomizers instead of taking the least: about 4 bits off the 143-bit classical bound the specification proves. [`HOST-SEARCH.md`](HOST-SEARCH.md) gives the argument. It is heuristic, outside the specification's Lean proof, and needs an outside review.

The first version of the app gave the first randomizer before the leaf was reserved. A hostile host could then have had it for many messages at one leaf, and chosen among all their codewords. The leaf is now reserved before the randomizer leaves the device. The second version forgot its record when a key was loaded, so a host could load the same key again and sign its leaves again. The app now binds to the first key it loads.

## Build and run

The app, with Ledger's SDK as for the validator app:

```
cd pq/xmss-bench && make
```

Built here from this folder, with the SDK the runs used, `bin/app.hex` has SHA-256 `54a4d99394ab90142c787de6980251f0a5ce168e3d0966cf3a3f22235b124792`, the file that ran on the chip; `ledgerblue.loadApp` reported the app hash `749a0504…` when it was loaded.

The host tool fetches leanVM from GitHub at `bd4218f`:

```
cd pq/host && cargo build --release
```

Then, with the app open in Speculos or on a device:

```
python pq/xmss_bench.py tcp 9999 20    # Speculos's APDU port
python pq/xmss_bench.py usb 30         # a device, over HID (ledgerblue)
```

The app binds to the first key it is given, so keep the test seed between runs: `XMSS_SEED_FILE=seed.hex` makes it the first time and reads it after. For the pulled cable, with the same seed file:

```
XMSS_LOG=steps.txt python pq/xmss_restart.py usb sign 600    # pull the cable during it
XMSS_LOG=steps.txt python pq/xmss_restart.py usb check       # once the app is open again
```

## Not done yet

- leanXMSS in the validator app: duties, the leaf record by slot and message type of EIP-8530, keys imported encrypted instead of in the clear, and the export that moves a record to another device.
- A full key. Key generation runs on an offline computer, about 35 hours on one thread.
- A post-quantum validator client in front of it.
- An outside review of the host's search.
