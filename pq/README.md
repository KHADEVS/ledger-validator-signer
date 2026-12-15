# leanXMSS on the Nano S Plus

[Amendment 1](https://research.lido.fi/t/rfp-open-ethereum-validator-signers-for-on-prem-and-isolated-hardware/12209/21) of Lido's RFP requires signers to support leanXMSS, the hash-based signature Ethereum plans to use for validators in place of BLS ([EIP-8530](https://eips.ethereum.org/EIPS/eip-8530)). It asks device teams to measure signing speed first. This folder is that measurement: a test app that signs leanXMSS on a Nano S Plus, each signature checked against the reference code.

**A measuring tool, not a signer.** The app takes a test key over USB in the clear, signs random messages, and keeps the simplest record: one leaf that only goes up. The first key loaded binds the app to it, all of it: the chain seed, the seed of the randomizers and the public key. It takes no other key until it is reinstalled, even one with the same public key, which empties its flash, and its record stays through restarts and power cuts. It keeps one copy of that record, where the validator app keeps two. It is not part of the validator app, and it must never hold a key that matters.

## Results

On 2026-12-15, on a Nano S Plus with OS 1.7.0, version 0.0.4 of the app. The leanXMSS is leanEthereum/leanVM at [`bd4218f`](https://github.com/leanEthereum/leanVM/tree/bd4218f781fdc46e7eab227d458946c710bd1bdf), `leanXMSS:n18:h32:w4v72T147`. The test key covers leaves 0 to 1023: a pruned key, whose public key is not the specification's, but each signature costs the same work. Each signature was checked with `lean_xmss::verify` and compared with `lean_xmss::sign`.

| | |
| --- | --- |
| Signatures | 120, all verified, each byte-identical to the reference signer's |
| Device, per signature, USB included | **83.1 ms** median, 66.2 to 90.2, with XKCP's Keccak and the chains whose digit is 3 left out, the app's default |
| …the start, with its flash write | 7.9 ms |
| …the one-time key opened, with its flash write | 31.2 ms |
| …756 bytes out at the median (648 to 864) | 43.8 ms |
| Start to end, the host's search included | 95.0 ms median: about 31 signatures in 3 s |
| The same work as version 0.0.3, every chain and the app's compact Keccak | 282.0 ms (0.0.3: 271.4 ms) |
| Keccak-f[1600] permutation | 1,173 µs in the app's compact loop, 296 µs with XKCP's ARMv7-M assembly |
| First signature after loading the key | the same as the others: the device rebuilds nothing |
| Host's search, the 16 threads of a Ryzen 7 5700X | 4.1 ms median, 28.0 ms at most |
| leanVRF secret of a slot | 6.0 ms, 46.0 ms or 86.0 ms, at the start, the middle or the end of its batch of 1,024 (0.0.3: 5.8, 161 and 315 ms) |
| Full leanXMSS key, all 2^32 leaves, measured | 4 h 13 min on the 16 threads of the same computer; 64 signatures from leaf 0 to the last one verify |
| Full keys on one thread | about 35 hours for leanXMSS, 31 minutes for leanVRF, extrapolated from keys over 2^20 leaves (31.0 s and 0.45 s) |

The four ways, 30 signatures each, are in [HOST-SEARCH.md](HOST-SEARCH.md#what-the-device-measured-nano-s-plus-os-170-2026-12-15). The app also passed seventeen checks of what it must refuse and what it must give again. It refused:

- another message at a leaf already signed;
- a leaf below it;
- a second message at a leaf only started;
- a randomizer whose digest is not a codeword, and one past the bound;
- a FINISH that is neither every chain nor the 3s left out;
- another admissible randomizer at a leaf signed;
- the same public key with another SK.prf, and with another seed;
- a key other than the one it is bound to.

It gave back the same first randomizer for the same message, and the same signature for the same randomizer. With every chain, the chain ends it gave were those the host puts back when they are left out. After a new start of the same message, it took only the randomizer it had recorded. It loaded its own key again. In the emulator the same run gives the same results, at the emulator's speed.

### A pulled cable

A Nano S Plus takes its power from the USB cable. Version 0.0.4 signed one leaf after another, the 3s left out: 40 signatures, leaves 122 to 161, all verified and byte-identical to the reference signer's, 97.5 ms at the median from start to end (80 to 126), the host's search included. The cable was pulled by hand 8 s in. Back on, with the app open:

- its record held leaf 162, signed with the least randomizer, whose signature the host had not read: an answer lost to the cut;
- it still refused another key;
- it refused another message at leaf 162, and leaf 161;
- for the same message at leaf 162 it gave the same first randomizer as before the cut;
- at the recorded randomizer it gave the same signature again, and refused another admissible one;
- the next 10 leaves were signed, verified and byte-identical to the reference's, in 81 to 117 ms each.

Version 0.0.3 had been cut the same way on 2026-12-14, while the host was sending a randomizer: back on, its record held that leaf reserved and not signed, and it behaved as above. Neither cut fell during a flash write, so they do not show what a cut in the middle of one leaves. The app keeps one copy of its record; the validator app keeps two for that reason, and its tests apply that damage to the emulator's saved flash.

The runs are in [`runs/`](runs/):
- [`2026-12-14-chip-1.txt`](runs/2026-12-14-chip-1.txt): version 0.0.1, 20 signatures at 271.8 ms. It reserved the leaf at the end, not at the start: see below.
- [`2026-12-14-chip-2.txt`](runs/2026-12-14-chip-2.txt): version 0.0.2, 30 signatures at 271.5 ms. It forgot its record when a key was loaded again.
- [`2026-12-14-chip-3.txt`](runs/2026-12-14-chip-3.txt): version 0.0.3, 30 signatures at 271.4 ms. It bound only the public key: see below.
- [`2026-12-14-chip-3-sign.txt`](runs/2026-12-14-chip-3-sign.txt), [`-steps.txt`](runs/2026-12-14-chip-3-steps.txt) and [`-check.txt`](runs/2026-12-14-chip-3-check.txt): the pulled cable. The steps are what the host logged, and flushed to disk, as it went: each start with its message and first randomizer, and each randomizer the device took.
- [`2026-12-15-chip-4.txt`](runs/2026-12-15-chip-4.txt): version 0.0.4, the table above.
- [`2026-12-15-chip-4-sign.txt`](runs/2026-12-15-chip-4-sign.txt), [`-steps.txt`](runs/2026-12-15-chip-4-steps.txt) and [`-check.txt`](runs/2026-12-15-chip-4-check.txt): its pulled cable.
- [`2026-12-14-keygen.txt`](runs/2026-12-14-keygen.txt): the key generation times on one thread.
- [`2026-12-15-fullkey.txt`](runs/2026-12-15-fullkey.txt): the full leanXMSS key, on 16 threads.

## How

A leanXMSS signer tries about 130,000 randomizers until the message digest is a codeword. The chip hashes about 850 Keccak permutations a second, so that search alone would take about 155 s. The digest's input holds no secret, so the host does the search:

1. The device reserves the leaf for the message in flash, then gives its first randomizer, which the signature reveals anyway.
2. The host searches.
3. The device checks the codeword, writes the randomizer to flash, and opens its one-time key: one SHAKE256 call and 147 chain steps. Since version 0.0.4 the host can ask it to leave out the chains whose digit is 3. Those carry the chain's end, which is public: the host puts it back, and the device walks about 53 steps instead of 147.

At most one codeword per leaf ever leaves the device. The host can choose among about 16 admissible randomizers instead of taking the least: about 4 bits off the 143-bit classical bound the specification proves. [`HOST-SEARCH.md`](HOST-SEARCH.md) gives the argument. It is heuristic, outside the specification's Lean proof, and needs an outside review.

The first version of the app gave the first randomizer before the leaf was reserved. A hostile host could then have had it for many messages at one leaf, and chosen among all their codewords. The leaf is now reserved before the randomizer leaves the device. The second version forgot its record when a key was loaded, so a host could load the same key again and sign its leaves again. The third bound only the public key. A host could then load the same public key with a seed of the randomizers of its own, know every first randomizer in advance, and search offline for two messages with one codeword: about 2^82 hash calls by my count, not 2^139. The test key is in the clear, so there was nothing to take there. The flaw shows what a signer needs: the whole key imported as one authenticated piece. Version 0.0.4 binds to all of the key.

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

The bench times one Keccak permutation in each of the app's two implementations: a compact one in C, and [XKCP](https://github.com/XKCP/XKCP)'s ARMv7-M assembly, the default. It then signs 20 or 30 messages in each of four ways, each implementation with every chain or with the chains whose digit is 3 left out. Every signature is checked against the reference. Then come the checks of what the app must refuse, and leanVRF.

The app binds to the first key it is given, so keep the test seed between runs: `XMSS_SEED_FILE=seed.hex` makes it the first time and reads it after. For the pulled cable, with the same seed file:

```
XMSS_LOG=steps.txt python pq/xmss_restart.py usb sign 600    # pull the cable during it
XMSS_LOG=steps.txt python pq/xmss_restart.py usb check       # once the app is open again
```

[`ci.sh`](ci.sh) runs the bench and a restart in Speculos, the emulator stopped while it signs. The repository's CI runs it on every push to `main` and every pull request.

## Not done yet

- leanXMSS in the validator app: duties, the leaf record by slot and message type of EIP-8530, keys imported encrypted instead of in the clear, and the export that moves a record to another device.
- A post-quantum validator client in front of it.
- An outside review of the host's search.
