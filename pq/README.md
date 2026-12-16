# leanXMSS on the Nano S Plus

[Amendment 1](https://research.lido.fi/t/rfp-open-ethereum-validator-signers-for-on-prem-and-isolated-hardware/12209/21) of Lido's RFP requires signers to support leanXMSS, the hash-based signature Ethereum plans to use for validators in place of BLS ([EIP-8530](https://eips.ethereum.org/EIPS/eip-8530)). It asks device teams to measure signing speed first. This folder is that measurement: a test app that signs leanXMSS on a Nano S Plus, each signature checked against the reference code.

**A measuring tool, not a signer.** The app takes a test key over USB in the clear, signs random messages, and keeps the simplest record: one leaf that only goes up. The first key loaded binds the app to it, all of it: the chain seed, the seed of the randomizers and the public key. It takes no other key, even one with the same public key, until it is reinstalled, which empties its flash. Its record stays through restarts and power cuts. It keeps one copy of that record, where the validator app keeps two. It is not part of the validator app, and it must never hold a key that matters.

## Results

On 2026-12-15, on a Nano S Plus with OS 1.7.0, version 0.0.5 of the app, at the specification's 160-bit parameters: [ethereum/lean-xmss](https://github.com/ethereum/lean-xmss), `leanXMSS:h32w4T160`, as leanEthereum/leanVM implements it at [`0d52495`](https://github.com/leanEthereum/leanVM/tree/0d5249571e9b7fccd02e2b7a3f610b036095c65b). The test key covers leaves 0 to 1023: a pruned key, whose public key is not the specification's, but each signature costs the same work. Each signature was checked with `lean_xmss::verify` and compared with `lean_xmss::sign`.

| | |
| --- | --- |
| Signatures | 120, all verified, each byte-identical to the reference signer's |
| Device, per signature, USB included | **89.0 ms** median, 82.6 to 108.1, with XKCP's Keccak and the chains whose digit is 3 left out, the app's default |
| …the start, with its flash write | 7.9 ms |
| …the one-time key opened, with its flash write | 32.5 ms |
| …940 bytes out at the median (880 to 1,120) | 48.6 ms |
| Start to end, the host's search included | 105.0 ms median: about 28 signatures in 3 s |
| Every chain, with XKCP's Keccak | 160.1 ms |
| Keccak-f[1600] permutation | 1,144 µs in the app's compact loop, 288 µs with XKCP's ARMv7-M assembly |
| First signature after loading the key | the same as the others: the device rebuilds nothing |
| Host's search, the 16 threads of a Ryzen 7 5700X | 7.1 ms median, 29.3 ms at most |
| leanVRF secret of a slot | 4.9 ms, 48.4 ms or 92.3 ms, at the start, the middle or the end of its batch of 1,024 |
| Full leanXMSS key, all 2^32 leaves, measured | 4 h 44 min on the 16 threads of the same computer (4 h 13 min at the parameters before); 64 signatures from leaf 0 to the last one verify |
| Full keys on one thread | about 43 hours for leanXMSS, 35 minutes for leanVRF, extrapolated from keys over 2^20 leaves (38.0 s and 0.51 s) |

The four ways, 30 signatures each, are in [HOST-SEARCH.md](HOST-SEARCH.md#what-the-device-measured-nano-s-plus-os-170-2026-12-15). The app also passed seventeen checks of what it must refuse, sign or give again. It refused:

- another message at a leaf already signed;
- a leaf below it;
- a second message at a leaf only started;
- a randomizer whose digest is not a codeword, and one past the bound;
- a FINISH that is neither every chain nor the 3s left out;
- another admissible randomizer at a leaf signed;
- the same public key with another SK.prf, and with another seed;
- a key other than the one it is bound to.

It started a new leaf, and signed it at the least randomizer. It gave back the same first randomizer for the same message, and the same signature for the same randomizer. With every chain, the chain ends it gave were those the host puts back when they are left out. After a new start of the same message, it took only the randomizer it had recorded. It loaded its own key again. In the emulator the same run gives the same results, at the emulator's speed.

The specification moved to these parameters on 2026-12-14 ([pull request 20](https://github.com/ethereum/lean-xmss/pull/20): 20-byte values, `v = 80`, `T = 160`, 40-byte keys and messages), and leanVM on 2026-12-15. At the parameters before (`leanXMSS:n18:h32:w4v72T147`, leanVM `bd4218f`), version 0.0.4 took 83.1 ms on the device and 95.0 ms from start to end, about 31 signatures in 3 s, with the same 17 checks passed ([run](runs/2026-12-15-chip-4.txt)).

### A pulled cable

A Nano S Plus takes its power from the USB cable. Version 0.0.5 signed one leaf after another, the 3s left out: 43 signatures, leaves 158 to 200, all verified and byte-identical to the reference signer's. Their times, 100 to 1,476 ms from start to end, are not a measurement: other jobs ran beside them, among them the full-key build on all 16 threads. Then the cable was pulled by hand, after the device had answered the start of leaf 201 and before it took a randomizer for it. It was plugged back in, but Windows kept it from WSL (usbipd found it in use by Windows), so it was unplugged and plugged in once more, and it reached WSL about 20 minutes after the cut. With the app open, and the full-key build paused:

- its record held leaf 201, reserved and not signed: the leaf the host had started;
- it still refused another key;
- it refused another message at leaf 201, and leaf 200;
- for the same message at leaf 201 it gave the same first randomizer as before the cut;
- it then signed leaf 201, its first signature there, and refused another admissible randomizer at it;
- the next 10 leaves were signed, verified and byte-identical to the reference's, in 91 to 123 ms each, 104 ms at the median.

Version 0.0.4 had been cut the same way earlier that day, after the device signed leaf 162 and before the host read it: back on, its record held leaf 162 signed, an answer lost to the cut. Version 0.0.3 had been cut on 2026-12-14 while the host was sending a randomizer: its record held that leaf reserved and not signed. Each behaved as above. None of the cuts is known to have fallen during a flash write, so they do not show what a cut in the middle of one leaves. The app keeps one copy of its record; the validator app keeps two for that reason, and its tests apply that damage to the emulator's saved flash.

The runs are in [`runs/`](runs/):
- [`2026-12-14-chip-1.txt`](runs/2026-12-14-chip-1.txt): version 0.0.1, 20 signatures at 271.8 ms. It reserved the leaf at the end, not at the start: see below.
- [`2026-12-14-chip-2.txt`](runs/2026-12-14-chip-2.txt): version 0.0.2, 30 signatures at 271.5 ms. It forgot its record when a key was loaded again.
- [`2026-12-14-chip-3.txt`](runs/2026-12-14-chip-3.txt): version 0.0.3, 30 signatures at 271.4 ms. It bound only the public key: see below.
- [`2026-12-14-chip-3-sign.txt`](runs/2026-12-14-chip-3-sign.txt), [`-steps.txt`](runs/2026-12-14-chip-3-steps.txt) and [`-check.txt`](runs/2026-12-14-chip-3-check.txt): the pulled cable. The steps are what the host logged, and flushed to disk, as it went: each start with its message and first randomizer, and each randomizer the device took.
- [`2026-12-15-chip-4.txt`](runs/2026-12-15-chip-4.txt): version 0.0.4, at the parameters before.
- [`2026-12-15-chip-4-sign.txt`](runs/2026-12-15-chip-4-sign.txt), [`-steps.txt`](runs/2026-12-15-chip-4-steps.txt) and [`-check.txt`](runs/2026-12-15-chip-4-check.txt): its pulled cable.
- [`2026-12-15-chip-5.txt`](runs/2026-12-15-chip-5.txt): version 0.0.5, at the 160-bit parameters, the table above.
- [`2026-12-15-chip-5-sign.txt`](runs/2026-12-15-chip-5-sign.txt), [`-steps.txt`](runs/2026-12-15-chip-5-steps.txt) and [`-check.txt`](runs/2026-12-15-chip-5-check.txt): its pulled cable.
- [`2026-12-14-keygen.txt`](runs/2026-12-14-keygen.txt) and [`2026-12-15-keygen-160.txt`](runs/2026-12-15-keygen-160.txt): the key generation times on one thread, at each parameter set.
- [`2026-12-15-fullkey.txt`](runs/2026-12-15-fullkey.txt) and [`2026-12-15-fullkey-160.txt`](runs/2026-12-15-fullkey-160.txt): the full leanXMSS key, on 16 threads, at each parameter set.

## How

A leanXMSS signer tries about 84,000 randomizers until the message digest is a codeword. The chip takes 288 µs a Keccak permutation with its fastest code, so that search alone would take about 24 s. The digest's input holds no secret, so the host does the search:

1. The device reserves the leaf for the message in flash, then gives its first randomizer, which the signature reveals anyway.
2. The host searches.
3. The device checks the codeword, writes the randomizer to flash, and opens its one-time key: one SHAKE256 call and 160 chain steps. Since version 0.0.4 the host can ask it to leave out the chains whose digit is 3. Those carry the chain's end, which is public: the host puts it back, and the device walks about 59 steps instead of 160.

At most one codeword per leaf ever leaves the device. The host can choose among about 25 admissible randomizers instead of taking the least: about 5 bits off the 159-bit bound the specification proves. [`HOST-SEARCH.md`](HOST-SEARCH.md) gives the argument. It is heuristic, outside the specification's Lean proof, and needs an outside review.

The first version of the app gave the first randomizer before the leaf was reserved. A hostile host could then have had it for many messages at one leaf, and chosen among all their codewords. The leaf is now reserved before the randomizer leaves the device. The second version forgot its record when a key was loaded, so a host could load the same key again and sign its leaves again. The third bound only the public key. A host could then load the same public key with a seed of the randomizers of its own, know every first randomizer in advance, and search offline for two messages with one codeword: about 2^82 hash calls by my count at the parameters it had, where the specification proved 143 bits. The test key is in the clear, so there was nothing to take there. The flaw shows what a signer needs: the whole key imported as one authenticated piece. Version 0.0.4 binds to all of the key, and version 0.0.5 moves to the 160-bit parameters.

## Build and run

The app, with Ledger's SDK as for the validator app:

```
cd pq/xmss-bench && make
```

Built here from this folder, with the SDK the runs used, `bin/app.hex` has SHA-256 `b03dc636e98259da53e482c57029d9428775061d6f11ca3cb6b55b0d01af47c8`, the file that ran on the chip; `ledgerblue.loadApp` reported the app hash `c4a0336b…` when it was loaded.

The host tool fetches leanVM from GitHub at `0d52495`:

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

- leanXMSS in the validator app: duties, the leaf records of EIP-8530 (by slot and message type) and EIP-8558 (a new leaf for each message), keys imported encrypted instead of in the clear, and the export that moves a record to another device.
- A post-quantum validator client in front of it.
- An outside review of the host's search.
