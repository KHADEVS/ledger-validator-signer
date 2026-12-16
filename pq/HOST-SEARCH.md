# leanXMSS on a Nano S Plus: the host searches the randomizer

A note on how the test app XMSS Bench signs leanXMSS on a Ledger Nano S Plus, and on what that costs
in security. The scheme is the specification's at 160 bits ([ethereum/lean-xmss](https://github.com/ethereum/lean-xmss),
context `leanXMSS:h32w4T160`), as leanEthereum/leanVM implements it at `0d52495` (`crates/lean_xmss`).
It's a heuristic argument, not a proof, and it needs an outside review.

## Why the host searches

A leanXMSS signer tries randomizers `R = R_0 + c`, `c = 0, 1, ...`, until the message digest
`Keccak-256(R | P | root | FRAME | M | BE32(e))` is a codeword: its first 80 two-bit digits must sum
to 160. A digest is a codeword with probability `p = 1.19e-5` (`2^-16.36`), so a signature takes about
84,352 trials, one Keccak permutation each. The Nano S Plus takes 288 µs a permutation with the app's
fastest Keccak (measured). That is about 24 s per signature if the device searches on its own.

The digest's input holds no secret. `R_0 = Keccak-256(SK.prf | P | FRAME | M | BE32(e))` is secret
until it's revealed, but the signature reveals it anyway: it carries `R = R_0 + c`, and `c` is
small. So the device can hand `R_0` to the host and let the host search. The device then checks the
codeword (one permutation) and opens its one-time key at that codeword: one SHAKE256 call for the
80 chain starts (12 permutations) and 160 chain steps. `verify` accepts any admissible randomizer:
it doesn't check that `c` is the least one.

## The protocol

1. **START (e, M).** The device checks its record and writes "leaf `e` is reserved for `M`" to
   flash. Only then does it compute and return `R_0`. It refuses a leaf below the record's. It also
   refuses another message at the record's leaf. The same message at that leaf gets the same
   `R_0`.
2. **The host** searches the least `c` such that the digest under `R_0 + c` is a codeword.
3. **FINISH (c).** The device refuses `c >= 2^21` and refuses a `c` whose digest is not a
   codeword. It writes `c` to flash before it computes anything of the one-time key, then returns
   `R = R_0 + c` and the 80 chain values, or, if the host asks, only those whose digit isn't 3
   ([below](#the-chains-whose-digit-is-3)). The same `c` again gives the same signature, for an
   answer lost on the way. Another `c` at that leaf is refused, even an admissible one.
4. **The host** adds the leaf index and the authentication path from its copy of the public tree.

So at most one codeword per leaf ever leaves the device, as for the reference signer. The record stays
through restarts and power cuts. The test app binds to the first key it loads, all four values of it
(the seed of the chain starts, `SK.prf`, `P` and `root`). Loading that key again doesn't reset the
record, and any other key is refused, even one with the same public key.

The reservation at START matters. Without it, a host could get `R_0` for many messages at one leaf
before committing to any. It could then choose among all their codewords. The first version of the
test app had that flaw. The second forgot its record when a key was loaded again. The third, version
0.0.3, bound only the public key, which let a host choose the codeword
([below](#what-the-device-must-hold-fixed)). Version 0.0.4 binds the whole key. Version 0.0.5 moves
to the specification's 160-bit parameters, and the measurements below are from it.

## What the host gains

In the specification the signer takes the least admissible `c`. The codeword is a function of
`(M, e)` and the secret key, so an adversary can't steer it. Here a hostile host (root on the host,
the RFP's adversary) may finish with any admissible `c` below `2^21`. It chooses among `K`
codewords, `K` the number of admissible values below the bound:

| Bound | Mean K | log2 | No admissible c below the bound |
|---|---|---|---|
| 2^20 | 12.4 | 3.6 | 4.0e-6 per signature |
| **2^21** (used) | **24.9** | **4.6** | **1.6e-11** |
| 2^22 | 49.7 | 5.6 | 2.5e-22 |

With `2^21`, `K` is Poisson with mean 24.9, and `P(K >= 64)` is about `4.2e-11`. In the chip run
at these parameters, the host counted `K` for three signatures: 25, 25 and 29
([run](runs/2026-12-15-chip-5.txt)).

The specification proves (in Lean 4) strong unforgeability at 159 bits: in its most conservative
counting, a classical adversary with budget `q` forges with probability at most `(q + 126) / 2^159`.
A forgery
targets one leaf: it needs a message and randomizer whose codeword is next to the signed one (one
digit lowered, another raised), then a preimage on a chain. Within one leaf, choosing the signed
codeword among `K` random codewords can at most multiply the attack's chance by `K`, by a union bound
over the choices. Leaves don't share hash inputs: every input carries the leaf index or its address.
So the choices made at other leaves don't add up at the target leaf. Heuristically the bound becomes
about `K * (q + 126) / 2^159`, which is about **154 bits** classical for `K = 25`, and about 153
bits for `K = 64`. The same union bound costs a quantum bound at most the same 5 bits.

The Lean proof doesn't cover this mode, and it doesn't cover pruned keys either. Before anyone
relies on it, the leanXMSS authors or another cryptographer should check the argument. A smaller
bound trades bits for missed signatures: `2^20` costs about 3.6 bits, but about one signature in
250,000 would fail.

## What the device must hold fixed

The argument above needs `R_0` to be out of the host's hands. `R_0` comes from `SK.prf`. A host that
can make the device sign with an `SK.prf` of its own knows `R_0` for every message, so it can work
the whole search offline. For each `SK.prf` it tries, it gets a codeword for `(M, e)`. It can also
compute codewords for messages of its own choosing, with randomizers of its own choosing. Once two
of these codewords are equal, it loads its `SK.prf`, has the device sign `M` at leaf `e`, and the
same chain values sign the second message. At the parameters version 0.0.3 had, that was a birthday
search over the about `2^127` codewords, each costing about `2^17` trials: by my count about `2^82`
hash calls, far below what the scheme gave then. This is my estimate and it hasn't been reviewed.

Version 0.0.3 bound only `P` and `root`, the public key. A host could load that public key again
with another `SK.prf`, and the device took it. The test app holds its test key in the clear, so
there was nothing to steal there. But the attack shows what a signer needs. The device must hold
the chain seed, `SK.prf`, `P` and `root` as one key, imported in one authenticated piece, and must
never sign under a part of it changed. Version 0.0.4 hashes all four values when it binds, and
refuses a key whose hash differs, even when the public key is the same. The emulator runs check
both cases: the same public key with another `SK.prf`, and with another chain seed.

A changed chain seed alone gives signatures that don't verify, since the leaf no longer matches.
So it costs liveness, not security. A host that moves the leaf record far ahead also costs liveness
only, like a far-future vote in a BLS signer's record. The test app keeps its record in one copy;
a signer keeps two, as the validator app does, so that a cut write leaves one whole.

## The chains whose digit is 3

A codeword digit `d` opens its chain `d` steps from its start. A chain is 3 steps long (`w = 4`), so
at digit 3 the signature carries the chain's end. That end is part of the one-time public key, which
hashes into the leaf. It isn't secret: whoever holds the public tree can recompute it. On codewords,
a digit is 3 with probability 0.420 (exact count: 0.119, 0.183, 0.279 and 0.420 for 0 to 3), so a
signature has 33.6 of its 80 chains at their end on average.

With `FINISH` and P1 = 1, the device leaves those chains out. It squeezes the chain starts only up
to the last chain it returns, walks the chains whose digit isn't 3, and returns them in order; the
host puts the chain ends back. On average the
device walks 59.2 chain steps instead of 160 and sends about 948 bytes instead of 1,620. What it
returns is a subset of what it returned before, so the host learns nothing new. P1 = 0 still
returns every chain.

The host needs the chain ends of the leaf it signs. The test host computes them from the seed it
holds. A signer's host would get them from the offline computer that made the key, together with
the tree, and can check them: they hash to the leaf, and the authentication path ties the leaf to
`root`. The emulator runs check that the signatures are byte-identical either way. On the chip,
leaving them out took a signature from 160.1 ms to 89.0 ms ([below](#what-the-device-measured-nano-s-plus-os-170-2026-12-15)).

At the parameters before (`v = 72`, `T = 147`, 18-byte values; version 0.0.4), a digit was 3 with
probability 0.436, and the device walked 52.8 chain steps instead of 147.

## What the device measured (Nano S Plus, OS 1.7.0, 2026-12-15)

Version 0.0.5, at the 160-bit parameters, with a test key over leaves 0 to 1023: a pruned key,
outside the specification's public key, but each signature costs the same work. Each signature was
checked with `lean_xmss::verify` and compared with `lean_xmss::sign` ([run](runs/2026-12-15-chip-5.txt)).

- **Keccak-f[1600]:** 1,144 µs a permutation in the app's compact loop, 288 µs with the ARMv7-M
  assembly of the [XKCP](https://github.com/XKCP/XKCP). Both reach the same state.
- **120 of 120 signatures verify**, and each is byte-identical to the reference signer's, since the
  host took the least `c`: 30 in each of the four ways below.

  | Keccak, chains | Device, USB included | FINISH | Out | Host search | Start to end |
  |---|---|---|---|---|---|
  | compact loop, every chain | 307.5 ms (306.5 to 309.2) | 213.8 ms | 1,620 bytes, 84.7 ms | 4.4 ms | 318.8 ms |
  | compact loop, the 3s left out | 153.4 ms (127.0 to 180.9) | 96.0 ms | 960 bytes, 48.7 ms | 5.5 ms | 169.9 ms |
  | XKCP, every chain | 160.1 ms (159.3 to 161.1) | 67.4 ms | 1,620 bytes, 84.7 ms | 6.9 ms | 174.6 ms |
  | **XKCP, the 3s left out** | **89.0 ms** (82.6 to 108.1) | 32.5 ms | 940 bytes, 48.6 ms | 7.1 ms | **105.0 ms** |

  Medians. START, with its flash write, took 7.9 to 9.0 ms; FINISH is with its flash write. With
  the 3s left out, the signatures held 840 to 1,120 bytes, 961.3 on average. The host search ran on
  the 16 threads of a Ryzen 7 5700X, 29.3 ms at most; it was slower than at the parameters before
  (4.1 ms) though it needs fewer trials, which was not looked into. The last line is the app's
  default: about 28 signatures in the 3 s before a validator's attestation is due.
- **The first signature after loading the key: 306.7 ms**, against a median of 307.5 ms for its
  30. The device rebuilds nothing; the host keeps the public tree.
- **All 17 behaviour checks pass:**
  - refused: another message at a signed leaf, and a lower leaf;
  - started a new leaf, then refused a second message at it, a leaf only started;
  - the same `R_0` for the same message;
  - refused: a `c` that isn't a codeword, `c = 2^21`, and a FINISH that is neither every chain
    nor the 3s left out;
  - signed at the least `c`, the 3s left out;
  - the same signature for the same `c`, and with every chain the chain ends the host put back;
  - refused: another admissible `c`;
  - after a new START of the same message, only the recorded `c`;
  - refused: the same public key with another SK.prf, the same public key with another seed, and
    another key; its own key loaded again.
- **A pulled cable** ([sign](runs/2026-12-15-chip-5-sign.txt),
  [steps](runs/2026-12-15-chip-5-steps.txt), [check](runs/2026-12-15-chip-5-check.txt)). The app
  signed leaves 158 to 200, the 3s left out, beside other jobs, so their times are not a
  measurement. The cable was pulled by hand after the START of leaf 201 was answered and before the
  device took a `c` for it. Back on, the record held leaf 201 reserved and not signed. The device
  still refused another key, another message at leaf 201 and leaf 200, gave the same `R_0` for the
  same message, signed leaf 201 at its first `c`, refused another admissible one, and signed the
  next 10 leaves in 91 to 123 ms each. With version 0.0.4 the cut had come after the device signed a
  leaf and before the host read it: the record held that leaf signed, an answer lost
  ([check](runs/2026-12-15-chip-4-check.txt)). With 0.0.3 it had come, as here, before a `c` was
  taken ([check](runs/2026-12-14-chip-3-check.txt)). None is known to have fallen during a flash
  write.
- **leanVRF** (`crates/lean_vrf`): the device returns slot `i`'s secret, the 40 bytes at `40 (i mod
  1024)` of `SHAKE256("VRF_SECRET" | seed | LE64(i / 1024))`, and the host adds the path. Each secret
  equalled the reference's and its proof verified. The time depends on the slot's place in its
  batch of 1,024:

  | Slot's place in its batch | Time |
  |---|---|
  | 0 | 4.9 ms |
  | 511 | 48.4 ms |
  | 700 (slot 1724) | 65.9 ms |
  | 1023 | 92.3 ms |

  A proposer reveals once per block it proposes.

### At the parameters before (version 0.0.4, `leanXMSS:n18:h32:w4v72T147`)

The same run with 18-byte values, `v = 72` and `T = 147` ([run](runs/2026-12-15-chip-4.txt)): 120 of
120 signatures verified and byte-identical; XKCP with the 3s left out took 83.1 ms on the device
(66.2 to 90.2) and 95.0 ms from start to end, with 4.1 ms of host search; every chain took 144.0 ms;
the 17 checks passed; leanVRF took 6.0 to 86.0 ms. The 160-bit parameters cost the device about
6 ms a signature, and 10 ms from start to end.

## Keys

Key generation can't run on the device. The full key is `266 * 2^32` permutations, and the full
leanVRF tree about `2^33.2`. On one thread of a Ryzen 7 5700X, a pruned key over `2^20` leaves took
38.0 s and a leanVRF key over `2^20` slots took 0.51 s ([run](runs/2026-12-15-keygen-160.txt)). That
gives about 43 hours for the full leanXMSS key and 35 minutes for the full leanVRF tree on one thread.
The reference code builds on one thread for now.

The subtrees under the `2^22` nodes ten levels above the leaves don't depend on one another, so
`xmss-host full` builds them on every thread and writes each node to a file as it's made: a run
cut short goes on from there. Its nodes matched the reference's on keys over `2^14`, `2^16` and
`2^20` leaves, at both parameter sets. The full key, all `2^32` leaves, took **4 h 44 min** on the
16 threads of the same Ryzen 7 5700X, at the lowest priority, with other jobs beside it in its first
hour; a 17-minute pause is left out. The levels above took 1.1 s and loading the key into `lean_xmss`
1.1 s. Then 64 signatures by `lean_xmss::sign`, at leaves spread from leaf 0 to the last one, all
verified against the public key ([run](runs/2026-12-15-fullkey-160.txt)). At the parameters before,
the same took 4 h 13 min ([run](runs/2026-12-15-fullkey.txt)). The leanVRF tree has not been built
in full.

So keys are made on an offline computer and their seeds go into the device encrypted. The RFP
allows this, but the offline computer then holds the seeds while it builds the tree, and the threat
model has to say so. The host keeps the public tree for the leaves in use: under EIP-8530, leaves
go by slot and message type; under EIP-8558, one after another. It needs no secret to build a path.
