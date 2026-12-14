# leanXMSS on a Nano S Plus: the host searches the randomizer

A note on how the test app XMSS Bench signs leanXMSS (leanEthereum/leanVM at `bd4218f`,
`crates/lean_xmss`, context `leanXMSS:n18:h32:w4v72T147`) on a Ledger Nano S Plus, and on what that
costs in security. It's a heuristic argument, not a proof, and it needs an outside review.

## Why the host searches

A leanXMSS signer tries randomizers `R = R_0 + c`, `c = 0, 1, ...`, until the message digest
`Keccak-256(R | P | root | FRAME | M | BE32(e))` is a codeword: its first 72 two-bit digits must sum
to 147. A digest is a codeword with probability `p = 7.69e-6`, so a signature takes about 129,958
trials, one Keccak permutation each. The Nano S Plus computes about 850 permutations a second
(measured: 1,175 us in the app, 1,192 us through the OS). That is about 155 s per signature if the
device searches on its own.

The digest's input holds no secret. `R_0 = Keccak-256(SK.prf | P | FRAME | M | BE32(e))` is secret
until it's revealed, but the signature reveals it anyway: it carries `R = R_0 + c`, and `c` is
small. So the device can hand `R_0` to the host and let the host search. The device then checks the
codeword (one permutation) and opens its one-time key at that codeword: one SHAKE256 call for the
72 chain starts (10 permutations) and 147 chain steps. `verify` accepts any admissible randomizer:
it doesn't check that `c` is the least one.

## The protocol

1. **START (e, M).** The device checks its record and writes "leaf `e` is reserved for `M`" to
   flash. Only then does it compute and return `R_0`. It refuses a leaf below the record's. It also
   refuses another message at the record's leaf. The same message at that leaf gets the same
   `R_0`.
2. **The host** searches the least `c` such that the digest under `R_0 + c` is a codeword.
3. **FINISH (c).** The device refuses `c >= 2^21` and refuses a `c` whose digest is not a
   codeword. It writes `c` to flash before it computes anything of the one-time key, then returns
   `R = R_0 + c` and the 72 chain values. The same `c` again gives the same signature, for an
   answer lost on the way. Another `c` at that leaf is refused, even an admissible one.
4. **The host** adds the leaf index and the authentication path from its copy of the public tree.

So at most one codeword per leaf ever leaves the device, as for the reference signer. The record stays
through restarts and power cuts, and the test app binds to the first key it loads, so loading the key
again doesn't reset it.

The reservation at START matters. Without it, a host could get `R_0` for many messages at one leaf
before committing to any. It could then choose among all their codewords. The first version of the
test app had that flaw. The second forgot its record when a key was loaded again. The measurements
below are from the third, version 0.0.3.

## What the host gains

In the specification the signer takes the least admissible `c`. The codeword is a function of
`(M, e)` and the secret key, so an adversary can't steer it. Here a hostile host (root on the host,
the RFP's adversary) may finish with any admissible `c` below `2^21`. It chooses among `K`
codewords, `K` the number of admissible values below the bound:

| Bound | Mean K | log2 | No admissible c below the bound |
|---|---|---|---|
| 2^20 | 8.1 | 3.0 | 3.1e-4 per signature |
| **2^21** (used) | **16.1** | **4.0** | **9.8e-8** |
| 2^22 | 32.3 | 5.0 | 9.6e-15 |

With `2^21`, `K` is Poisson with mean 16.1, and `P(K >= 48)` is about `1.1e-10`. Counted on the
first three signatures of each run here, on the chip and in the emulator, K was between 4 and 21.

The specification proves (in Lean 4) that a classical adversary with budget `q` forges with
probability at most `(q + 288) * 2^-143`, and it describes an attack at about `2^143.2`. A forgery
targets one leaf: it needs a message and randomizer whose codeword is next to the signed one (one
digit lowered, another raised), then a preimage on a chain. Within one leaf, choosing the signed
codeword among `K` random codewords can at most multiply the attack's chance by `K`, by a union bound
over the choices. Leaves don't share hash inputs: every input carries the leaf index or its address.
So the choices made at other leaves don't add up at the target leaf. Heuristically the bound becomes
about `K * (q + 288) * 2^-143`, which is about **139 bits** classical for `K = 16`, and about 137.4
bits for `K = 48`. The quantum target of about 72 bits would lose at most the same 4 bits.

The Lean proof doesn't cover this mode, and it doesn't cover pruned keys either. Before anyone
relies on it, the leanXMSS authors or another cryptographer should check the argument. A smaller
bound trades bits for missed signatures: `2^20` costs about 3 bits, but about one signature in 3,200
would fail.

## What the device measured (Nano S Plus, OS 1.7.0, 2026-12-14)

A test key over leaves 0 to 1023: a pruned key, outside the specification's public key, but each
signature costs the same work. Each signature was checked with `lean_xmss::verify` and compared
with `lean_xmss::sign`.

- **30 of 30 signatures verify**, and each is byte-identical to the reference signer's, since the
  host took the least `c`.
- **Device time per signature, USB included: 271.4 ms** (median; 270.5 to 274.8).
  - START, with its flash write: 9.0 ms.
  - FINISH, with its flash write and about 159 permutations: 191.8 ms.
  - The 1,314 bytes out, in 6 exchanges: 70.5 ms.
- **The first signature after loading: 271.9 ms.** The device rebuilds nothing; the host keeps the
  public tree.
- **Host search:** 21.3 ms median and 72.8 ms at most, on one thread of a Ryzen 7 5700X (25 ms and
  185 ms over the 30 signatures of version 0.0.2).
- **All 12 behaviour checks pass:**
  - refused: another message at a signed leaf, a lower leaf, and a second message at a leaf only
    started;
  - the same `R_0` for the same message;
  - refused: a `c` that isn't a codeword, and `c = 2^21`;
  - the same signature for the same `c`;
  - refused: another admissible `c`;
  - after a new START of the same message, only the recorded `c`;
  - refused: another key.
- **A pulled cable.** After 104 signatures, the cable was pulled while the host sent leaf 194's
  `c`. Back on, the record held leaf 194, reserved and not signed. The device refused another
  message there and leaf 193, gave the same `R_0` as before the cut, signed at the least `c`, refused
  another admissible one, and signed the next 10 leaves. The cut did not fall during a flash write.
- **leanVRF** (`crates/lean_vrf`): the device returns slot `i`'s secret, a slice of
  `SHAKE256("VRF_SECRET" | seed | LE64(i / 1024))`, and the host adds the path. Each secret
  equalled the reference's and its proof verified. The time depends on the slot's place in its
  batch of 1,024:

  | Slot's place in its batch | Time |
  |---|---|
  | 0 | 5.8 ms |
  | 511 | 161 ms |
  | 1023 | 315 ms |

  A proposer reveals once per block it proposes.

## Keys

Key generation can't run on the device. The full key is `237 * 2^32` permutations, and the full
leanVRF tree about `2^33.2`. On one thread of a Ryzen 7 5700X, a pruned key over `2^20` leaves took
31.0 s and a leanVRF key over `2^20` slots took 0.45 s. That gives about 35 hours for the full
leanXMSS key and 31 minutes for the full leanVRF tree on one thread. The reference code builds on
one thread for now.

So keys are made on an offline computer and their seeds go into the device encrypted. The RFP
allows this, but the offline computer then holds the seeds while it builds the tree, and the threat
model has to say so. The host keeps the public tree for the leaves in use: under EIP-8530, leaves
go by slot and message type. It needs no secret to build a path.
