# Post-quantum Grin: the transition plan

1 January 2027. Not reviewed by a cryptographer. How we got here, the options set aside and earlier versions: the [research history](https://gist.github.com/DanilaGrinRus/5c00a315ac570d8dce894256e0396bce).

## Key decisions

1. **One hard fork, written now, shipped switched off.** On elliptic curves, protection against inflation by a quantum attacker costs privacy against that attacker, so the rule stays dormant until a canary fires or the community sets a height.
2. **Same curve, no new proof system.** The switch pair every output already carries, `(rG + vH, rJ)`, becomes the commitment: perfectly binding, still additive. Kernels, cut-through and aggregation stay. Lattice Mimblewimble would cost 30–60× the data.
3. **Range proof RP2** (1,730 B): statistically sound, rests only on the hash. SHA-512 challenges are kept for their margin, although SHA-256 would be cheaper in a zkVM.
4. **Ownership by GOTS**, a hash-only one-time signature (786 B): smaller than ML-DSA or Falcon, and rests only on SHA-256.
5. **Spend records pruned beyond the horizon.** Kept forever per transaction: the kernel, 139 B. The price: within the horizon the records show which inputs paid which outputs.
6. **Old outputs leave by revealing their amount under a supply cap.** Wallets can start type 2 today, a key hash inside the switch blinding, so most coins can later leave in one step.
7. **Block weight in Grin's unit, Grin's byte limit kept:** 287 transactions 1 → 2 per block; the fee for one stays about 0.023 GRIN.
8. **Payments by requests, not addresses** (an experiment): the receiver can be offline, and nothing identifies them on chain.
9. **The cost:** a transaction about 3× today's size, the UTXO set about 2.6×, amounts readable by a quantum attacker.

## Contents

1. [Now: no fork](#1-now-no-fork)
2. [The hard fork, shipped dormant](#2-the-hard-fork-shipped-dormant): [exit from old outputs](#2a-exit-from-the-old-outputs), [switch-mode](#2b-new-outputs-switch-mode), [switching it on](#2c-switching-it-on)
3. [Guarantees and cost](#3-guarantees-and-cost)
4. [Status](#4-status)

Technical rules: [SPEC.md](SPEC.md). Parts: [RP2.md](RP2.md), [GOTS.md](GOTS.md), [MIGRATION.md](MIGRATION.md), [RFC-switch-type-2.md](RFC-switch-type-2.md).

## 1. Now: no fork

| Step | Who | Cost |
|---|---|---|
| **Switch type 2.** Wallets compute `r = x + SHA256(C1 ‖ xJ ‖ skh)`, `skh` the hash of a GOTS key tree from the seed, and write switch type `2` in the proof message. | wallets ([RFC](RFC-switch-type-2.md)) | nothing on chain; ≈ 0.13 s per output in the wallet |
| **Canary.** One Bitcoin P2TR output with output key `H` (Grin's `H` is the BIP 341 NUMS point). If it is spent, `log H` is known. | anyone | one Bitcoin output |
| **Review.** Specs, test vectors and dormant code. | community, a cryptographer | time |

Every ordinary spend creates new outputs, so if wallets adopt type 2 years ahead, most coins are type 2 by activation. For the network a type-2 output is an ordinary output: nothing is lost if another path is chosen. The one lock-in is restore: a wallet that does not know type 2 skips such outputs. So, in this order:

1. Discuss the RFC; switch nothing on.
2. Teach wallets to **find** type-2 outputs on restore.
3. Then **create** them, opt-in first.
4. Keep an escape hatch: one transaction to self back to type-1 outputs.

## 2. The hard fork, shipped dormant

### 2a. Exit from the old outputs

The [dormant switch rule](https://gist.github.com/DanilaGrinRus/f719b5f3ad2538bdc43de3201a5755d7).

| Part | Rule | Cost |
|---|---|---|
| Amount | Reveal `(C1, C2, v)` with a Chaum–Pedersen proof; the input counts as exactly `v` | 171 B per input |
| Supply | The revealed total may never exceed the old chain's issuance | none |
| Ownership, type 2 | One step: the GOTS key hashed into the blinding signs the claim | 958 B per input in all |
| Ownership, type 1 | Seal, then reveal after `D` blocks | a second small transaction |
| Destination | New switch-mode outputs (2b) | — |

### 2b. New outputs: switch-mode

| Part | Rule | Size |
|---|---|---|
| Commitment | `(rG + vH, rJ)`, perfectly binding | inside the output |
| Range proof | RP2: 16 base-16 digits, one polynomial check ([RP2.md](RP2.md)) | 1,730 B; output 1,849 B |
| Kernel | Excess `(xG, xJ)` with a Chaum–Pedersen proof; Grin's features | 139 B (Plain) |
| Ownership | Output id `H(body id ‖ skh)`; each spend signs the transaction with GOTS ([GOTS.md](GOTS.md)), which recovers `skh`; wallet rules W1–W3 | 818 B per input |
| Records | Per transaction, committed per block, pruned beyond the one-week horizon | ≈ 0.9 KB per 1 → 2, temporary |
| Block weight | Spend 24, output 55, kernel 5, limit 40,000 ([SPEC §6.4](SPEC.md#64-block-weight-and-fees)) | ≈ 1.4 MB per block |
| Coinbase, restore | Grin's coinbase rules; every secret from (seed, index), a 20-byte note per output | — |

A 1 → 2 transaction is **4,789 B** (today ≈ 1.6 KB). Verification on k256: 1.4–1.5 ms per output on one core, 0.36–0.39 ms on 8. The prototype passes 100 of 100 checks ([`crates/switchmode`](../crates/switchmode), [results](../results/result-v5.txt)).

### 2c. Switching it on

- **When:** the canary fires, or at a height the community sets.
- **Bridge:** until the release ships, miners may refuse non-coinbase transactions (a soft fork).
- **On activation:** old outputs leave only through 2a; new outputs must use 2b; Bulletproofs and Schnorr kernels end.

## 3. Guarantees and cost

| | |
|---|---|
| Inflation after activation | impossible even with a quantum computer: ≈ 2⁻¹²⁴, resting only on the hash |
| Inflation hidden before activation | bounded by the supply cap |
| Theft | impossible for type-2 and new outputs; type 1 relies on seals |
| Privacy | amounts hidden without a quantum computer, readable with one; the graph visible within the horizon |
| Size | output ≈ 2.6×, transaction ≈ 3.0×; kept forever: kernels 139 B instead of 106 B |

## 4. Status

| Piece | State |
|---|---|
| Switch-mode | [SPEC.md](SPEC.md), reference code (100/100), self-review [REVIEW.md](REVIEW.md) |
| Exit rule | Draft RFC with reference code: [dormant switch rule](https://gist.github.com/DanilaGrinRus/f719b5f3ad2538bdc43de3201a5755d7) |
| Type 2 | Draft RFC with vectors checked against secp256k1-zkp: [RFC-switch-type-2.md](RFC-switch-type-2.md) |
| Not done | Cryptographer review; integration into a Grin node; constant-time code; libsecp256k1; batch verification of kernels |
