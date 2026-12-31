# Post-quantum Grin: one plan

31 December 2026. This single document replaces the menu of options in the other notes. They stay as background. Not reviewed by a cryptographer.

## The plan in one paragraph

Grin needs one hard fork, and it can be written now and shipped switched off. Until then wallets do one cheap thing: they hash a post-quantum key into the switch blinding of every new output ("type 2"). The fork has two halves:

- **Exit from the old outputs:** reveal the amount, prove it, cap the total. The owner proves ownership with the post-quantum key (type 2) or, for older outputs, with seal-then-reveal.
- **A new output format on the same curve that cannot be inflated** ("switch-mode"): the existing switch pair becomes the commitment, and each spend carries a post-quantum signature.

A canary decides when to switch it on. Mimblewimble stays as it is: small kernels, cut-through and aggregation, and no new proof system in consensus.

## 1. Now: no fork

| Step | Who | Cost |
|---|---|---|
| **Switch type 2.** Wallets compute `r = x + SHA256(C1 ‖ xJ ‖ skh)`, where `skh` is the hash of a GOTS key tree derived from the seed (hash-only; ML-DSA-44 as an alternative scheme id), and write switch type `2` in the proof message. | wallets (RFC switch-type-2) | nothing on chain; ≈ 0.13 s per output in the wallet to build the key tree |
| **Canary.** One Bitcoin P2TR output with output key `H`; Grin's `H` is exactly the BIP 341 NUMS point. If it is spent, `log H` is known. | anyone | one Bitcoin output |
| **Review.** Specs, test vectors and dormant code. | community, a cryptographer | time |

Why type 2 now: every ordinary spend creates new outputs. If wallets adopt type 2 years before any activation, most coins will be type 2 by then without anyone acting. Only coins that never move stay type 1.

**Adopting type 2 safely.** For the network a type-2 output is an ordinary Grin output: it spends normally, needs no fork, and nothing is lost if the community later chooses another post-quantum path (the embedded key hash simply goes unused, and those coins migrate like type 1). A wallet can also stop at any time: every later spend creates type-1 outputs again. The real lock-in is restore: a wallet that knows only types 0 and 1 silently skips type-2 outputs when restoring from seed, so a user who switches wallets sees less than they own. Hence this order:

1. Discuss the RFC with the community; switch nothing on.
2. Teach wallets to **find** type-2 outputs on restore (GrinSight first, then a change proposed to grin-wallet). Harmless: no such output exists yet.
3. Only then **create** type-2 outputs, opt-in in the settings first, by default only once the main wallets restore them.
4. Keep an escape hatch: "move everything back to ordinary outputs", one transaction to self with type-1 outputs.

## 2. The one hard fork, shipped dormant

### 2a. Exit from the old outputs (the dormant switch rule)

| Part | Rule | Cost |
|---|---|---|
| Amount | Reveal `(C1, C2, v)` with a Chaum–Pedersen proof that the pair is honest; the input counts as exactly `v` | 138 B per input |
| Supply | A running total of revealed value may never exceed the old chain's issuance | none |
| Ownership, type-2 output | One step: the GOTS key whose hash is in the blinding signs the claim (prototype v4: the owner passes, a thief who knows `x` and `v` does not) | claim 956 B per input (3,871 B with ML-DSA-44) |
| Ownership, type-1 output | Seal, then reveal after `D` blocks | a second small transaction |
| Destination | The new switch-mode outputs (2b) | — |

### 2b. New outputs: switch-mode

| Part | Rule | Size |
|---|---|---|
| Commitment | `(rG + vH, rJ)`; perfectly binding on the same curve | inside the output |
| Range proof | **RP2** in challenge form: 16 base-16 digits in a perfectly binding vector commitment, one polynomial check ([RP2.md](RP2.md)); the verifier recomputes the masks instead of receiving them; the 32-digit OR proof (9.4 KB) is the fallback | proof 1,730 B; output 1,849 B incl. a 20-byte note |
| Kernel | Excess `(xG, xJ)` with a Chaum–Pedersen proof; Grin's features (Plain, Coinbase, HeightLocked, NRD) | 139 B (Plain) |
| Ownership | Body id `H(features ‖ C ‖ D ‖ note)`, output id `H(body id ‖ skh)`; each spend (body id + signature) signs the kernel ids and output ids with **GOTS**, our hash-only one-time signature ([GOTS.md](GOTS.md)), randomized; the verifier recovers `skh` from the signature. Wallets keep one message per output and fall back to a deterministic sweep on reserved leaves (rules W1–W3 in the spec). Records are committed per block and pruned beyond the horizon, like Grin's old blocks | 818 B per input |
| Coinbase | Grin's coinbase check on both halves, 1,440-block maturity | — |
| Restore from seed | Every secret derives from (seed, index); a 20-byte encrypted note per output | included above |
| Payments (experiment) | Optional: **requests**, not addresses. The receiver hands out entries `(skh, k_note, idx)` in advance and may be offline when paid; the sender builds everything alone ([experiment](experiments/PAYMENT-REQUESTS.md)) | 72 B per entry, off chain; nothing on chain |

Typical 1 → 2 transaction: **4,789 B**, measured (today ≈ 1.6 KB), about 3.0 times today's size; the UTXO set grows about 2.6 times (355,244 outputs: ≈ 0.66 GB instead of 0.25 GB). Kept forever: the kernels (139 B against 106 B) and a 32-byte records root per block; spend records (≈ 0.9 KB per transaction) are kept within the one-week horizon and by archive nodes, and show which inputs paid which outputs. Range proofs prune with cut-through, as today.

Block weight ([SPEC §6.4](SPEC.md)): spend 24, output 55, kernel 5, Grin's limit of 40,000 kept (≈ 1.4 MB): 287 transactions 1 → 2 per block instead of 869; the relay fee base drops to a third, so a 1 → 2 transaction still pays about 0.023 GRIN.

Verification, measured on k256 (not libsecp256k1): about 1.4–1.5 ms per output in a block batch on one core, 0.36–0.39 ms on 8 cores; a block of 15 transactions (31 outputs, 73 KB) checks in about 50 ms single-threaded. The transition prototype passes 91 of 91 checks ([`crates/switchmode`](../crates/switchmode), [`results/result-v5.txt`](../results/result-v5.txt)): honest blocks, cut-through, coinbase and kernel features, eleven theft and redirect attempts by an attacker who knows every discrete log, an inflating block that balances but is stopped by the range proof (and cheating provers hidden in batches), restore from seed, type-2 claims, the GOTS wallet rules W1–W3, migration of legacy outputs, archive checks of records against header roots, and a fast sync from kernels and the unspent set after pruning, which catches an output no history created.

### 2c. Switching it on

- **When:** if the canary fires, or at a height the community sets.
- **Bridge:** until the release ships, miners may refuse non-coinbase transactions. This is a soft fork, no hard fork needed.
- **On activation:**
  - old outputs can only leave through 2a;
  - new outputs must use 2b;
  - Bulletproofs and Schnorr kernels end.

## 3. What it guarantees, and what it costs

| | Guarantee |
|---|---|
| Inflation after activation | impossible even with a quantum computer: about 2⁻¹²⁴ with RP2 (round-by-round soundness, Chiesa–Manohar–Spooner bound), resting only on SHA-256 |
| Inflation hidden before activation | bounded by the supply cap; it can come only from someone who knew `log H` before the switch |
| Theft | impossible for type-2 and new outputs; type-1 outputs rely on seals |
| Transaction graph | recorded by the spend records (within the horizon and on archive nodes) |
| Privacy | amounts stay hidden from everyone without a quantum computer; **with one, switch-mode amounts become readable**, and exiting outputs reveal theirs. On elliptic curves this cannot be avoided. |
| Size | output about 2.6× larger, transaction about 3.0×; kept forever: kernels 139 B instead of 106 B |

## 4. What is deliberately left out

| Left out | Why | When it could come back |
|---|---|---|
| Lattice Mimblewimble (LACT+, LNP22/jali, CALLA) | 30–60× the data, unaudited, slow creation | only if post-quantum *privacy* becomes a requirement |
| Epoch proofs and hiding the transaction graph in a zkVM | A proof system in consensus, GPUs, about 227 KB per block | if post-quantum proofs become much smaller |
| A bigger curve (P-384/448) | Does not help against a quantum computer; switch-mode already settles the `log H` worry | — |
| Falcon-512 | GOTS is smaller still (0.87 KB vs 1.7 KB) and rests only on SHA-256 | not needed |
| A STARK of seed knowledge for type-1 outputs | Works (3.9 s, 224 KB), but adds a proof system to consensus; type-2 turnover makes it mostly unnecessary | an optional lane if many coins stay type 1 |
| Seals for type-2 outputs | They would reopen the front-running race | not needed: GOTS rests only on SHA-256 |
| A persistent receiving address (a tree of key trees, as in XMSS^MT) | Against the spirit of Mimblewimble: it brings back a receiver identity on chain (visible at spend, or hidden only by salts), costs about +1 KB per spend, needs public-key encryption of the note and care with index collisions. Requests (an [experiment](experiments/PAYMENT-REQUESTS.md)) do the same job with nothing on chain | a receiver who takes public payments can run a mailbox that hands out fresh request entries; no consensus change |

## 5. Status

| Piece | State |
|---|---|
| Switch-mode | Current specification [SPEC.md](SPEC.md); reference code [`crates/switchmode`](../crates/switchmode) (91/91; experiments apart); critical review [REVIEW.md](REVIEW.md). Earlier steps: `07-Spec-v4.md` (in the [research history](https://gist.github.com/DanilaGrinRus/5c00a315ac570d8dce894256e0396bce)), `04-Spec-v3.md` (in the [research history](https://gist.github.com/DanilaGrinRus/5c00a315ac570d8dce894256e0396bce)) (v3), supporting prototypes in the [switch-mode gist](https://gist.github.com/DanilaGrinRus/ff3d5701415bac753ae6d37a0d86c21b) |
| Exit rule | Draft RFC with reference code on Grin's library: the [dormant switch rule](https://gist.github.com/DanilaGrinRus/f719b5f3ad2538bdc43de3201a5755d7) |
| Type 2 | Draft RFC with vectors checked against secp256k1-zkp: [RFC-switch-type-2.md](RFC-switch-type-2.md) |
| Not done | Cryptographer review; integration into a Grin node; constant-time code; libsecp256k1 timings |
