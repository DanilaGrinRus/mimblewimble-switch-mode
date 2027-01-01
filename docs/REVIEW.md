# Switch-mode v4: a critical review

31 December 2026. Written by the same AI that built the design, so it shares its blind spots; it does not replace an independent review. Each finding gives what is wrong, why it matters, and a fix.

**Status after fixes (prototype `opt2/v4` (in the [switch-mode gist](https://gist.github.com/DanilaGrinRus/ff3d5701415bac753ae6d37a0d86c21b)), 59 of 59):** findings 1 and 2 are fixed with GOTS kept (randomizer, reserved sweep leaves, wallet rules W1–W3; spend 885 B, 1 → 2 transaction 5,946 B); finding 5 is fixed; kernel nonces are deterministic; findings 3 and 4 are now stated in the spec, the plan and the gist. **v5** ([`crates/switchmode`](../crates/switchmode), 64 of 64) settles finding 3 differently: records are committed per block and pruned beyond the horizon, as Grin prunes old blocks, so the data kept forever is the kernels again (139 B per transaction). Open: the header commitment to records, unifying the type-2 key hash encoding.

## Holds up

- **Binding and inflation.** `(rG + vH, rJ)` is perfectly binding; the digit vector shares `r`, so every `d_i` is fixed unconditionally; `v = Σ16^i d_i` holds by construction through the derived `P_15`. In RP2 the responses are forced (`z` by the `J` equation, each `u_i` by its `M_i` equation), the evaluation is pinned by a Chaum–Pedersen proof that is sound against any prover, and `γ`, `y` are chosen after what they test. Digits in `0..15` give `v < 2^64 < n`, and no realistic number of outputs wraps the sum mod `n`.
- **Kernels and fees.** A kernel proves a commitment to zero, so a forged kernel cannot add value. A changed fee changes the kernel id, which every signed record pins, so nobody can move value out through the fee.
- **Batch verification.** Independent 128-bit weights per relation; a false block passes one node with probability about 2⁻¹²⁸; the tests reject single changed values inside batches.
- **Type-2 claims.** A thief needs `C1' + H(C1' ‖ C2' ‖ skh')·G = C`, a 256-bit hash target: Grover gives 2¹²⁸.

## Findings

### 1. GOTS: a second message for the same output can enable theft (high)

The leaf is chosen by the message, among `2^12`. Two different messages on one leaf make theft cheap: the measured fraction of forgeable digests is 2⁻²⁷, so a forgery costs about 2⁻²⁷ × 2¹² → **2³⁹ hashes**. Two different messages land on one leaf with probability 2⁻¹².

In Grin, a second message for the same input is ordinary: a transaction that is broadcast but not mined, a cancel and re-send with another fee or receiver, a restore that forgot a pending attempt. Each such case is a 1-in-4,096 chance that the output becomes stealable, by anyone, classically. That is not a cryptographic security level.

Fixes, in order of preference:
- **Falcon-512** (stateless, many-time): spend 1,662 B instead of 869 B; a 1 → 2 transaction 6,723 B instead of 5,930 B. Costs: FIPS 206 not final, careful constant-time signing.
- **GOTS with a strict policy:** one "normal" message per output; leaf 0 reserved for a deterministic sweep-to-self message, the only thing ever signed after a cancel; after a restore, sweep outputs that may have had a pending transaction. Keeps 869 B but moves safety into wallet discipline.
- **A hypertree with few-time leaves (SPHINCS+-like):** robust, but 7–17 KB per spend.

The documents present GOTS as the recommendation; they should present this trade-off instead.

### 2. GOTS: the message digest is not randomized (medium)

The digest `SHA256(tag ‖ pub_seed ‖ ctx ‖ m)` uses 128 bits for the WOTS digits and 12 for the leaf. Part of `m` comes from the other party (the receiver's output ids). A malicious receiver can search for two messages with the same 140 bits, one honest and one that swaps the sender's change output for their own, and get the sender to sign the first. That is a collision search: about 2⁷⁰ classically and about 2⁴⁷ with the Brassard–Høyer–Tapp algorithm. A quantum attacker can then rebalance the offset because they know every blinding.

Fix, as SPHINCS+ does: a randomizer `R = PRF(sk_seed, m)`, sent with the signature (+16 B), hashed first into the digest. It stays deterministic, so re-signing the same message still gives the same signature.

### 3. The permanent data is understated (high, presentation)

A spend record has to be kept for as long as anyone verifies ownership from genesis. With a quantum attacker the records are the only proof of who spent what. A node that skips them, like today's fast sync, trusts proof of work for ownership.

So the data kept forever per 1 → 2 transaction is the kernel plus the record:
- **switch-mode:** 139 + 971 = **1,110 B**;
- **Grin today:** 106 B;
- that is about **10×**, or about 0.4 GB a year at 1,000 transactions a day.

The post says "kernels 139 B, small kernels stay as they are", which is true but reads as if the permanent data barely grows. Folding the records with recursion was measured and set aside: it needs a proof system and costs about 227 KB per block on the wire.

### 4. The transaction graph is recorded (high, presentation and privacy)

Records group each transaction's kernels, inputs and outputs, and they stay on chain. Aggregation and cut-through still work mechanically, but they no longer hide which inputs paid which outputs. In Grin today that grouping is visible only to someone watching the mempool. Here it is part of the chain. Earlier documents say so (v3 spec, section 5.5). The post's "keeps Mimblewimble intact (… aggregation …)" does not.

Fixes: say it plainly. Ways to hide the graph: interactive merging before broadcast, where all parties sign one record; or a zero-knowledge proof per block, which was set aside for its cost.

### 5. The RP2-CF challenge omits part of its round message (low, formal)

The last challenge hashes `(γ, L, U, a1, a2)`, not `u_i` and `z`. That is sound, because those are forced by earlier messages, but Chiesa–Manohar–Spooner hash the whole round message. Fix: hash `u_i` and `z` too. It costs nothing in size.

### 6. Smaller points (low)

- The prover's random values come from the RNG. If the RNG is weak, `z = s + γr` reveals `r`, and with it the value (not the coins). Derive them deterministically, as in RFC 6979.
- Records and output ids need a commitment in the block header (an MMR root), so that syncing nodes can fetch them authentically. This is not specified.
- `n = 16` in GOTS is NIST level 1, the same as SPHINCS+-128 and Falcon-512.
- The type-2 RFC hashes `skh` as `tag ‖ scheme ‖ pk`, while the prototype used GOTS's own key hash. **Unified on 1 January 2027:** GOTS now uses the RFC encoding with scheme 2.

## What this changes

| | as published | after this review |
|---|---|---|
| Spend signature | GOTS 869 B | Falcon-512 1,662 B; or GOTS + randomizer 885 B with a strict wallet policy |
| 1 → 2 transaction | 5,930 B | 6,723 B with Falcon, 5,946 B with GOTS |
| Kept forever per 1 → 2 transaction | "kernel 139 B" | about 1.1 KB (Grin today 106 B) |
| Transaction graph | not mentioned | recorded on chain |

The core claim stands: no inflation, even against Shor, on the same curve, without a proof system in consensus. The weak parts are ownership details and how the costs were presented.
