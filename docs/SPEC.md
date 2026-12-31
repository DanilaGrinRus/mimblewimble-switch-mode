# Switch-mode Grin, specification v5

31 December 2026. This is the current, complete specification. Reference code: [`crates/switchmode`](../crates/switchmode) (91 of 91 checks, [`results/result-v5.txt`](../results/result-v5.txt)). **Not reviewed by a cryptographer.**

Changes from v4, all measured:
- **RP2 in challenge form:** the masks `S, M_i` are recomputed by the verifier instead of being sent: proof 2,259 → **1,730 B**.
- **Two-part output ids:** a spend names its input by a 32-byte body id: spend 885 → **818 B**.
- **20-byte note** (4-byte tag instead of 16).
- **Records pruned beyond a horizon,** with a records root in each block header: data kept forever is the kernels again.

## 1. Goal

The smallest hard fork after which neither inflation nor theft is possible, even for an attacker who can compute any discrete logarithm on secp256k1 (Shor, or someone who knows `log_G H`). It keeps Mimblewimble's core: additive commitments, cut-through, aggregation without re-proving, the kernel offset, small kernels, pruning beyond a horizon, and no proof system in consensus.

What it gives up:
- **Amounts** are hidden only under DDH. An attacker with a quantum computer can read them, also retroactively. On elliptic curves this cannot be avoided (a commitment cannot be both statistically hiding and statistically binding), so the rule ships dormant and is activated only on a credible threat.
- **The transaction graph.** Spend records group each transaction's inputs, outputs and kernels, so aggregation no longer hides which inputs paid which outputs. In Grin today only a mempool observer sees that.

## 2. Generators

- `G` the secp256k1 base point; `H` Grin's value generator (`lift_x(SHA256(G))`, also the BIP 341 NUMS point); `J` Grin's switch-commitment generator.
- `G_i` for `i < 15`: hashed to the curve, tag `"opt2/rp2/G"`; `G_15 = (G − Σ_{i<15} 16^i·G_i)·16^{−15}`.
- `K_j` for `j < 16`: hashed to the curve, tag `"opt2/rp2/K"`.
- Hash to curve: the first `ctr` for which `0x02 ‖ SHA256(tag ‖ i_le32 ‖ ctr_le32)` decodes to a point.

## 3. Output

| Field | Bytes |
|---|---:|
| features (Plain 0, Coinbase 1) | 1 |
| `C = rG + vH` | 33 |
| `D = rJ` | 33 |
| range proof RP2 (challenge form) | 1,730 |
| `skh`, hash of the owner's GOTS key tree (section 6) | 32 |
| note (section 8) | 20 |
| **total** | **1,849** |

`(C, D)` is perfectly binding: `D` fixes `r`, then `C` fixes `v`.

- Body id: `SHA256("opt2/body-id/v5" ‖ features ‖ C ‖ D ‖ note)`.
- Output id: `SHA256("opt2/out-id/v5" ‖ body id ‖ skh)`.
- The unspent set is keyed by output id.

## 4. Range proof RP2, challenge form

Proves `v ∈ [0, 2^64)` for `(C, D)`, bound to `skh`. Full derivation and soundness proof: [RP2.md](RP2.md).

**Prover** (digits `v = Σ_{i<16} 16^i d_i`):
1. `P_i = rG_i + d_iH` for `i < 15` (the verifier derives `P_15 = (C − Σ 16^i P_i)·16^{−15} = rG_15 + d_15H`).
2. Random `s, m_i`: `S = sJ`, `M_i = sG_i + m_iH`.
3. `y = H512("opt2/rp2c/y/v1" ‖ C ‖ D ‖ skh ‖ P_0..14 ‖ S ‖ M_0..15)`.
4. `F(X) = Σ_i y^{i+1} ∏_{k=0}^{15}(m_i + X(d_i − k))`; its top coefficient vanishes iff every digit is in `0..15`. Commit the lower 16 coefficients `e_j`: random `τ`, `U = τJ`, `T_j = τK_j + e_jH`.
5. `γ = H512("opt2/rp2c/gamma/v1" ‖ y ‖ U ‖ T_0..15)`; `u_i = m_i + γd_i`, `z = s + γr`.
6. `L = Σ_i y^{i+1} ∏_k (u_i − γk)`. Chaum–Pedersen for `(Σγ^jT_j − L·H, U)` over `(K* = Σγ^jK_j, J)`: random `k`, `a1 = k·K*`, `a2 = k·J`, `c = H512("opt2/rp2c/cp/v1" ‖ γ ‖ L ‖ U ‖ a1 ‖ a2 ‖ u_0..15 ‖ z)`, `σ = k + cτ`.

`H512` is SHA-512 reduced mod `n`. **Bytes:** `P_0..14, U, T_0..15, a1, a2` (34 points, 1,122 B), then `u_0..15, z, σ, γ` (19 scalars, 608 B): 1,730 B. `S` and `M_i` are not sent.

**Verifier**, per proof:
1. Derive `P_15`; recompute `S = zJ − γD` and `M_i = zG_i + u_iH − γP_i`.
2. Recompute `y` from them, and check `γ = H512(… y ‖ U ‖ T)`.
3. `L`, `c`, and `σ·K* − c·(Σγ^jT_j − L·H) = a1`, `σ·J − c·U = a2`.

**Why this is as sound as the commitment form.** `S` and `M_i` are determined by `(γ, z, u_i, P_i, D)`, so accepting transcripts of the two forms correspond one to one with the same hash relations, as for Schnorr signatures in `(e, s)` form.

The Chaum–Pedersen relations of all proofs in a block go into one multi-scalar multiplication with random 128-bit weights. Recomputing `S, M_i` costs 17 point combinations per proof; the fixed-base parts (`z·G_i`, `u_i·H`, `z·J`) use precomputed tables, and the 16 products `γ·P_i` with a variable point are what remains. Proofs are independent, so a node checks them on all cores.

## 5. Kernel and balance

- Excess `E = (xG, xJ)` with a Chaum–Pedersen proof `(c, s)`: `R_c = sG − cE_c`, `R_d = sJ − cE_d`, `c = H256("opt2/kernel/v2" ‖ features ‖ E_c ‖ E_d ‖ R_c ‖ R_d)`. The nonce is deterministic (from `x` and the features).
- Grin's features: Plain (139 B), Coinbase (131 B), HeightLocked (147 B), NoRecentDuplicate (141 B), with Grin's rules (lock height; NRD relative height 1..10,080, no repeat of the excess within it).
- Balance on both halves, with offset `o`: `Σout − Σin = ΣE + o·(G, J) + reward·(H, 0)`, fees included as in Grin.
- Coinbase: `Σ coinbase outputs − (reward + fees)·(H, 0) = Σ coinbase-kernel excesses`; coinbase outputs mature after 1,440 blocks.

## 6. Ownership: GOTS spends and records

**GOTS** ([GOTS.md](GOTS.md)), per output, all from `(seed, index)`: a Merkle tree of `2^12` WOTS+ one-time keys, `w = 16`, `n = 16`, tweakable SHA-256 with a 16-byte public seed. `skh = SHA256("GrinOTS/skh/v1" ‖ n ‖ h ‖ pub_seed ‖ root)`.
- **Randomizer**, as in SPHINCS+: `R = SHA256("GrinOTS/R/v1" ‖ sk_seed ‖ class ‖ len_le32(ctx) ‖ ctx ‖ m)[0..16]`. It is deterministic, but unknown to whoever chose part of `m`.
- Digest `SHA256("GrinOTS/msg/v3" ‖ class ‖ R ‖ pub_seed ‖ len_le32(ctx) ‖ ctx ‖ m)`; its first 16 bytes give the WOTS digits. `ctx` is the spent output's **body id**.
- **Leaves.** Leaves 0..7 are reserved: leaf `k` signs only the wallet's deterministic sweep message of fee level `k`. A normal message gets leaf `8 + (digest bytes 16..20 mod 4,088)`. The verifier derives the class from the leaf and checks it.
- Signature: `leaf (2) ‖ R (16) ‖ pub_seed (16) ‖ 35 chain values ‖ 12 authentication nodes` = 786 B.
- The verifier **recovers** `skh` from the signature; the spend is valid only if `SHA256(tag ‖ body id ‖ skh)` is an unspent output id, or the id of an output cut through in this block.

**Records.** Each transaction carries a record: its kernel ids, its spends, and the ids of its new outputs.
- Spend: `body id ‖ signature` = **818 B**. The input commitment comes from the unspent set.
- Every spend signs `m = SHA256("opt2/spend/v5" ‖ kernel ids ‖ spent body ids ‖ new output ids)`, each list with a 32-bit count.
- Record size: `6 + 32·kernels + 818·inputs + 32·outputs`; a 1 → 2 record is 920 B.

**Block validation**, in order:
1. All range proofs in one batch; every kernel's proof and features.
2. Each record names kernels of the block, each kernel exactly once; a record without spends holds only Coinbase kernels and Coinbase outputs.
3. Every output in the block is named by exactly one record; no commitment repeats one in the unspent set; no key hash `skh` repeats one of an unspent output or another output of the block.
4. For every spend: recover `skh`, compute the output id. If a record of this block names that id and the output is absent, it is a cut-through spend (used once). Otherwise that id must be unspent (and mature if Coinbase); its commitment enters the balance.
5. Every named output id is either in the block or spent in it.
6. Coinbase check and balance.

### 6.1 Records, horizon and sync

- Each block header commits to `SHA256("opt2/records-root/v5" ‖ count ‖ SHA256(record)…)`.
- **Within the horizon** (Grin's cut-through horizon, one week), nodes keep and check full blocks with their records.
- **Beyond it,** non-archive nodes drop the records, as Grin drops old blocks. Archive nodes keep them and can check each against its header root.
- **A syncing node** checks what Grin's fast sync checks:
  - every kernel;
  - every unspent range proof;
  - that the unspent outputs sum to the kernels, the total offset and the issued reward, on both halves.
- For ownership older than the horizon it trusts proof of work. Stealing through an old record therefore needs majority hashpower over the horizon: the assumption Grin's horizon already makes.
- **Kept forever per transaction: the kernel** (139 B, against 106 B today) plus 32 B per block. Records cost about 0.9 KB per 1 → 2 transaction only within the horizon and on archive nodes.

### 6.2 Payments without the receiver online (experiment)

Not part of this specification. Because ownership lives in the records, a sender could build the receiver's output alone from a payment request handed out in advance. That option, with its extra wallet rule W4 and an archive-node restore, is a separate prototype: [experiments/PAYMENT-REQUESTS.md](experiments/PAYMENT-REQUESTS.md).

### 6.3 Wallet rules (needed for GOTS)

A normal leaf is chosen by the message, so two different normal messages for one output share a leaf with probability 2⁻¹², and then a forgery costs about 2³⁹ hashes. The rules keep every leaf to one message:

- **W1.** At most one normal message per output. Re-signing the same message is harmless (same signature).
- **W2.** If a signed transaction is abandoned (not mined, cancelled, rejected), the output is spent only by its **sweep**: one input, one output back to the same wallet, kernel secret, output index, note and fee all derived from `(seed, output index, fee level k)`, signed on reserved leaf `k`. However often it is rebuilt, it is the same message.
- **W3.** After a restore from seed, outputs created before the restore are treated as possibly signed: their first spend is a sweep, unless the wallet has their signing history.
- Cost: one extra transaction (≈ 2.9 KB, the sweep fee) after an abandoned transaction or a restore.

### 6.4 Block weight and fees

Grin counts a block by weight: input 1, output 21, kernel 3, at most 40,000. One unit is about 34 bytes (an output with its proof, 708 B, is 21). Switch-mode keeps the unit and the limit and weighs its own parts:

| Part | Bytes in a block | Weight | Grin today |
|---|---:|---:|---:|
| Spend (body id ‖ GOTS) | 818 | **24** | 1 |
| Output, with its 32-byte id in the record | 1,881 | **55** | 21 |
| Kernel, with its 32-byte id in the record | 171 | **5** | 3 |
| Block limit | ≈ 1.37 MB | **40,000** | 40,000 |

- Every spend counts, also the spend of an output cut through in the same block: its record and signature stay.
- A block over the limit is refused before anything else is checked. A coinbase (output and kernel, 60) leaves 39,940 for transactions.
- **Capacity:** 287 transactions 1 → 2 per block (Grin today 869), 245 of 2 → 2 (851); a block of only outputs, only spends or only kernels is 1.36–1.37 MB, as today.
- **Fees (relay policy, not consensus):** minimum fee = weight × 166,666 nanogrin, a third of Grin's 500,000. A 1 → 2 transaction weighs 139 and pays 0.0232 GRIN, as today (46 × 0.0005 = 0.023).
- **Sweep fee ladder** (section 6.3): 0.014, 0.028, 0.056, 0.112, 0.224, 0.448, 0.896, 1.792 GRIN. The lowest is the relay minimum of a sweep (1 → 1, weight 84); a lower rung would not relay.
- **Migration** (section 9) weighs a reveal at 5 (type 1, 171 B) or 28 (type 2, 958 B), a seal at 1 (stated here; the prototype checks migration transactions apart from blocks and does not weigh them).
- **Worst-case check of a full block, one core (k256):** only outputs about 1.0 s (727 × 1.4 ms), only kernels 1.2 s (8,000 × 146 µs, not batched), only spends 0.03 s (1,666 × 15 µs). Batching the kernels in one multi-scalar multiplication would cut the second; not done.
- Why not keep 869 transactions per block: that needs a limit near 120,000, blocks near 4 MB and a worst-case check near 3.5 s on one core. Grin's blocks are far from full, so the byte limit is kept; raising it later is one constant.

## 7. Guarantees

| | Argument | Bound |
|---|---|---|
| No inflation | perfectly binding commitments; RP2 round-by-round sound (Chiesa–Manohar–Spooner Thm 8.6, SHA-512 challenges); kernel Chaum–Pedersen (Don–Fehr–Majenz–Schaffner); batch weights | ≈ 2⁻¹²⁴ at 2⁶⁴ hash queries; batch 2⁻¹²⁸ per block |
| No theft | a spend needs a GOTS signature that recovers the output's `skh`; the signed message pins kernels and new outputs | SHA-256 second preimage, NIST level 1 (`n = 16`); beyond the horizon, proof of work |
| Privacy | DDH | none against a quantum attacker; the graph is visible |

## 8. Wallet: restore from seed

- `r = H256("opt2/blind/v1" ‖ seed ‖ index)`; GOTS keys from `(seed, index)`; view key `SHA256("opt2/view/v1" ‖ seed)`.
- `note = ((value_le64 ‖ index_le64) ⊕ stream[0..16]) ‖ stream[16..20]`, `stream = SHA256("opt2/note/v5" ‖ view ‖ C ‖ D)`. A 4-byte tag lets one in 2³² foreign outputs through to the confirmation step.
- A wallet scans with the view key, decrypts, and confirms by recomputing `C, D` and `skh`.

## 9. Legacy outputs

Old Pedersen outputs leave through the dormant switch rule: reveal `(C1, C2, v)` with a Chaum–Pedersen proof, under a supply cap. Ownership:
- **Type 2** outputs ([RFC-switch-type-2.md](RFC-switch-type-2.md)) are claimed in one step with the GOTS key hashed into their switch blinding: claim 956 B.
- **Type 1** outputs use seal, then reveal.

Forged pairs made by someone who knew `log H` at creation cannot be detected per output; the defences are the cap, a cut-off height and prompt migration ([MIGRATION.md](MIGRATION.md)).

**Prototyped** (`validate_migration` in `crates/switchmode`):
- a reveal is `C ‖ C1 ‖ C2 ‖ v ‖ (c, s)`, 171 B, plus for type 2 a scheme byte and the GOTS signature (958 B in all);
- the revealed total enters switch-mode through a kernel: `Σ new outputs − (Σv)·(H, 0) = E + o·(G, J)`;
- the total revealed may not exceed the legacy issuance;
- type 2 needs a GOTS signature that recovers the `skh` hashed into the output's blinding, over the kernel id, the new output ids and the legacy commitments;
- type 1 needs a seal `H(reveal ‖ destination)` posted at least 10 blocks earlier (the delay is a parameter).

Checks:
- a thief who copies a type-2 reveal with its own key, or swaps the destination, is rejected;
- a reveal with value + 1 is rejected;
- migrating an output twice is rejected;
- type 1 without a seal, or 9 blocks after it, is rejected; 10 blocks after it, it passes;
- a thief who copies a type-1 reveal, with no seal or with a seal posted after seeing it, is rejected;
- a forged legacy output that issuance never counted passes every per-output check but is stopped by the cap;
- migrated coins are then spent normally, and fast sync still balances.

## 10. Measured (Rust, k256, one desktop core)

| | Grin today | v4 | **v5** |
|---|---:|---:|---:|
| Kernel | 106 B | 139 B | 139 B |
| Output | ~0.7 KB | 2,390 B | **1,849 B** |
| Spend | — | 885 B | **818 B** |
| 1 → 2 transaction (Plain kernel) | ~1.6 KB | 5,938 B | **4,789 B** (≈ 3.0×) |
| Kept forever per transaction | 106 B | ≈ 1.1 KB | **139 B** (+ 32 B per block) |
| UTXO set, 355k outputs | 0.25 GB | ~0.85 GB | **~0.66 GB** |
| Range proof: prove / verify per output in a block batch | | ~6–10 / 0.8–1.1 ms | ~6–10 / **1.4–1.5 ms** one core, **0.36–0.39 ms** on 8 cores |
| GOTS key tree per output / sign / verify | | ~0.13 s / 0.02 / 0.05 ms | same |

The price of the smaller proof is verification time on one core: a block of 15 transactions (31 outputs, 73 KB) validates in about 50 ms single-threaded (v4: 30 ms, 91 KB). libsecp256k1 would be faster.

A wallet restores without building GOTS trees: the note and the recomputed commitment identify its outputs, and a tree is built only when an output is spent (10 outputs: 0.9 ms instead of 943 ms).

## 11. Questions for a reviewer

1. RP2 hiding: `G_15` is a public combination of `G` and the `G_i`. The argument that this leaks nothing (masks `m_i` are uniform) should be checked.
2. RP2 soundness: the round-by-round analysis and the unstated constant in the CMS bound; the challenge form of the first round.
3. GOTS: `n = 16` (NIST level 1) versus `n = 24` (+~0.7 KB per spend); the message-chosen leaf with reserved sweep leaves and the wallet rules W1–W3; binding the digest to the body id.
4. Records: is anything missing in what a spend signs? Is pruning records beyond the horizon acceptable?
5. Migration: is the forged-pair analysis complete?

## 12. Not done

Review by a cryptographer; integration into a Grin node; constant-time code; libsecp256k1 implementation and timings; batch verification of kernels (section 6.4).
