# RP2: a compact, statistically sound range proof for switch-mode

> **Note.** The chain uses RP2 in commitment form (last section): 2,259 B, about 0.8–1.1 ms per proof in a block batch. The tables at the top show the first version (2,225 B).

31 December 2026. Our own construction. Prototype: `opt2/rp2` (in the [switch-mode gist](https://gist.github.com/DanilaGrinRus/ff3d5701415bac753ae6d37a0d86c21b)); results: `result-rp2-2026-12-31.txt` (in the gists). **Not reviewed.**

## Result

| | Digit proof (v2) | **RP2** |
|---|---:|---:|
| Range proof | 9,310 B | **2,225 B** |
| Output (C, D + proof + skh + features + note) | 9,377 B | **2,356 B** |
| Prove / verify (k256, one core, unoptimized) | 25 / 18 ms | 6.1 / 4.3 ms |
| Soundness | statistical (1 challenge) | statistical (3 challenges, round by round) |

Checks, 10 of 10 passed:
- 20 honest proofs verify, including v = 0, 1, 15, 16 and 2⁶⁴ − 1.
- 61 of 61 single-byte changes are rejected, as are another `skh`, the value + 1 and another `D`.
- Four cheating provers keep the sum right but use an out-of-range digit: 16, −1, a top digit of 16 (value 2⁶⁴ + 5) and ½. Each is accepted **0 of 200** times.

Sharp's fraction problem never arises: digits are exact field elements fixed by perfectly binding commitments, and the check is an exact polynomial identity, not a shortness test.

## Construction

Output commitment `(C, D) = (rG + vH, rJ)` with `v = Σ_{i<16} 16^i·d_i`.

1. **Digit vector, sharing the output's randomness.**
   - `P_i = rG_i + d_iH` for `i < 15`, where `G_i` are hashed to the curve.
   - The last one is derived: `P_15 = (C − Σ_{i<15} 16^i P_i)·16^{−15}`.
   - This equals `rG_15 + d_15H` for the public generator `G_15 = (G − Σ_{i<15} 16^i G_i)·16^{−15}`, so `v = Σ 16^i d_i` holds by construction.
   - `D` fixes `r`; each `P_i` then fixes `d_i`. The vector is perfectly binding at one extra point per digit.
2. **Masks.** `S = sJ`, `M_i = sG_i + m_iH` for random `m_i, s`.
3. **First challenge.** `y = H(C, D, skh, P, S, M)`.
4. **The polynomial.** `F(X) = Σ_i y^{i+1} ∏_{k=0}^{15} (m_i + X(d_i − k))`, of degree 16. Its top coefficient is `Σ_i y^{i+1} p(d_i)`, with `p(d) = ∏_k (d − k)`, and it is 0 exactly when every digit is in `{0..15}`.
   - Commit the lower 16 coefficients: `U = τJ`, `T_j = τK_j + e_jH`, with independent hashed `K_j`.
5. **Second challenge.** `γ = H(y, U, T)`.
6. **Responses.** `u_i = m_i + γd_i`, `z = s + γr`.
7. **Verifier checks:**
   - `S + γD = zJ`;
   - `M_i + γP_i = zG_i + u_iH` for every `i`;
   - with `L = Σ_i y^{i+1} ∏_k (u_i − γk)`, a Chaum–Pedersen proof that `(Σ_j γ^j T_j − L·H, U)` share the exponent `τ` with respect to `(Σ_j γ^j K_j, J)`. That is, the committed coefficients evaluate to `L` at `γ`.

Size: 15 + 1 + 16 + 1 + 16 = 49 points (1,617 B) and 16 + 1 + 2 = 19 scalars (608 B), 2,225 B in total.

## Soundness argument (against an unbounded prover)

Every commitment is perfectly binding, so `r, d_i, s, m_i, τ, e_j` are fixed before the challenges that follow them.

1. **The responses are forced.** The `J`-check fixes `z = s + γr`. Each `M_i`-check then fixes `u_i = m_i + γd_i` exactly. No other responses pass.
2. **The evaluation check.** Its Chaum–Pedersen proof is special sound with error `1/n`. It passes only if `Σ_j γ^j e_j = L = F(γ)`.
3. **γ.** If the top coefficient of `F` is not 0, then `F(X) − Σ_{j<16} e_j X^j` is a nonzero polynomial of degree 16, and a random `γ` is a root with probability at most `16/n`.
4. **y.** If some `p(d_i) ≠ 0`, then `Σ_i y^{i+1} p(d_i)` is a nonzero polynomial in `y` of degree at most 16, chosen after the `d_i` were fixed. It vanishes with probability at most `16/n`.
5. **Conclusion.** Every `d_i ∈ {0..15}`, so `v = Σ 16^i d_i ∈ [0, 2^64)` as an integer, with no wrap-around because `2^64 < n`. Conservation follows as in the spec, step 6.

**Fiat–Shamir in the QROM (checked against the paper itself).**

- **The theorem.** Chiesa, Manohar and Spooner, "Succinct Arguments in the Quantum Random Oracle Model" (TCC 2019, ePrint 2019/834, revision of 2020-01-14), Theorem 8.6 / Theorem 3:
  - a public-coin IOP with round-by-round soundness error `ε` (Definition 8.4, after Canetti et al.) gives an argument with soundness error `O(t²ε + t³/2^λ)` against quantum attackers making `t` queries to a random oracle with output size `λ`;
  - the paper states that IOPs capture interactive proofs as special cases, and names sumcheck and GKR as covered. RP2 is such a public-coin interactive proof.
- **The hash chain.** Their construction puts the messages into the hash chain: each challenge hashes the previous one with the new message (section 8.6). RP2's chain is built the same way:
  - `y = H(statement, P, S, M)`;
  - `γ = H(y, U, T)`;
  - the Chaum–Pedersen challenge hashes `γ` with its own message.
- **RP2's round-by-round soundness.** The state function is "reject" while some digit is out of range and the checks so far do not already pass.
  - Round 1 (`y`): a false state becomes true with probability at most `16/n`, step 4 above.
  - Round 2 (`γ`): at most `16/n`, step 3 above.
  - Round 3 (the Chaum–Pedersen challenge): at most `1/n`.
  - So `ε ≤ 16/n ≈ 2^−252`, against unbounded provers, because all commitments are perfectly binding.
- **The second term, and a change it caused.** `t³/2^λ` comes from oracle collisions and applies to any hash in the chain. With SHA-256 (`λ = 256`) it would be `2^192 / 2^256 = 2^−64` at `t = 2^64`, the weakest link. **RP2 therefore derives its challenges from SHA-512**, reduced modulo `n`. That makes the term `2^−320`. The code is changed and the tests pass again.
- **The bound.** `t²·ε + t³/2^512 ≈ 2^128 · 2^−252 = 2^−124` at `t = 2^64`, up to the constant in the `O(·)`, which the paper does not spell out.
- The generic multi-round bound of Don–Fehr–Majenz 2020, `(2q + n + 1)^{2n}`, would be too weak for three rounds. Round-by-round soundness is what makes RP2 work.
- **Not affected:** the one-challenge digit proof and the kernel proof rest on Don–Fehr–Majenz–Schaffner, whose bound has no collision term.

**Hiding** is classical, as for the commitment itself: DDH with independent generators `J, G, G_i, K_j`. `G_15` is a public combination of the others; why that does not leak (its components are masked by uniform `m_i`) should be checked by a reviewer. The `u_i` and `z` are uniform because the masks are.

## What it does to the plan

| | Today's Grin | Switch-mode v2 (digits, ML-DSA) | **Switch-mode with RP2 + GOTS** |
|---|---:|---:|---:|
| Output | ~0.7 KB | 9.4 KB | **2.4 KB** |
| Spend (kept) | — | 3.8 KB | **0.87 KB** |
| Kernel | 106 B | 139 B | 139 B |
| 1 → 2 transaction | ~1.6 KB | ~22.9 KB | **~5.8 KB** |
| UTXO set, 355k outputs | 0.25 GB | 3.3 GB | **0.84 GB** |
| Inflation with a quantum computer | possible | ≈ 2⁻¹²⁵ | ≈ 2⁻¹²⁴ (if the QROM citation holds) |

That is about 3.5 times today's sizes, down from 14 times.

## Open points

- ~~Check the QROM bound against the paper.~~ Checked against CMS19 Theorem 8.6. The challenges now use SHA-512 because of its collision term. Only the constant in `O(·)` is unstated.
- Have a reviewer look at the derived generator `G_15` and the hiding argument.
- Speed: one multi-scalar multiplication with random weights for all checks, and libsecp256k1. Both are untried; with them the prover and verifier should take about 1–2 ms.
- Batch verification across outputs (like v2's hints) is untried.
- A larger base (32) or fewer masks might save more. Base 16 was the best of base 4, 8, 16 and 32 in a size estimate.

## Commitment form (adopted in the chain prototype v4)

The Chaum–Pedersen part sends its commitments `a1 = k·K*`, `a2 = k·J` and the response `s` instead of the challenge and the response. Its challenge hashes `(γ, L, U, a1, a2)`: `L` instead of the point `X = Σ γ^j T_j − L·H`, because `X` is fixed by the `T_j`, already in the transcript that gives `γ`, and by `L`. The verifier then needs no point operation per proof: with independent 128-bit random weights per relation, every relation of every proof in a block goes into one multi-scalar multiplication whose fixed generators (`G_i`, `K_j`, `H`, `J`) are shared.

- Proof: 2,259 B (+34 B). Output with features, `C, D`, `skh` and note: 2,390 B.
- Verification on k256, one core: 2.2 ms alone, 1.1 ms per proof in a batch of 8, 0.8 ms in a batch of 64 (the challenge form: 4.2–7.9 ms alone, 2.9–5.4 ms batched; timings vary with machine load).
- Checks (`opt2/v4` (in the [switch-mode gist](https://gist.github.com/DanilaGrinRus/ff3d5701415bac753ae6d37a0d86c21b))): 64 honest proofs pass in batches of 1, 8 and 64; changes to `a1`, `a2`, `s`, a `T_j`, a `u_i` or `C` are rejected in a batch of 8 (6/6); cheating provers with a digit of 16, `v = −1` and `v = 1/2`, each hidden among 7 honest proofs, are accepted 0 of 50 times.
- Soundness is unchanged: the round structure and the three challenges are the same; a batch check with independent random weights fails to catch a false relation with probability about 2⁻¹²⁸ per block.

## Challenge form for the first round (v5)

The masks `S = sJ` and `M_i = sG_i + m_iH` need not be sent: given `γ`, `z`, `u_i` and the digit commitments they are fixed, `S = zJ − γD` and `M_i = zG_i + u_iH − γP_i`. The proof sends `γ` instead (+32 B, −17 points), and the verifier recomputes `S, M_i`, hashes them into `y`, recomputes `γ` from `(y, U, T)` and compares. Accepting transcripts of the two forms correspond one to one under the same hash relations, as for Schnorr signatures in `(e, s)` form, so soundness and the QROM bound are unchanged. The Chaum–Pedersen part stays in commitment form and still batches.

- Proof: 34 points and 19 scalars, **1,730 B** (2,259 B before).
- Verification on k256: 1.4–1.5 ms per proof in a batch with fixed-base tables (2.1–2.3 ms without; 0.8–1.1 ms in commitment form), because the 17 masks are recomputed one proof at a time and 16 products `γ·P_i` have a variable point. Proofs are independent: on 8 cores, 0.36–0.39 ms per proof.
- Base 16 stays the best choice: base 8 would give 1,856 B, base 32 2,063 B.
- Checks ([`crates/switchmode`](../crates/switchmode)): honest proofs pass after a byte round trip; changes to `a1`, `a2`, `σ`, a `T_j`, a `u_i`, `γ`, a `P_i` or `C` are rejected in a batch (8/8); cheating provers (digit 16, `v = −1`, `v = 1/2`) are accepted 0 of 50 times each.

