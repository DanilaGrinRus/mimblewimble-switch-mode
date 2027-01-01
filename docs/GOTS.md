# GOTS: a hash-only spend signature for Grin

> **Note.** This is the GOTS design and its measurements. Current version (`07-Spec-v4.md` (in the [research history](https://gist.github.com/DanilaGrinRus/5c00a315ac570d8dce894256e0396bce)), section 6): the digest is bound to the spent `(C, D)` instead of `skh`, so the verifier recovers `skh`; a deterministic randomizer `R` (+16 B, signature 786 B) prevents prepared collisions; leaves 0–7 are reserved for a deterministic sweep; wallet rules W1–W3 keep each leaf to one message. Transaction sizes below predate RP2.

31 December 2026. Our own design, built from standard hash-based parts. Prototype: `opt2/gots` (in the [switch-mode gist](https://gist.github.com/DanilaGrinRus/ff3d5701415bac753ae6d37a0d86c21b)); results: `result-gots-2026-12-31.txt` (in the gists). Not reviewed.

## Why our own

In switch-mode and in switch type 2, a spend key signs essentially once: one output, one spend. ML-DSA and Falcon are general-purpose many-time signatures and pay for that in size. A one-time signature on hashes fits Grin's single-use outputs better: it is smaller, simpler, and needs no lattice assumption.

## Design

- **One-time keys per output.** A Merkle tree of `2^h` WOTS+ keys: `w = 16`, `n`-byte hashes, tweakable SHA-256 with a per-output public seed and addresses, as in XMSS and SPHINCS+.
- **Key hash.** The output commits only to `skh = SHA256("GrinPQ/skh/v1" ‖ 2 ‖ n ‖ h ‖ pub_seed ‖ root)`, the type-2 RFC encoding with scheme 2 (unified on 1 January 2027). No public key is ever published: the signature itself rebuilds the root.
- **The leaf comes from the message.** `D = SHA256("GrinOTS/msg/v1" ‖ pub_seed ‖ skh ‖ m)` gives both the leaf index and the WOTS digits. So the wallet needs no counter:
  - re-signing the same transaction gives the same signature, which is harmless;
  - a different transaction almost always uses a different leaf.
- **Everything from the seed.** Every secret derives from `(seed, output index)`, so a restore needs nothing else.
- **Signature layout.** `leaf (2) ‖ pub_seed (16) ‖ 35 chain values (n each) ‖ h authentication nodes (n each)`.

## Measured (one core)

| | Signature | Spend total (66 + 1 + 32 + sig) | Key generation per output | Sign | Verify |
|---|---:|---:|---:|---:|---:|
| **GOTS n=16, h=12** | 770 B | **869 B** | 209 ms | 0.02 ms | 0.05 ms |
| GOTS n=16, h=10 | 738 B | 837 B | 46 ms | 0.02 ms | 0.02 ms |
| GOTS n=24, h=10 | 1,482 B | 1,581 B | 66 ms | 0.03 ms | 0.04 ms |
| Falcon-512 | 897 + 666 | 1,662 B | 1.6 ms | 0.19 ms | 0.013 ms |
| ML-DSA-44 | 1,312 + 2,420 | 3,831 B | 0.14 ms | 0.31 ms | 0.078 ms |

Checks, 19 of 19 passed:
- 100 signatures verify for each parameter set;
- the same message signs identically;
- a flipped byte, another message, or another output's `skh` is rejected;
- the seed alone restores `skh`.

## Security, plainly

- **Assumption.** SHA-256 only: second preimage and PRF properties of tweakable hashes, as in SPHINCS+.
- **Security level.** `n = 16` gives 128-bit classical security and is NIST level 1, the same category as Falcon-512 and SPHINCS+-128. `n = 24` gives level 3 at about twice the size.
- **A leaf must never sign two different messages.** Tested: with one signature on a leaf, no forgery was found in 2^20 messages. With two different messages on the same leaf, 1 in 2^27 random messages became forgeable. That means a forgery after about 2^31 hashes, which is cheap. So reuse is fatal, not just weaker.
- **When can two messages land on one leaf?** Only if a wallet signs two *different* transactions for the same output; retrying the same transaction is harmless.
  - A wallet that remembers its attempts can always pick a fresh leaf.
  - After a restore from seed, attempts that never confirmed are forgotten. A new transaction then hits one of their leaves with probability `k / 2^h`: 0.024% per forgotten attempt with `h = 12`.
  - Rules for wallets: keep a per-output counter; after a restore, prefer re-sending a pending transaction unchanged over building a new one.
- **Not reviewed.** The construction follows XMSS and SPHINCS+, but the parameter choice and the message-derived leaf are ours.

## What it changes in the plan

| | ML-DSA-44 | **GOTS n=16, h=12** |
|---|---:|---:|
| Spend, stored forever | 3.8 KB | **0.87 KB** |
| 1 → 2 transaction | ≈ 22.9 KB | ≈ 19.9 KB |
| Spend signatures per year at today's volume | ≈ 1.4 GB | ≈ 0.3 GB |
| Assumptions | module lattices | SHA-256 only |

The signature is no longer the problem. What remains is the range proof: 9.4 KB per output, against about 0.7 KB today. It is the next target.
