# Threat model

## The adversary

- Can compute any discrete logarithm on secp256k1: a large quantum computer running Shor, or someone who knows `log_G H`. It learns every blinding factor `r` from `D = r·J` and every value `v` from `C − r·G = v·H`.
- Makes up to about 2⁶⁴ queries to the hash functions, which are modelled as quantum-accessible random oracles.
- Sees the whole chain and the mempool. It may mine, relay, reorder and drop transactions, and build its own blocks, but has less than half of the hashpower.
- Cannot break SHA-256 or SHA-512 as random oracles. It does not have the wallet seeds.

## What the design claims

| Property | Claim | Rests on |
|---|---|---|
| **No inflation** | No accepted block creates value beyond the reward | `(C, D)` and the digit vector are perfectly binding; RP2 and the kernel proofs are statistically sound; Fiat–Shamir in the QROM (Chiesa–Manohar–Spooner Thm 8.6, Don–Fehr–Majenz–Schaffner); ≈ 2⁻¹²⁴ at 2⁶⁴ queries |
| **No theft** | Only the owner can spend an output created under the new rules | GOTS: a valid signature must rebuild the output's key hash `skh` (SHA-256 second preimage, `n = 16`); every spend signs the kernels and the next output ids |
| **Supply check after pruning** | A fast-syncing node detects an unspent output that the kernels, the offset and the issued amounts do not account for | the sum of unspent outputs equals kernels + offset + reward (+ migrated total) on both halves; the reward and migrated totals come from headers checked separately. The prototype checks this sum against its own state, not from a sync from zero |
| **Ownership beyond the horizon** | Accepted on proof of work | honest majority of hashpower over the one-week horizon, as for Grin's pruned history |

## What the design does not claim

- **Hiding against the adversary.** Amounts are DDH-hiding only and become readable, also retroactively. This cannot be avoided on elliptic curves once binding must hold against the adversary.
- **Graph privacy.** Spend records show which inputs funded which outputs.
- **Safety of careless wallets.** A wallet that signs two different normal messages for one output loses that output with probability about 1 in 4,096 (the rules W1–W3 in the spec prevent this).
- **Detection of forged legacy pairs.** Someone who knew `log H` when creating an old output can make it migrate with a larger value. Only global measures limit this (supply cap, cut-off height, prompt migration).
- **Implementation security.** The code is not constant-time and not audited.

## Open questions for a reviewer

1. RP2: round-by-round soundness, the challenge form of the first round, the unstated constant in the CMS bound, and the hiding argument for the derived generator `G_15`.
2. GOTS: `n = 16` against `n = 24`, the message-chosen leaf with reserved sweep leaves, and binding the digest to the spent body id.
3. Records: whether a spend signs everything it must, and whether pruning records beyond the horizon is acceptable.
4. Migration: whether the forged-pair analysis is complete.
