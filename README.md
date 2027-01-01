# mimblewimble-switch-mode

> Research prototype: a hard fork for Grin that makes inflation and theft impossible even for an attacker who can compute discrete logarithms (Shor, or anyone who knows `log H`). It stays on secp256k1, keeps Mimblewimble's cut-through, offset and small kernels, and puts no proof system into consensus.

## The idea

Every Grin output since 2018 already carries a switch pair. **Switch-mode** makes that pair the output commitment:

```
(C, D) = (r·G + v·H,  r·J)
```

It is **perfectly binding**: `D` fixes `r`, then `C` fixes `v`. No discrete-log solver can open it to another value. It is still additive, so balance, cut-through, aggregation and the kernel offset work as today, on both halves.

Three parts complete it:

- **RP2**, a range proof that is statistically sound, so it holds even against a prover who knows every discrete log ([docs/RP2.md](docs/RP2.md)).
  - 16 base-16 digits in a vector commitment that shares `r` with the output.
  - One polynomial check, `∏_{k=0}^{15}(d − k) = 0`, batched over all digits and checked at one random point.
- **Kernels** with excess `(x·G, x·J)` and a Chaum–Pedersen proof that it commits to zero, plus Grin's kernel features.
- **GOTS**, a hash-only one-time spend signature ([docs/GOTS.md](docs/GOTS.md)). Each output commits to `skh`, the hash of a small per-output tree of WOTS+ keys. A spend signs the kernels and the next owners' output ids. With every discrete log known, a signature is the only lock that remains.

What it costs:
- **Amounts** become readable to a quantum attacker, also retroactively. On elliptic curves, binding against such an attacker excludes hiding from it.
- **The transaction graph:** spend records group each transaction's inputs and outputs.

So the rule is meant to ship **dormant** and be switched on only on a credible threat. A Bitcoin output keyed to `H`, which is the BIP 341 NUMS point, can serve as a public canary.

## What is new and what is not

- **Not new.** Switch-mode is the step Ruffing and Malavolta's switch commitments (2017) were designed for: once discrete logs are in doubt, validate the ElGamal opening. Grin's `J` exists for that reason. The building blocks are standard too: ElGamal commitments, Chaum–Pedersen proofs, digit decompositions, WOTS+ and Merkle trees as in XMSS and SPHINCS+, SPHINCS+'s randomizer. Committing to a post-quantum key in advance has parallels in Zcash (ZIP 2005), Monero and Bitcoin discussions.
- **To our knowledge new**, without a systematic literature search:
  - RP2's construction: digits sharing the output's randomness, a derived last digit, one polynomial check with an evaluation proof, statistically sound, in challenge form;
  - GOTS's message-chosen leaf with reserved sweep leaves and key-hash recovery bound to the body id;
  - switch type 2, a post-quantum key hash inside Grin's switch blinding;
  - the whole assembly as native Mimblewimble outputs with horizon-pruned spend records.

Full specification: [docs/SPEC.md](docs/SPEC.md). The plan around it (what wallets can do now without a fork, migration, activation): [docs/PLAN.md](docs/PLAN.md).

## Measured results

Rust, `k256`, one desktop core (AMD Ryzen 7 7800X3D, WSL), synthetic chain. Raw output: [results/result-v5.txt](results/result-v5.txt).

| | Grin today | switch-mode |
|---|---:|---:|
| Output (incl. range proof, prunable) | ~0.7 KB | **1,849 B** |
| Spend (kept within the horizon and by archive nodes) | — | **818 B** |
| Kernel (kept forever) | 106 B | **139 B** |
| 1 → 2 transaction | ~1.6 KB | **4,789 B** (≈ 3×) |
| UTXO set, 355k outputs | 0.25 GB | **≈ 0.66 GB** |
| Range proof verify per output, block batch | | **1.4–1.5 ms**; 0.36–0.39 ms on 8 cores |
| Range proof prove | | 6–10 ms |
| Inflation with a quantum computer | possible | **≈ 2⁻¹²⁴** (QROM, at 2⁶⁴ hash queries) |
| Theft with a quantum computer | possible | **prevented** (SHA-256 second preimage) |

The transition prototype runs **106 checks**:
- honest blocks, cut-through, kernel features (Plain, Coinbase, HeightLocked, NRD), coinbase and maturity;
- eleven theft, redirect, replay and drop attempts by an attacker who knows every discrete log;
- a block that balances but inflates through a negative output, stopped only by the range proof;
- cheating provers hidden in batches;
- block weight (spend 24, output 55, kernel 5, limit 40,000) and the relay fee minimum;
- the GOTS wallet rules and the deterministic sweep;
- archive checks of records against header roots, and a fast sync after pruning;
- migration of legacy Pedersen outputs: type 2 in one step, type 1 by seal and reveal, theft attempts on both, and the supply cap stopping a forged legacy output;
- restore from seed;
- wallet edge cases from an independent review: the RFC key-hash vector, a usable wallet after restore, dust below the sweep fee, ten sweeps after ten restores, a migration rebuilt from the seed alone and with its inputs reordered, overflowing sums, a send refused below the relay minimum or with an input selected twice before anything is signed, a block whose fees overflow u64.

## Experiments

Optional prototypes beside the transition scheme: "we could also do it this way". Each has its own document, code, binary and checks, and none is needed by the core.

| Experiment | What it tries | Checks |
|---|---|---|
| [Payments without the receiver online](docs/experiments/PAYMENT-REQUESTS.md) | The receiver hands out payment-request entries in advance; the sender builds everything alone. Wallet rule W4 for an entry paid again, and restoring a key's history from an archive node by a prefix filter | 20 |

## Honest limitations

- **Research prototype only.** Not reviewed by a cryptographer, not audited, not constant-time, not for real funds.
- **Privacy is weaker than Grin's today.**
  - Amounts are hidden only under DDH, so a quantum attacker can read them, also retroactively.
  - Spend records reveal which inputs paid which outputs.
- **GOTS needs wallet discipline:** at most one normal message per output, and a deterministic sweep after a cancel or a restore (rules W1–W3 in the spec). A wallet that signs two different messages for one output risks theft with probability 1 in 4,096.
- **Beyond the horizon, ownership rests on proof of work.** Records are pruned after one week, as Grin prunes old blocks. A syncing node checks kernels, unspent range proofs and supply, but not old spends.
- **Migration of old outputs** has an irreducible gap: forged pairs made by someone who knew `log H` at creation cannot be told apart per output. The defences are global: a supply cap, a cut-off height and prompt migration ([docs/MIGRATION.md](docs/MIGRATION.md)).
- **Proof assumptions:**
  - the QROM bound applies Chiesa–Manohar–Spooner (TCC 2019, Thm 8.6) and Don–Fehr–Majenz–Schaffner, whose constants are not spelled out;
  - GOTS uses `n = 16` (NIST level 1).
  - See [THREAT_MODEL.md](THREAT_MODEL.md).
- **Single-machine numbers** on synthetic data, with `k256` rather than libsecp256k1.

A self-review of the design and what it changed: [docs/REVIEW.md](docs/REVIEW.md).

## Build and reproduce

Rust stable (tested with 1.99.1). From the repository root:

```sh
cargo test --release --locked -- --nocapture     # the core checks and each experiment, one test each
cargo run --release --locked --bin switchmode-checks   # the transition prototype, one line per check
cargo run --release --locked --bin experiment-payment-requests   # the payment-request experiment
```

A run takes about one to two minutes on one core. Output lines are `PASS`/`FAIL` per check, plus `SIZE`, `RP2`, `GOTS`, `HORIZON` and `RESTORE` measurement lines; compare with [results/result-v5.txt](results/result-v5.txt). Timings vary with the machine.

## Repository layout

- `crates/core/`: commitments with Grin's `H` and `J`, kernels with Grin's features, balance and coinbase checks, wallet derivation, multi-scalar multiplication.
- `crates/switchmode/`: the prototype.
  - `rp2.rs`: the range proof in all its forms, the batch verifier with fixed-base tables.
  - `gots.rs`: the spend signature with randomizer and reserved sweep leaves.
  - `lib.rs`: outputs, records, chain validation, wallet rules, pruning, fast sync, migration and the core checks;
  - `experiments/`: optional prototypes, one file each.
- `docs/`:
  - `SPEC.md`: the specification;
  - `RP2.md`, `GOTS.md`: the two new parts;
  - `PLAN.md`: what to do now and at the fork;
  - `MIGRATION.md`: old outputs and forged pairs;
  - `RFC-switch-type-2.md`: a wallet RFC that can be adopted today;
  - `REVIEW.md`: the critical self-review;
  - `experiments/`: one document per optional prototype.
- `results/`: raw output of the prototype and of each experiment, and the type-2 test vectors.
- [THREAT_MODEL.md](THREAT_MODEL.md), [SOURCES.md](SOURCES.md).

Related:
- the [dormant switch rule](https://gist.github.com/DanilaGrinRus/f719b5f3ad2538bdc43de3201a5755d7), the consensus side of migrating old outputs;
- the [research history](https://gist.github.com/DanilaGrinRus/5c00a315ac570d8dce894256e0396bce): lattice schemes, zkVM epochs and earlier versions;
- the forum thread [Choosing same pedersen curve point H considered harmful](https://forum.grin.mw/t/choosing-same-pedersen-curve-point-h-considered-harmful/12858).

Built with AI assistance.

## License

MIT, see [LICENSE](LICENSE). Dependencies are fetched by Cargo under permissive licenses; nothing is vendored.
