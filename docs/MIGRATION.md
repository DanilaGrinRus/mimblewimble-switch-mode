# Migrating legacy outputs: the forged-pair problem

From the v3 specification, section 8 (full text in the [research history](https://gist.github.com/DanilaGrinRus/5c00a315ac570d8dce894256e0396bce), `04-Spec-v3.md`). The consensus side of migration is the public draft [dormant switch rule](https://gist.github.com/DanilaGrinRus/f719b5f3ad2538bdc43de3201a5755d7).


A legacy output is `C = C1 + Hs(C1 ‖ C2)·G` with `C1 = v·H + x·G` and `C2 = x·J` (Grin's switch commitment). To migrate it, the owner reveals `(C1, C2)` with a proof, then spends it into switch-mode outputs.

**8.1 The revealed pair binds a value, unconditionally.** `(C1, C2)` is exactly a switch-mode commitment. A Chaum–Pedersen proof that `(C1 − v·H, C2)` is a DH pair for a stated `v`, or a switch-mode range proof on the pair, is sound as in section 4. Without such a proof the hash link alone binds nothing: anyone who knows `h = log_G H` can read `C1` as `(v + δ)·H + (x − δh)·G`.

**8.2 Outputs made honestly cannot be re-opened, even by a quantum adversary.** To claim another value for an existing `C`, an adversary needs a pair `(C1', C2') ≠ (C1, C2)` with `C1' + Hs(C1' ‖ C2')·G = C`. Even knowing every discrete log, each attempt fixes a target scalar `log_G(C − C1')`, which the hash must hit. That is probability `≤ 2/2^256` per query, and `O(q^2/2^256)` for a quantum search, about `2^−126` at `q = 2^64`. So outputs created by someone who did not know `log H` migrate safely.

**8.3 The forged-pair problem is irreducible.** Someone who knows `h` *when creating* an output can make one that looks honest and migrates with more value:

- Pick `x` and `δ`. Set `C1 = b·H + x·G` and `C2 = (x − δh)·J`, and output `C = C1 + Hs(C1 ‖ C2)·G`.
- At creation the output is an ordinary value-`b` output. The creator knows its blinding `x + Hs(…)`, so the Bulletproof and the kernel are genuine. Consensus sees nothing unusual.
- At migration `(C1, C2) = ((b + δ)·H + (x − δh)·G, (x − δh)·J)` is a correct commitment to `b + δ`. Every proof from 8.1 accepts it.

So no proof about a single output can catch it. The pair really does commit to `b + δ`; the inflation happened at creation, invisibly. (This is the "forged pair" from the forum thread.) Knowing `log J` alone does not allow it; `log H`, or a quantum computer, does.

**8.4 What does help, all global or temporal:**

1. **Supply cap (the turnstile of the dormant-switch-rule draft).** Total value migrated must stay at most the known supply. This needs the migrated amounts, or at least their sum, in the clear. Hidden per-output amounts give no public sum: the blinding sum belongs to many owners. So **the answer to the forum post's open question is no.** A switch-mode range proof on the pair instead of revealing `v` is sound per output but disables the cap. Revealing `v` costs little: once `log J` is known (a quantum adversary), every revealed pair is readable anyway. A cap detects inflation; it does not say whose coins are fake, so the last to migrate bear the loss unless the fork also freezes.
2. **A time bound.** Forged pairs can exist only in outputs created after the attacker learned `h`. Requiring migration soon after the canary fires (the BIP 341 `H` bounty, see `01-No-fork-review.md` (in the [research history](https://gist.github.com/DanilaGrinRus/5c00a315ac570d8dce894256e0396bce))), and freezing legacy outputs created after the canary, limits the window to "break → canary".
3. **A cut-off height.** Outputs created before a height at which `log H` was surely unknown can be trusted individually (8.2). Only later ones need the cap.

**8.5 Ownership at migration: switch commitments of type 2 (wallet-side, no fork).** Revealing `(C1, C2)` gives `x` to a quantum adversary, who can then claim the output with a key of their own. Today's outputs therefore need commit-and-reveal. A wallet can avoid this for its future outputs by putting a post-quantum key hash into the blinding:

    type 1 (today):  r = x + SHA256(commit_bytes(vH + xG) ‖ compressed(xJ))
    type 2:          r = x + SHA256(commit_bytes(vH + xG) ‖ compressed(xJ) ‖ skh),   skh = SHA256(pq public key)

- Consensus never sees this formula. Grin's proof message stores the type in byte 2, and only values 0 and 1 are used, so 2 is free.
- A type-2 claim reveals `C1, C2, v`, a Chaum–Pedersen proof that `(C1 − vH, C2)` is a DH pair, the public key, and a signature over the destination.
- To claim with a key of their own, an adversary who knows every discrete log still needs `C1' + SHA256(…‖skh')·G = C`, a 256-bit hash hit.
- Measured (`opt2/type2` (in the [switch-mode gist](https://gist.github.com/DanilaGrinRus/ff3d5701415bac753ae6d37a0d86c21b)), `result-type2-2026-12-31.txt` (in the gists); 20 of 20 checks pass):
  - the owner's claim is accepted;
  - redirecting it with the owner's key fails on the signature, with the thief's key on the hash link;
  - a claim for value + 1 fails;
  - 65,536 re-opening attempts with the thief's key find nothing;
  - the same front-run against a type-1 output is **accepted**, which is why type 1 needs commit-and-reveal;
  - the seed restores the commitment;
  - type-1 and type-2 commitments differ, so a wallet that knows only type 1 will not find type-2 outputs.
- Claim size: 1,733 B with Falcon-512, 3,902 B with ML-DSA-44.
- The serialization follows secp256k1-zkp's `blind_switch`, as reimplemented in our project. It was later checked byte for byte against the library itself (`results/type2-vectors.txt`, see SOURCES.md).
- Suggestion: hash a scheme identifier with the key (`skh = SHA256(scheme ‖ pk)`), so the fork can tell which signature scheme to expect.

## Prototype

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
- migrated coins are then spent normally, and fast sync still balances;
- a claim rebuilt from the seed alone, after losing local state, is the same claim: the same output id, kernel, offset, value proofs and type-2 signature, and a type-1 reveal that matches the seal posted before (the new output's range proof is re-randomized; it is not part of any id). Inputs are sorted by commitment, so the order they are listed in does not matter, but the set must be the same;
- a reveal that would overflow the revealed total is rejected.

**Scope.** Outputs built without a switch pair (`SwitchCommitmentType::None` in Grin's keychain) are not covered: after the boundary a quantum adversary can open them to any value. They must move to a switch-pair output before it.
