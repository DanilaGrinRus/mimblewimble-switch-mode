- Title: `switch-type-2`
- Authors: DanilaGrinRus
- Start date: 2026-12-31
- RFC PR: (to be filled)
- Tracking issue: (to be filled)

---

## Summary

A wallet-level standard for a new switch-commitment type. The wallet hashes a post-quantum public key into the switch blinding factor of every output it creates:

    type 1 (today):  r = x + SHA256(ser_commit(xG + vH) ‖ ser_pubkey(xJ))
    type 2 (new):    r = x + SHA256(ser_commit(xG + vH) ‖ ser_pubkey(xJ) ‖ skh)

`skh` is the hash of a post-quantum public key derived from the wallet seed. Consensus, nodes and the chain do not change; a type-2 output looks exactly like any other output. This RFC is the wallet half of the [dormant switch rule](https://gist.github.com/DanilaGrinRus/f719b5f3ad2538bdc43de3201a5755d7), whose section 3a spends type-2 outputs in one step. A future consensus rule for migrating legacy outputs, if Grin ever needs one, can then let the owner of a type-2 output prove ownership with a post-quantum signature. Without type 2, an adversary who can compute discrete logarithms can claim the output by front-running the owner's reveal.

## Motivation

- Grin's switch commitments (2018) were designed so that a future rule can make every output reveal its ElGamal pair `(C1, C2) = (vH + xG, xJ)`, which binds the value perfectly. This is the basis of migration plans discussed on the forum (dormant switch rule, turnstile).
- Revealing the pair hands `x` to anyone who can compute discrete logarithms, since `C2 = xJ`. Such an adversary can then build the same reveal and claim the output with a key of their own. So the known plans, including the [dormant switch rule](https://gist.github.com/DanilaGrinRus/f719b5f3ad2538bdc43de3201a5755d7) (section 3), need a commit-and-reveal round (Dryja), with its timing and griefing problems.
- If the output had committed to its owner's post-quantum key *when it was created*, the reveal could be signed with that key. The adversary would need a different pair `(C1', C2', skh')` hitting the same commitment `C`, which is a 256-bit hash hit even with every discrete log known.
- The blinding formula is chosen by the wallet and never checked by consensus. Grin's proof message already records the switch type: byte 2, where 0 = None and 1 = Regular. Adding a type costs nothing on chain and needs no fork.
- Outputs created today will still exist when a migration rule is needed. The earlier wallets adopt type 2, the more coins are protected.

## Community-level explanation

- **For users:** nothing changes in sending, receiving, fees or privacy. Outputs created by an upgraded wallet are "post-quantum tagged": if Grin ever has to migrate away from elliptic-curve commitments, they can be moved safely without an extra commit round.
- **For wallet developers:**
  - derive one post-quantum key per output from the seed;
  - hash it into the switch blinding;
  - write `2` into the switch-type byte of the proof message;
  - recognize type 2 when restoring.
- **What it does not do:** it changes nothing in consensus. It does not stop inflation by someone who knows `log H`; that needs the consensus rules discussed elsewhere (switch-mode, supply cap). It protects ownership at migration only.
- **Compatibility:** a wallet that knows only types 0 and 1 silently skips type-2 outputs when restoring from seed. grin's `check_output` returns `Ok(None)` for an unknown type. The coins are not lost, but such a wallet does not show them. This is the main cost, and the reason to agree on one standard rather than ship it in one wallet.

## Reference-level explanation

### Keys

1. **Post-quantum root.** `pq_root = BLAKE2b-256(key = "GrinPQ/root/v1", data = master_ext)`, where `master_ext` is the keychain's master extended private key, 32-byte secret ‖ 32-byte chain code.
   - **Security requirement:** the post-quantum key must not be derived from the output's child key `x`. A quantum adversary recovers `x` from `C2`. It must come from the seed side, which never appears on chain.
2. **Per-output seed.** `ξ = BLAKE2b-256(key = pq_root, data = scheme_id ‖ key_id)`, with `key_id` the 17-byte Grin identifier of the output's key path, as in the proof message.
3. **Key pair.** `(pk, sk) = KeyGen_scheme(ξ)`. Scheme 1 is ML-DSA-44, `ML-DSA.KeyGen_internal(ξ)` of FIPS 204. Scheme 2 is GOTS ([GOTS.md](GOTS.md); WOTS+ with w = 16 and 16-byte hashes in a Merkle tree of 2^12 leaves, all derived from `ξ`), whose `pk` is `n ‖ h ‖ pub_seed ‖ root` (34 bytes). Other identifiers are reserved.
4. **Key hash.** `skh = SHA256("GrinPQ/skh/v1" ‖ scheme_id ‖ pk)`.

### Blinding factor and commitment

Given `x` (the child secret key of the path, derived exactly as today), the value `v` and `skh`:

    h = SHA256(ser_commit(xG + vH) ‖ ser_pubkey_compressed(xJ) ‖ skh)
    r = x + h  (mod n);  fail if h ≥ n or r = 0, as secp256k1-zkp's blind_switch does
    C = rG + vH

`ser_commit` is secp256k1-zkp's commitment serialization (`0x08` or `0x09` by the quadratic residuosity of y, then x). `G`, `H`, `J` are Grin's generators. Everything except the trailing `skh` is identical to `secp256k1_blind_switch`.

### Proof message

The Bulletproof message keeps its layout. Byte 2, the switch type, is `2`, and the key identifier follows as today. The message is recoverable only with the rewind nonce, so observers cannot tell the type.

### Restore

When rewinding finds type 2, the wallet re-derives `skh` from `pq_root` and `key_id`, recomputes `C`, and accepts the output if it matches.

### Use at migration (informative; specified in the dormant switch rule, section 3a)

The owner reveals:
- `C1`, `C2` and `v`;
- a proof that `(C1 − vH, C2)` is a DH pair for `(G, J)`;
- `pk` and `scheme_id`;
- a signature with `sk` over the claim's destination.

A node checks that `C = C1 + SHA256(ser_commit(C1) ‖ ser(C2) ‖ skh)·G`, the proof, and the signature. A front-runner cannot substitute their own key or destination.

### Test vectors

These were generated with a Rust implementation (k256, fips204). Type 1 was checked byte for byte against grin_secp256k1zkp 0.8.0's own `secp256k1_blind_switch` and `pedersen_commit`. Type 2 was checked against an independent C computation on the same library: 4 of 4 vectors match on both.

    master_ext = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
                 202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
    pq_root    = ae39c0ed253d60bbb3602649c8b9aa3f7afbc19d437831bbecb2ee512bca01a0
    scheme_id  = 1 (ML-DSA-44); key_id = m/0/0/i at depth 3; x given directly

| i | x | v | ξ | SHA256(pk) | skh | type-2 blind | type-2 commitment |
|---|---|---|---|---|---|---|---|
| 0 | `d9bf59dd…406fcb02` | 0 | `ae47f4e3…d7f14506` | `29d86895…820e2fc3` | `e6294abc…e247283b` | `5dbcce9e…1f293a3b` | `08cfa6c9…317b8c88e9` |
| 1 | `270a791d…f247ae9d` | 1 | `12da5d3a…0044e47b` | `cfa9dbbd…48fbd391` | `32d1cf00…31ffb29e` | `6b67422f…80386b4f` | `08fd4b3f…f0b0778bd3` |
| 2 | `5a679283…34c190e5` | 60000000000 | `b75868b7…b8f9fb21` | `5472b0da…465c3b11` | `2df1219a…f399b1c4` | `55c26daa…8f862b27` | `098cbf58…b6664e35c5` |
| 3 | `b41a12a8…000796fb` | 2^64 − 1 | `830528cd…2fcf2e8c` | `86999f3c…266ca64f` | `47f09f22…5c2287b8` | `5adbc7a4…9d1e4932` | `0901d1a7…46fc4716fc` |

The full hex values, including the type-1 blinds and commitments, are in [`results/type2-vectors.txt`](../results/type2-vectors.txt). The C check is in `opt2/grinref` (in the [switch-mode gist](https://gist.github.com/DanilaGrinRus/ff3d5701415bac753ae6d37a0d86c21b)).

## Drawbacks

- **Restore across wallets.** Until all maintained wallets read type 2, a user who restores a seed in a wallet that knows only type 1 does not see type-2 coins.
- **Key generation per output.** ML-DSA-44 key generation takes about 0.14 ms on a desktop core. On hardware wallets that compute blinding factors on the device, it is real work, and it must be specified before such apps freeze their key scheme.
- **A commitment to one scheme.** Each output fixes one post-quantum scheme for its lifetime. If that scheme is broken before migration, the output falls back to commit-and-reveal.
- **No benefit without a migration rule.** If Grin never needs one, type 2 was harmless and unused.

## Rationale and alternatives

- **Commit-and-reveal at migration (Dryja).** It works for every legacy output, needs no wallet change, and stays necessary for type-1 outputs. But it adds a delay and lets anyone who can compute discrete logs race the owner. Type 2 removes that race for new outputs.
- **Embedding the key elsewhere,** such as the Bulletproof message or the kernel nonce (sign-to-contract). The proof message is not bound in a way a migration rule can check, and kernels are not tied to a single output. The blinding factor is the one place that binds the output commitment itself.
- **Falcon-512 in place of ML-DSA-44.** Its claim is smaller (pk 897 B, signature 666 B, against 1,312 B and 2,420 B), but FIPS 206 is not final and safe signing is harder. The size matters only once per output, at migration, so we propose ML-DSA-44 first and reserve identifiers for other schemes.
- **Hash-based one-time keys (WOTS+/XMSS).** Smallest and most conservative. Usually stateful, but a migration claim needs one signature per output, so GOTS (scheme 2) picks its leaf from the message and the wallet derives the claim's destination deterministically from the seed and the output. A retry after a restore then signs the same message and gives the same signature: nothing to remember. The prototype (`opt2/v4` (in the [switch-mode gist](https://gist.github.com/DanilaGrinRus/ff3d5701415bac753ae6d37a0d86c21b))) measures a claim of 956 B (3,871 B with ML-DSA-44): the owner's claim passes; a thief who knows `x` and `v` and signs with their own key fails at the hash link; the owner's signature with another destination fails.

## Prior art

- Grin switch commitments: T. Ruffing, G. Malavolta, *Switch Commitments*, ePrint 2017/237; Grin's `SwitchCommitmentType` and `secp256k1_blind_switch`.
- Forum topic "Choosing same pedersen curve point H considered harmful" (2026): migration, turnstile, dormant switch rule, commit-and-reveal.
- NIST FIPS 204 (ML-DSA).
- **Zcash ZIP 2005, "quantum recoverability"** (marked Final; Ironwood pool after NU6.3). New notes derive `rcm` by hashing all note fields, which makes the commitment post-quantum binding once a recovery proof checks it. Ownership is proved by knowledge of a hash preimage `qsk` (`qk = BLAKE3(qsk)`). It is the same idea as Grin's switch commitment plus this RFC, done there with a new pool.
- **Monero**, jeffro256's post-quantum turnstile for Carrot/FCMP++ enotes. Reviewers found that a DL solver can steal turnstile spends. tevador proposed deriving the spend key from a hash of a post-quantum key, and jeffro256 a post-quantum pre-commitment. That is an independent parallel to this RFC.
- Bitcoin's post-quantum migration discussions, which also commit to post-quantum keys before they are needed. In the replies to Dryja's commit/reveal post (bitcoin-dev, May 2025), Boris Nagaev proposed committing to a post-quantum key hash in advance, inside a Taproot leaf of a new output, so that a later spend skips the race. Type 2 applies the same idea to Grin, inside the switch blinding, at no cost on chain.
- The [dormant switch rule](https://gist.github.com/DanilaGrinRus/f719b5f3ad2538bdc43de3201a5755d7) draft: the consensus side, including the reveal, the forged-pair proof, the supply ceiling, the seals for type-1 outputs and the one-step path for type 2 (section 3a).

## Unresolved questions

1. The scheme to standardize first: GOTS (our recommendation after the prototype: hash-only, the smallest claim, no hedge needed), ML-DSA-44, Falcon-512, or a hedge.
   - The cheapest hedge, after Zcash, commits to a signature key and a hash preimage: `skh = SHA256(tag ‖ SHA256(scheme ‖ pk) ‖ BLAKE3(qsk))`.
   - The normal path is a signature. The fallback, if the signature scheme breaks, is a hash-based zero-knowledge proof of `qsk` bound to the destination.
   - This must be fixed before wallets ship, since the formula cannot change afterwards.
2. The exact derivation strings and the choice of BLAKE2b keyed hashing, in line with Grin's keychain.
3. Whether wallets should, by default, re-send type-1 outputs to themselves to upgrade them, given the fees and the linkability of self-transfers.
4. How hardware wallets derive `ξ` and `pk` on the device.

## Future possibilities

- Consensus rules for migration: the [dormant switch rule](https://gist.github.com/DanilaGrinRus/f719b5f3ad2538bdc43de3201a5755d7), and a new output format such as switch-mode.
- The same idea for kernels or payment proofs.

## References

- [Dormant switch rule](https://gist.github.com/DanilaGrinRus/f719b5f3ad2538bdc43de3201a5755d7): reference tests `type2_*` reproduce this RFC's vectors with `grin_secp256k1zkp`.
- Prototype, vectors and Grin reference check: `opt2/type2` (in the [switch-mode gist](https://gist.github.com/DanilaGrinRus/ff3d5701415bac753ae6d37a0d86c21b)), [`results/type2-vectors.txt`](../results/type2-vectors.txt), `opt2/grinref` (in the [switch-mode gist](https://gist.github.com/DanilaGrinRus/ff3d5701415bac753ae6d37a0d86c21b)), `result-type2-2026-12-31.txt` (in the gists), `result-grinref-2026-12-31.txt` (in the gists).
- Switch-mode specification and soundness argument: `0-Option2-spec-and-soundness.md` (section 8.5 for type 2).
