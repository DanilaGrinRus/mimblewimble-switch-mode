# Sources

## Dependencies

Pinned in `Cargo.toml`, with the full resolution in `Cargo.lock`:

- `k256` 0.13.4 (RustCrypto): secp256k1 arithmetic, with the `arithmetic`, `alloc` and `expose-field` features.
- `sha2` 0.10.9 (RustCrypto): SHA-256 and SHA-512.
- `rand` 0.8: the prover's randomness and the batch weights.

All are permissively licensed (MIT or Apache-2.0) and fetched by Cargo. Nothing is vendored.

## Constants

- `G`: the secp256k1 generator.
- `H`: Grin's value generator, `GENERATOR_H` in `grin_secp256k1zkp` 0.8.0. Its x-coordinate is `SHA256(G)`, and it is the BIP 341 NUMS point (`XOnlyPubKey::NUMS_H` in Bitcoin Core).
- `J`: Grin's switch-commitment generator, `GENERATOR_PUB_J_RAW` in `grin_secp256k1zkp` 0.8.0, with x-coordinate `SHA256(SHA256(G))`.
- The prototype checks both relations at start-up (`grin_generators_check` in `crates/core`).
- The switch-type test vectors in `results/type2-vectors.txt` were cross-checked against the C function `secp256k1_blind_switch` of `grin_secp256k1zkp` 0.8.0. Type 1 matched byte for byte. The check code is in the switch-mode gist (`opt2__grinref__*`).

## References

- T. Ruffing, G. Malavolta, *Switch Commitments: A Safety Switch for Confidential Transactions*, ePrint 2017/237.
- A. Chiesa, P. Manohar, N. Spooner, *Succinct Arguments in the Quantum Random Oracle Model*, TCC 2019, ePrint 2019/834: Theorem 8.6.
- J. Don, S. Fehr, C. Majenz, C. Schaffner, *Security of the Fiat–Shamir Transformation in the Quantum Random-Oracle Model*, CRYPTO 2019: Theorem 8, Corollary 13.
- J. Don, S. Fehr, C. Majenz, *The Measure-and-Reprogram Technique 2.0*, CRYPTO 2020: Theorem 2.
- R. Canetti et al., round-by-round soundness, STOC 2019.
- D. J. Bernstein et al., *SPHINCS+*, and A. Hülsing, *WOTS+*: tweakable hashes, the randomizer, and Winternitz chains.
- BIP 341 (Taproot): the NUMS point.
- Grin forum: [Choosing same pedersen curve point H considered harmful](https://forum.grin.mw/t/choosing-same-pedersen-curve-point-h-considered-harmful/12858).

## Earlier material

- [Switch-mode gist](https://gist.github.com/DanilaGrinRus/ff3d5701415bac753ae6d37a0d86c21b): supporting prototypes that this repository cites but does not contain (v4, the standalone RP2 and GOTS benches, type 2 with ML-DSA and Falcon, the seed-knowledge proof in RISC Zero).
- [Research history](https://gist.github.com/DanilaGrinRus/5c00a315ac570d8dce894256e0396bce): lattice Mimblewimble measurements, zkVM epochs, the v3 specification, other chains.
- [Dormant switch rule](https://gist.github.com/DanilaGrinRus/f719b5f3ad2538bdc43de3201a5755d7): the consensus draft for migrating legacy outputs.
