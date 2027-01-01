# Experiment: payments without the receiver online

31 December 2026. An optional prototype beside the transition scheme, not part of [SPEC.md](../SPEC.md). Code: [`crates/switchmode/src/experiments/payment_requests.rs`](../../crates/switchmode/src/experiments/payment_requests.rs); run `cargo run --release --locked --bin experiment-payment-requests`; result: [`results/experiment-payment-requests.txt`](../../results/experiment-payment-requests.txt) (17 of 17). **Not reviewed by a cryptographer.**

## Idea

In switch-mode the kernel only proves that the excess commits to zero; ownership lives in the records. So the sender can build the receiver's output alone, provided it has a fresh key hash for it:

- **Request.** The receiver hands out, in advance and privately, entries `(skh, k_note, idx)` (72 B each): `skh` from its GOTS key for index `idx`, `k_note = SHA256("opt2/req-note/v1" ‖ view ‖ skh)`.
- **Payment.** The sender sets `r = H256("opt2/req-blind/v1" ‖ k_note)`, builds the output with that entry's `skh`, the range proof, the note `(v ‖ idx)` encrypted under `k_note`, the kernel and the offset, signs its own inputs and broadcasts. The receiver takes no part and may be offline.
- **Receipt.** The receiver scans with its view key: for each output, `k_note = H(view ‖ skh)`, the note tag, then `C = rG + vH`. It spends with the GOTS key for `idx`.
- **Safety.** The sender knows `r` and `v`, but a spend needs a GOTS signature that recovers `skh`, so it cannot take the output back. A consensus rule refuses an output whose `skh` repeats one of an unspent output, so an entry paid twice is rejected while the first payment is unspent: one GOTS tree never guards two live outputs. Once the first payment is spent, a repeat payment on the same entry is valid, and its key has already signed once; wallet rule W4 covers that case. Each entry is meant to be paid once.
- This works only after the switch: in today's Grin, whoever knows `r` can spend.

## Why requests and not a persistent address

A persistent address (a tree of key trees, as in XMSS^MT) would bring back a receiver identity on chain, visible at spend or hidden only by salts, add about 1 KB per spend, need public-key encryption of the note, and need care with index collisions. Requests do the same job with nothing on chain. A receiver who takes public payments can run a mailbox that hands out fresh entries, with no consensus change.

## Wallet rule W4: an entry paid again

- **W4.** One GOTS key can back two outputs: a payment-request entry paid again after the first payment was spent. The wallet keeps, per key, the leaves it has signed with, and never puts a different message on a used leaf. A normal message that would land on a used leaf moves to a free one: the randomizer takes a counter, `R = SHA256("GrinOTS/R/v1" ‖ sk_seed ‖ class ‖ len ‖ ctx ‖ m ‖ ctr)[..16]` for `ctr > 0` (counter 0 is the ordinary randomizer, so nothing else changes and the verifier is the same). A sweep on a reserved leaf this key already used for another message is refused. A wallet restored from seed learns the used leaves from the records within the horizon. What remains: a key reused after its first spend fell beyond the horizon, in a wallet restored without that history, which has the same 2⁻¹² leaf-collision chance as before W4.

## Restore through an archive node, by a prefix filter

Pruning nodes drop records beyond the horizon; archive nodes keep them. A wallet restored from seed needs the signing history only for request keys that back an unspent output, and it knows their indices (they start at `REQ_BASE`). It asks an archive node for the bucket given by the first bits of each such `skh`, not for the key itself:

- the archive node indexes every spend it holds by a prefix of the key hash it recovers from the signature (public data);
- the wallet receives every record with a spend in that bucket, keeps the ones whose recovered key is its own, and marks their leaves as used;
- the node sees only the bucket, which also holds other wallets' spends. The test chain uses 2 bits (4 buckets), and its setup spends until another key's spend falls in the wallet's bucket, so the check does not depend on chance; a real network picks the bits so that a bucket holds hundreds of spends.

What stays open: no archive node is reachable, and an entry was paid again, and the first spend fell beyond the horizon, and the wallet was restored without history. Then the old 1-in-4,088 leaf-collision chance applies. A larger tree for request keys only (2¹⁶ leaves, +64 B per spend of such outputs) would lower it to about 1 in 65,000.

## Checks (20)

- the same input selected twice is refused before signing;
- the relay minimum is checked before signing, for the outputs really made: one nanogrin below the 1 → 2 minimum is refused; with zero change there is no change output and the 1 → 1 minimum applies;
- a payment that the inputs do not cover (one nanogrin short) is refused before anything is signed;
- the sender pays a request entry alone, the receiver is offline (4,789 B transaction);
- the receiver finds it with the view key alone, a stranger finds nothing;
- the payer, who knows `r` and `v`, cannot spend the output;
- an entry paid twice while the first payment is unspent is rejected;
- after the first payment is spent, a repeat payment is valid and lands on the same key; without W4 a message exists that would reuse the first leaf, with W4 the wallet signs on a free leaf;
- a wallet restored from seed learns the used leaf from one archive bucket that also holds other keys' spends, and avoids it; without that history it would reuse the leaf;
- a second message on a used reserved leaf is refused; the repeat payment is then spent normally.
