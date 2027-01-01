//! Experiment: payments without the receiver online.
//!
//! Not part of the transition prototype (`run_all`). The receiver hands out payment-request
//! entries in advance; the sender builds the receiver's output alone. Also here: wallet rule W4
//! (a request entry paid again after the first payment was spent) and restoring a key's signing
//! history from an archive node through a prefix filter, so the node does not learn which
//! spends are the wallet's.
use crate::*;

// ---------- payment requests: the sender pays alone, the receiver can be offline ----------
// The receiver hands out, in advance and privately, entries (skh, k_note, idx). The sender builds
// the receiver's output itself: r = H(k_note), the range proof, the note, the kernel and the
// offset. Knowing r does not let the sender spend it: a spend needs the GOTS key behind skh.
const REQ_BASE: u64 = 1 << 50;
#[derive(Clone)]
struct ReqEntry { skh: [u8; 32], k_note: [u8; 32], idx: u64 }
impl ReqEntry { fn bytes() -> usize { 32 + 32 + 8 } }
fn req_key(view: &[u8; 32], skh: &[u8; 32]) -> [u8; 32] { hs(&[b"opt2/req-note/v1", view, skh]) }
fn req_blind(k: &[u8; 32]) -> Scalar { reduce(&hs(&[b"opt2/req-blind/v1", k])) }
fn req_note(k: &[u8; 32], com: &Com, v: u64, idx: u64) -> [u8; NOTE_BYTES] {
    let st = hs(&[b"opt2/req-stream/v1", k, &com_bytes(com)]); let mut n = [0u8; NOTE_BYTES];
    for (i, b) in v.to_le_bytes().iter().chain(idx.to_le_bytes().iter()).enumerate() { n[i] = b ^ st[i]; }
    n[16..].copy_from_slice(&st[16..20]); n
}
fn req_open(k: &[u8; 32], com: &Com, n: &[u8; NOTE_BYTES]) -> Option<(u64, u64)> {
    let st = hs(&[b"opt2/req-stream/v1", k, &com_bytes(com)]); if n[16..] != st[16..20] { return None; }
    let mut p = [0u8; 16]; for i in 0..16 { p[i] = n[i] ^ st[i]; }
    Some((u64::from_le_bytes(p[..8].try_into().unwrap()), u64::from_le_bytes(p[8..].try_into().unwrap())))
}
impl Wallet {
    /// `n` fresh request entries starting at request number `first`.
    fn request(&self, first: u64, n: u64) -> Vec<ReqEntry> {
        (0..n).map(|j| { let idx = REQ_BASE + first + j; let skh = self.key(idx).skh; ReqEntry { skh, k_note: req_key(&self.view, &skh), idx } }).collect()
    }
}
/// The sender alone pays `amount` to a request entry, with change to itself.
fn pay_to_request(gs: &Gens, rg: &rp2::Rp2Gens, ins: &[(&Coin, &Wallet)], e: &ReqEntry, amount: u64, change_to: &Wallet, fee: u64) -> Result<(Tx, Out4), String> {
    // inputs and amounts first: nothing is proved, cached or signed for a payment that cannot balance
    distinct_inputs(ins)?;
    let total = ins.iter().try_fold(0u64, |a, (c, _)| a.checked_add(c.v)).ok_or("amount overflow")?;
    let change = amount.checked_add(fee).and_then(|d| total.checked_sub(d))
        .ok_or_else(|| format!("inputs {total} do not cover the payment {amount} and the fee {fee}"))?;
    // relay minimum for the outputs really made (no change output when the change is zero)
    let n_out = if change > 0 { 2 } else { 1 };
    let min = body_weight(ins.len(), n_out, 1) * ACCEPT_FEE_BASE;
    if fee < min { return Err(format!("fee {fee} below the relay minimum {min} for {n_out} output(s)")); }
    let r = req_blind(&e.k_note);
    let (c, d, rp) = rp2::prove_cs(rg, amount, &r, &e.skh, &mut rand::rngs::OsRng);
    let com = Com { c, d };
    let pay = Out4 { features: OUT_PLAIN, com, rp, skh: e.skh, note: req_note(&e.k_note, &com, amount, e.idx) };
    let mut outputs = vec![pay.clone()];
    let mut blinds = r;
    if change > 0 { let (chg, chg_coin) = make_output(gs, rg, change_to, change, OUT_PLAIN); outputs.push(chg); blinds += chg_coin.r; }
    let x = Os.scalar();
    let kernel = kernel_det(gs, KFeat::Plain { fee }, &x);
    let out_ids: Vec<[u8; 32]> = outputs.iter().map(out_id).collect();
    let record = sign_record(&[kernel_id(&kernel)], ins, &out_ids, gots::NORMAL, true)?;
    let offset = blinds - ins.iter().fold(Scalar::ZERO, |a, (c, _)| a + c.r) - x;
    Ok((Tx { record, outputs, kernels: vec![kernel], offset }, pay))
}
/// The receiver finds request payments with its view key alone and gets spendable coins.
fn receive_scan(gs: &Gens, w: &Wallet, outs: &[Out4]) -> Vec<Coin> {
    outs.iter().filter_map(|o| {
        let k = req_key(&w.view, &o.skh);
        let (v, idx) = req_open(&k, &o.com, &o.note)?;
        let r = req_blind(&k);
        (idx >= REQ_BASE && commit(gs, v, &r) == o.com).then(|| Coin { com: o.com, r, v, idx, features: o.features, note: o.note })
    }).collect()
}

/// Alice's change coin of a request payment (the output her own view key opens).
fn t_req_change(t: &Tx, w: &Wallet, gs: &Gens) -> Coin {
    t.outputs.iter().find_map(|o| note_open5(&w.view, &o.com, &o.note).filter(|(v, idx)| commit(gs, *v, &wallet::blind(&w.seed, *idx)) == o.com)
        .map(|(v, idx)| Coin { com: o.com, r: wallet::blind(&w.seed, idx), v, idx, features: o.features, note: o.note })).unwrap()
}

impl Wallet {
    /// W4 after a restore: find the leaves the keys `idxs` signed with in the given records.
    fn learn_used(&self, idxs: &[u64], records: &[Record]) -> usize {
        let mut n = 0;
        for idx in idxs {
            let skh = self.key(*idx).skh;
            for r in records {
                let bodies: Vec<[u8; 32]> = r.spends.iter().map(|s| s.body).collect();
                let msg = record_msg(&r.kernel_ids, &bodies, &r.out_ids);
                for s in &r.spends {
                    if gots::recover(&GP, &s.body, &msg, &s.sig) == Some(skh) {
                        self.used.borrow_mut().entry(*idx).or_default().insert(gots::leaf_of(&s.sig), hs(&[b"opt2/w4/v1", &s.body, &msg]));
                        n += 1;
                    }
                }
            }
        }
        n
    }
}

/// Test chain: 4 buckets; the setup makes sure another key's spend shares the wallet's bucket.
/// A real network picks the bits so that a bucket holds hundreds of spends.
const FILTER_BITS: u32 = 2;
fn bucket(skh: &[u8; 32], bits: u32) -> u32 { u32::from_be_bytes(skh[..4].try_into().unwrap()) >> (32 - bits) }
fn spend_keys(r: &Record) -> Vec<Option<[u8; 32]>> {
    let bodies: Vec<[u8; 32]> = r.spends.iter().map(|s| s.body).collect();
    let msg = record_msg(&r.kernel_ids, &bodies, &r.out_ids);
    r.spends.iter().map(|s| gots::recover(&GP, &s.body, &msg, &s.sig)).collect()
}
/// An archive node's index: the bucket of each spend's recovered key hash -> the records holding it.
fn archive_index(recs: &[Record], bits: u32) -> HashMap<u32, Vec<usize>> {
    let mut m: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, r) in recs.iter().enumerate() {
        for k in spend_keys(r).into_iter().flatten() {
            let e = m.entry(bucket(&k, bits)).or_default();
            if e.last() != Some(&i) { e.push(i); }
        }
    }
    m
}
/// Spends in a reply that fall in bucket `b`: by the given key, and by other keys.
fn spends_in(recs: &[Record], b: u32, skh: &[u8; 32]) -> (usize, usize) {
    let keys: Vec<[u8; 32]> = recs.iter().flat_map(spend_keys).flatten().filter(|k| bucket(k, FILTER_BITS) == b).collect();
    let mine = keys.iter().filter(|k| *k == skh).count();
    (mine, keys.len() - mine)
}
fn step(gs: &Gens, rg: &rp2::Rp2Gens, ch: &mut Chain, b: &Block) { validate(gs, rg, ch, b).expect("setup block"); apply(ch, b); }

pub fn run() -> (usize, usize) {
    let gs = gens();
    let rg = rp2::rp2_gens(&gs);
    let (mut pass, mut fail) = (0usize, 0usize);
    let miner = Wallet::new([1u8; 32]);
    let alice = Wallet::new([2u8; 32]);
    let bob = Wallet::new([3u8; 32]);
    let carl = Wallet::new([4u8; 32]);
    let mut ch = Chain::default();
    let fee = body_weight(1, 2, 1) * ACCEPT_FEE_BASE; // the relay minimum of a 1 -> 2 transaction
    // setup: three coinbases, spent once mature; carl makes unrelated spends so archive buckets are shared
    let mut cbs = vec![];
    for hh in 1..=3u64 { let (cb, c) = build_coinbase(&gs, &rg, &miner, REWARD); step(&gs, &rg, &mut ch, &block(hh, &[cb])); cbs.push(c); }
    let mut hh = 1 + COINBASE_MATURITY + 2;
    let (t0, c0) = build_tx(&gs, &rg, &[(&cbs[0], &miner)], &[(REWARD / 2 - fee, &alice), (REWARD / 2, &carl)], KFeat::Plain { fee }, None);
    let (cb, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee); step(&gs, &rg, &mut ch, &block(hh, &[cb, t0]));
    let a0 = c0[0].clone();
    let part = REWARD / 2 / 16;
    let (t1, parts) = build_tx(&gs, &rg, &[(&c0[1], &carl)], &(0..16).map(|i| (if i == 0 { part - fee } else { part }, &carl)).collect::<Vec<_>>(), KFeat::Plain { fee }, None);
    hh += 1; let (cb, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee); step(&gs, &rg, &mut ch, &block(hh, &[cb, t1]));
    // carl spends until one of his spends falls in the bucket of bob's first request key (known in
    // advance: request keys come from the seed), so the archive check below never depends on luck
    let target = bucket(&bob.key(REQ_BASE).skh, FILTER_BITS);
    let mut shared = false;
    let mut last = parts[1].clone();
    let mut queue: Vec<Coin> = parts[1..].to_vec();
    while let Some(p) = queue.pop() {
        shared |= bucket(&carl.key(p.idx).skh, FILTER_BITS) == target;
        let (t, cs) = build_tx(&gs, &rg, &[(&p, &carl)], &[(p.v - fee, &carl)], KFeat::Plain { fee }, None);
        hh += 1; let (cb, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee); step(&gs, &rg, &mut ch, &block(hh, &[cb, t]));
        last = cs[0].clone();
        if queue.is_empty() && !shared { queue.push(last.clone()); }
    }
    let _ = last;
    let h = hh;

    // ---- payment by request: the receiver (bob) is offline while alice pays ----
    let req = bob.request(0, 4);
    println!("REQUEST 4 entries: {} B to hand to the payer in advance ({} B each)", 4 * ReqEntry::bytes(), ReqEntry::bytes());
    let amount = 3_000_000_000u64;
    let short = pay_to_request(&gs, &rg, &[(&a0, &alice)], &req[0], a0.v - fee + 1, &alice, fee);
    flag(&format!("a payment one nanogrin short is refused before signing ({:?}), the wallet records no signature", short.as_ref().err()),
        short.is_err() && !alice.signed.borrow().keys().any(|(i, _)| *i == a0.idx), &mut pass, &mut fail);
    let dup = pay_to_request(&gs, &rg, &[(&a0, &alice), (&a0, &alice)], &req[0], amount, &alice, body_weight(2, 2, 1) * ACCEPT_FEE_BASE).err();
    flag(&format!("the same input selected twice is refused before signing ({dup:?})"), dup.is_some() && alice.signed.borrow().is_empty(), &mut pass, &mut fail);
    let lowfee = pay_to_request(&gs, &rg, &[(&a0, &alice)], &req[0], amount, &alice, fee - 1);
    let zw = Wallet::new([5u8; 32]); // a separate payer for the zero-change probe, which is built but not sent
    let (_, zc) = build_coinbase(&gs, &rg, &zw, REWARD);
    let zero_low = pay_to_request(&gs, &rg, &[(&zc, &zw)], &req[0], zc.v - SWEEP_FEES[0], &zw, SWEEP_FEES[0]);
    flag(&format!("fee one below the 1 -> 2 minimum refused before signing ({:?}); with zero change the 1 -> 1 minimum applies ({:?}); the wallet records no signature",
        lowfee.as_ref().err(), zero_low.as_ref().map(|(t, _)| t.outputs.len())),
        lowfee.is_err() && alice.signed.borrow().is_empty() && matches!(&zero_low, Ok((t, _)) if t.outputs.len() == 1 && t.accept_fee_ok().is_ok()), &mut pass, &mut fail);
    let (t_req, pay_out) = pay_to_request(&gs, &rg, &[(&a0, &alice)], &req[0], amount, &alice, fee).unwrap();
    let (cbr, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    let b_req = block(h + 6, &[cbr, t_req.clone()]);
    check(&format!("alice pays bob's request entry alone, bob offline ({} B transaction)", t_req.record.bytes() + 2 * OUT_BYTES + 139 + 32), true, validate(&gs, &rg, &ch, &b_req), &mut pass, &mut fail);
    apply(&mut ch, &b_req);
    let utxo_now: Vec<Out4> = ch.utxo.values().map(|e| e.out.clone()).collect();
    let got = receive_scan(&gs, &Wallet::new(bob.seed), &utxo_now);
    flag(&format!("bob finds the payment later with his view key alone ({} found, value {})", got.len(), got.iter().map(|c| c.v).sum::<u64>()), got.len() == 1 && got[0].v == amount && got[0].com == pay_out.com, &mut pass, &mut fail);
    flag("a stranger's wallet finds nothing", receive_scan(&gs, &Wallet::new([9u8; 32]), &utxo_now).is_empty(), &mut pass, &mut fail);
    // alice knows r, v and the body id of bob's output, and tries to take it back with her key
    let stolen = Coin { com: pay_out.com, r: req_blind(&req[0].k_note), v: amount, idx: 999, features: OUT_PLAIN, note: pay_out.note };
    let (t_back, _) = build_tx(&gs, &rg, &[(&stolen, &alice)], &[(amount - fee, &alice)], KFeat::Plain { fee }, None);
    let (cbs, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    check("the payer, who knows r and v, tries to spend bob's output with her own key", false, validate(&gs, &rg, &ch, &block(h + 7, &[cbs, t_back])), &mut pass, &mut fail);
    // the same entry paid again while the first payment is unspent
    let (t_dup, _) = pay_to_request(&gs, &rg, &[(&t_req_change(&t_req, &alice, &gs), &alice)], &req[0], 1_000_000_000, &alice, fee).unwrap();
    let (cbd, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    check("the same request entry paid twice", false, validate(&gs, &rg, &ch, &block(h + 7, &[cbd, t_dup])), &mut pass, &mut fail);
    // bob spends the payment normally
    let (t_bob, _) = build_tx(&gs, &rg, &[(&got[0], &bob)], &[(amount - fee, &miner)], KFeat::Plain { fee }, None);
    let (cbb, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    let la = gots::leaf_of(&t_bob.record.spends[0].sig);
    let b_bob = block(h + 7, &[cbb, t_bob]);
    check("bob spends the request payment normally", true, validate(&gs, &rg, &ch, &b_bob), &mut pass, &mut fail);
    apply(&mut ch, &b_bob);

    // ---- W4: the same request entry paid again after the first payment was spent ----
    // alice's change already signed the rejected duplicate (W1/W2), so she sweeps it first
    let (t_asw, asw_coin) = build_sweep(&gs, &rg, &alice, &t_req_change(&t_req, &alice, &gs), 0).unwrap();
    let (cbasw, _) = build_coinbase(&gs, &rg, &miner, REWARD + SWEEP_FEES[0]);
    let b_asw = block(h + 8, &[cbasw, t_asw]);
    check("alice sweeps the change that signed the rejected duplicate", true, validate(&gs, &rg, &ch, &b_asw), &mut pass, &mut fail);
    apply(&mut ch, &b_asw);
    let (t_re, re_out) = pay_to_request(&gs, &rg, &[(&asw_coin, &alice)], &req[0], 1_000_000_000, &alice, fee).unwrap();
    let (cbre, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    let b_re = block(h + 9, &[cbre, t_re]);
    check("the entry paid again once the first payment is spent: consensus accepts it, so the wallet must cover it", true, validate(&gs, &rg, &ch, &b_re), &mut pass, &mut fail);
    apply(&mut ch, &b_re);
    let utxo_now: Vec<Out4> = ch.utxo.values().map(|e| e.out.clone()).collect();
    let got2 = receive_scan(&gs, &Wallet::new(bob.seed), &utxo_now);
    let c2 = got2.iter().find(|c| c.com == re_out.com).unwrap().clone();
    flag("the second payment sits on the same GOTS key as the first", c2.idx == got[0].idx, &mut pass, &mut fail);
    // a message whose plain signature would land on the first payment's leaf
    let k2 = bob.key(c2.idx);
    let (mut bad, mut tries) = ([7u8; 32], 0u32);
    loop { tries += 1; bad = hs(&[b"w4-search", &bad]); if gots::leaf_for(&k2, gots::NORMAL, &c2.body(), &bad, 0) == la { break; } }
    flag(&format!("without W4: after {tries} candidate messages one lands on leaf {la} again (one-time key reused)"), true, &mut pass, &mut fail);
    let s4 = bob.sign_spend(c2.idx, gots::NORMAL, &c2.body(), &bad, true).unwrap();
    flag(&format!("W4: the wallet signs that message on leaf {} instead, and it verifies", gots::leaf_of(&s4)),
        gots::leaf_of(&s4) != la && gots::verify(&GP, &k2.skh, &c2.body(), &bad, &s4), &mut pass, &mut fail);
    // ---- restore through an archive node, asking only for a prefix bucket ----
    let recs: Vec<Record> = ch.records.iter().flat_map(|(_, rs)| rs.iter().cloned()).collect();
    let index = archive_index(&recs, FILTER_BITS);
    let bob_r = Wallet::new(bob.seed); // restored from seed, no signing history
    let my_skh = bob_r.key(c2.idx).skh;
    let asked = bucket(&my_skh, FILTER_BITS);
    let reply: Vec<Record> = index.get(&asked).map(|v| v.iter().map(|i| recs[*i].clone()).collect()).unwrap_or_default();
    let (mine, others) = spends_in(&reply, asked, &my_skh);
    println!("ARCHIVE {} buckets ({FILTER_BITS} bits); the wallet asks for bucket {asked} only and gets {} records: {mine} spend(s) by its key, {others} by other keys", 1u32 << FILTER_BITS, reply.len());
    flag(&format!("archive filter: the reply also holds {others} spends of other keys in the same bucket, so the node cannot tell which one is the wallet's"), others > 0 && mine == 1, &mut pass, &mut fail);
    let learned = bob_r.learn_used(&[c2.idx], &reply);
    let s4r = bob_r.sign_spend(c2.idx, gots::NORMAL, &c2.body(), &bad, true).unwrap();
    flag(&format!("W4 after a restore: from that bucket alone the wallet learns {learned} used leaf and signs on leaf {} instead of {la}", gots::leaf_of(&s4r)),
        learned == 1 && gots::leaf_of(&s4r) != la, &mut pass, &mut fail);
    let none = Wallet::new(bob.seed);
    let s4n = none.sign_spend(c2.idx, gots::NORMAL, &c2.body(), &bad, true).unwrap();
    flag(&format!("without that history the restored wallet would sign on leaf {} = {la} (the residual case W4 cannot cover alone)", gots::leaf_of(&s4n)), gots::leaf_of(&s4n) == la, &mut pass, &mut fail);
    bob.sign_spend(c2.idx, 3, &c2.body(), &[1u8; 32], true).unwrap();
    let r4 = bob.sign_spend(c2.idx, 3, &c2.body(), &[2u8; 32], true);
    flag(&format!("W4: a second message on a reserved leaf already used by this key is refused ({})", r4.as_ref().err().map(|e| e.as_str()).unwrap_or("signed!")), r4.is_err(), &mut pass, &mut fail);
    let (t_b2, _) = build_tx(&gs, &rg, &[(&c2, &bob)], &[(c2.v - fee, &miner)], KFeat::Plain { fee }, None);
    let l2 = gots::leaf_of(&t_b2.record.spends[0].sig);
    let (cbb2, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    let b_b2 = block(h + 10, &[cbb2, t_b2]);
    flag(&format!("W4: the normal spend of the second payment uses leaf {l2}, not {la}"), l2 != la, &mut pass, &mut fail);
    check("bob spends the second payment normally", true, validate(&gs, &rg, &ch, &b_b2), &mut pass, &mut fail);
    apply(&mut ch, &b_b2);

    (pass, fail)
}
