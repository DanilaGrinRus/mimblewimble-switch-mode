//! Switch-mode Grin, reference prototype (specification v5, docs/SPEC.md).
//! Changes from v4:
//!   RP2 in challenge form (the masks S, M_i are recomputed, not sent): 1,730 B;
//!   output ids in two parts, body id = H(features, C, D, note), id = H(body id, skh), so a spend
//!   names its input by the 32-byte body id; the commitment comes from the unspent set;
//!   a 20-byte note (16 encrypted, 4 tag);
//!   records committed per block in the header and pruned beyond a horizon, like Grin's blocks.
//! (v4 description follows.)
//!   outputs: switch-mode pair (C, D) = (rG + vH, rJ) with the RP2 range proof (2,225 B),
//!            bound to skh, the hash of the owner's GOTS key tree;
//!   spends:  a GOTS signature (hash-only); the verifier recovers skh from it, so a spend of a
//!            cut-through output needs no key either;
//!   kernels, features, coinbase, NRD, notes and seed restore as in v3.
//! Every attacker below may know all discrete logs (a quantum attacker): from D = rJ it gets r,
//! from C - rG = vH it gets v.
pub mod gots;
pub mod rp2;
/// Optional prototypes beside the transition scheme ("we could also do it this way").
pub mod experiments;

use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::Field;
use k256::{ProjectivePoint as P, Scalar};
use switchmode_core::wallet;
use switchmode_core::*;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::time::Instant;

struct Os;
impl Rng for Os { fn scalar(&mut self) -> Scalar { Scalar::random(&mut rand::rngs::OsRng) } }
/// Deterministic nonces (as RFC 6979 does for ECDSA): kernels built twice from the same secret
/// and features are byte-identical, which the sweep needs, and a weak RNG cannot leak `x`.
struct Det { seed: [u8; 32], ctr: u64 }
impl Det { fn new(tag: &[u8], parts: &[&[u8]]) -> Det { Det { seed: hs(&[&[tag].concat(), &parts.concat()]), ctr: 0 } } }
impl Rng for Det { fn scalar(&mut self) -> Scalar { self.ctr += 1; reduce(&hs(&[b"opt2/det/v1", &self.seed, &self.ctr.to_le_bytes()])) } }
fn kernel_det(gs: &Gens, feat: KFeat, x: &Scalar) -> Kernel3 { kernel3_create(gs, feat, x, &mut Det::new(b"opt2/kernel-nonce/v1", &[&x.to_bytes(), &feat.bytes()])) }
/// Block weight (consensus), in Grin's unit of about 34 bytes: a spend 818 B, an output 1,849 B plus its
/// 32-byte id in the record, a kernel 139 B plus its id. The block limit stays Grin's 40,000 (about 1.4 MB).
const SPEND_WEIGHT: u64 = 24;
const OUTPUT_WEIGHT: u64 = 55;
const KERNEL_WEIGHT: u64 = 5;
const MAX_BLOCK_WEIGHT: u64 = 40_000;
/// Relay policy (not consensus): minimum fee = weight x ACCEPT_FEE_BASE nanogrin. A third of Grin's
/// 500,000, so a 1 -> 2 transaction costs about what it costs today (139 x 166,666 vs 46 x 500,000).
const ACCEPT_FEE_BASE: u64 = 1_000_000_000 / 100 / 60;
fn body_weight(spends: usize, outputs: usize, kernels: usize) -> u64 {
    spends as u64 * SPEND_WEIGHT + outputs as u64 * OUTPUT_WEIGHT + kernels as u64 * KERNEL_WEIGHT
}
/// Fee ladder of the sweep message: reserved leaf k signs only the sweep with fee SWEEP_FEES[k].
/// It starts at the relay minimum of a sweep (1 -> 1: weight 84, 13,999,944) and doubles.
const SWEEP_FEES: [u64; 8] = [14_000_000, 28_000_000, 56_000_000, 112_000_000, 224_000_000, 448_000_000, 896_000_000, 1_792_000_000];

const GP: gots::Params = gots::Params { n: 16, h: 12 };
const REWARD: u64 = 60_000_000_000;
const COINBASE_MATURITY: u64 = 1440;
const NOTE_BYTES: usize = 20;
const OUT_BYTES: usize = 1 + 66 + rp2::PROOF_BYTES_CS + 32 + NOTE_BYTES;
const HORIZON: u64 = 10_080;
/// note = (value_le64 || index_le64) XOR stream[0..16] || stream[16..20], stream = SHA256(tag || view || C || D)
fn note_stream(view: &[u8; 32], com: &Com) -> [u8; 32] { hs(&[b"opt2/note/v5", view, &com_bytes(com)]) }
fn note_make5(view: &[u8; 32], com: &Com, v: u64, idx: u64) -> [u8; NOTE_BYTES] {
    let st = note_stream(view, com); let mut n = [0u8; NOTE_BYTES];
    for (i, b) in v.to_le_bytes().iter().chain(idx.to_le_bytes().iter()).enumerate() { n[i] = b ^ st[i]; }
    n[16..].copy_from_slice(&st[16..20]); n
}
fn note_open5(view: &[u8; 32], com: &Com, n: &[u8; NOTE_BYTES]) -> Option<(u64, u64)> {
    let st = note_stream(view, com); if n[16..] != st[16..20] { return None; }
    let mut p = [0u8; 16]; for i in 0..16 { p[i] = n[i] ^ st[i]; }
    Some((u64::from_le_bytes(p[..8].try_into().unwrap()), u64::from_le_bytes(p[8..].try_into().unwrap())))
}

fn com_bytes(c: &Com) -> Vec<u8> { let mut v = Vec::with_capacity(66); ser_point(&c.c, &mut v); ser_point(&c.d, &mut v); v }
fn kernel_id(k: &Kernel3) -> [u8; 32] { let mut h = Sha256::new(); h.update(b"opt2/kernel-id/v2"); h.update(kernel3_ser(k)); h.finalize().into() }
fn weight() -> Scalar { let mut b = [0u8; 16]; rand::rngs::OsRng.fill_bytes(&mut b); weight128(b) }

#[derive(Clone)]
struct Out4 { features: u8, com: Com, rp: rp2::ProofCs, skh: [u8; 32], note: [u8; NOTE_BYTES] }
fn body_id(features: u8, com: &Com, note: &[u8; NOTE_BYTES]) -> [u8; 32] {
    let mut h = Sha256::new(); h.update(b"opt2/body-id/v5"); h.update([features]); h.update(com_bytes(com)); h.update(note); h.finalize().into()
}
fn id_of(body: &[u8; 32], skh: &[u8; 32]) -> [u8; 32] { hs(&[b"opt2/out-id/v5", body, skh]) }
fn out_id(o: &Out4) -> [u8; 32] { id_of(&body_id(o.features, &o.com, &o.note), &o.skh) }
fn out_ser(o: &Out4) -> Vec<u8> {
    let mut v = vec![o.features]; v.extend(com_bytes(&o.com)); v.extend(rp2::proof_cs_ser(&o.rp)); v.extend(o.skh); v.extend(o.note); v
}

/// Wallet rules for GOTS (the leaf of a normal message is chosen by the message, so a second,
/// different normal message for one output could land on the same leaf):
///   W1 at most one normal message per output; re-signing the same message is harmless;
///   W2 once a normal message was signed and the transaction is abandoned, the output is spent
///      only by its sweep (deterministic message on a reserved leaf);
///   W3 after a restore from seed, outputs from before the restore are treated as possibly signed:
///      their first spend is a sweep, unless the wallet has their signing history;
///   W4 (needed only by the payment-request experiment) one GOTS key can back two outputs (an entry paid again after the first
///      payment was spent). The wallet keeps, per key, the leaves it has signed with and never puts
///      a different message on a used leaf: a normal message moves to a free leaf by a counter in
///      the randomizer, a sweep on a used reserved leaf is refused. A restored wallet learns used
///      leaves from the records within the horizon.
struct Wallet { seed: [u8; 32], view: [u8; 32], keys: RefCell<HashMap<u64, std::rc::Rc<gots::Key>>>,
    signed: RefCell<HashMap<(u64, [u8; 32]), [u8; 32]>>, unknown: RefCell<HashSet<u64>>,
    /// W4: per key index, leaf -> hash of (output body, message) it signed
    used: RefCell<HashMap<u64, HashMap<u32, [u8; 32]>>> }
impl Wallet {
    fn new(seed: [u8; 32]) -> Self { Wallet { seed, view: wallet::view_key(&seed), keys: RefCell::new(HashMap::new()), signed: RefCell::new(HashMap::new()), unknown: RefCell::new(HashSet::new()), used: RefCell::new(HashMap::new()) } }
    /// W1-W3 for a normal message.
    fn may_sign(&self, idx: u64, body: &[u8; 32], msg: &[u8; 32]) -> Result<(), String> {
        if self.unknown.borrow().contains(&idx) { return Err("wallet rule W3: output from before the restore, sweep it first".into()); }
        match self.signed.borrow().get(&(idx, *body)) { Some(m) if m != msg => return Err("wallet rule W1/W2: another message was signed for this output, sweep it".into()), _ => {} }
        Ok(())
    }
    fn key(&self, idx: u64) -> std::rc::Rc<gots::Key> {
        self.keys.borrow_mut().entry(idx).or_insert_with(|| std::rc::Rc::new(gots::keygen(GP, &self.seed, idx))).clone()
    }
    /// W4: sign (body, msg) with key `idx` on a leaf that carries no other message.
    fn sign_spend(&self, idx: u64, class: u8, body: &[u8; 32], msg: &[u8; 32], rules: bool) -> Result<Vec<u8>, String> {
        let k = self.key(idx);
        let tag = hs(&[b"opt2/w4/v1", body, msg]);
        let free = |leaf: u32| self.used.borrow().get(&idx).and_then(|m| m.get(&leaf)).map_or(true, |t| *t == tag);
        let ctr = if !rules { 0 } else if class == gots::NORMAL {
            (0u32..).find(|c| free(gots::leaf_for(&k, class, body, msg, *c))).unwrap()
        } else {
            if !free(class as u32) { return Err("wallet rule W4: this key already signed another message on that reserved leaf".into()); }
            0
        };
        let sig = gots::sign_ctr(&k, class, body, msg, ctr);
        self.used.borrow_mut().entry(idx).or_default().insert(gots::leaf_of(&sig), tag);
        Ok(sig)
    }
}
#[derive(Clone)]
struct Coin { com: Com, r: Scalar, v: u64, idx: u64, features: u8, note: [u8; NOTE_BYTES] }
impl Coin { fn body(&self) -> [u8; 32] { body_id(self.features, &self.com, &self.note) } }

/// A new output gets a random 64-bit key index, kept in its note. A wallet needs no counter, so
/// a wallet restored from seed cannot hand out an index again (a collision needs ~2^32 outputs).
fn make_output(gs: &Gens, rg: &rp2::Rp2Gens, w: &Wallet, v: u64, features: u8) -> (Out4, Coin) {
    make_output_at(gs, rg, w, v, features, rand::rngs::OsRng.next_u64())
}
fn idx_of(h: &[u8; 32]) -> u64 { u64::from_le_bytes(h[..8].try_into().unwrap()) }
fn make_output_at(gs: &Gens, rg: &rp2::Rp2Gens, w: &Wallet, v: u64, features: u8, idx: u64) -> (Out4, Coin) {
    let r = wallet::blind(&w.seed, idx);
    let skh = w.key(idx).skh;
    let (c, d, rp) = rp2::prove_cs(rg, v, &r, &skh, &mut rand::rngs::OsRng);
    let com = Com { c, d };
    debug_assert!(com == commit(gs, v, &r));
    let note = note_make5(&w.view, &com, v, idx);
    (Out4 { features, com, rp, skh, note }, Coin { com, r, v, idx, features, note })
}

/// A spend names the output it consumes by its 32-byte body id and carries a GOTS signature
/// (context: the body id) whose recovered key hash completes the output id.
#[derive(Clone)]
struct Spend { body: [u8; 32], sig: Vec<u8> }
#[derive(Clone)]
struct Record { kernel_ids: Vec<[u8; 32]>, spends: Vec<Spend>, out_ids: Vec<[u8; 32]> }
impl Record {
    fn bytes(&self) -> usize { self.ser().len() }
    fn ser(&self) -> Vec<u8> {
        let mut v = vec![];
        v.extend((self.kernel_ids.len() as u16).to_le_bytes()); for k in &self.kernel_ids { v.extend(k); }
        v.extend((self.spends.len() as u16).to_le_bytes()); for s in &self.spends { v.extend(s.body); v.extend(&s.sig); }
        v.extend((self.out_ids.len() as u16).to_le_bytes()); for o in &self.out_ids { v.extend(o); }
        v
    }
}
fn record_msg(kids: &[[u8; 32]], bodies: &[[u8; 32]], out_ids: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"opt2/spend/v5");
    h.update((kids.len() as u32).to_le_bytes()); for k in kids { h.update(k); }
    h.update((bodies.len() as u32).to_le_bytes()); for c in bodies { h.update(c); }
    h.update((out_ids.len() as u32).to_le_bytes()); for o in out_ids { h.update(o); }
    h.finalize().into()
}
/// `class` is gots::NORMAL for an ordinary transaction or a reserved leaf for a sweep.
/// With `rules` the wallet refuses what W1-W3 forbid; without, it signs anyway (tests only).
fn sign_record(kids: &[[u8; 32]], ins: &[(&Coin, &Wallet)], out_ids: &[[u8; 32]], class: u8, rules: bool) -> Result<Record, String> {
    let bodies: Vec<[u8; 32]> = ins.iter().map(|(c, _)| c.body()).collect();
    let msg = record_msg(kids, &bodies, out_ids);
    if rules && class == gots::NORMAL { for (c, w) in ins { w.may_sign(c.idx, &c.body(), &msg)?; } }
    let mut spends = vec![];
    for (c, w) in ins {
        if rules && class == gots::NORMAL { w.signed.borrow_mut().insert((c.idx, c.body()), msg); }
        spends.push(Spend { body: c.body(), sig: w.sign_spend(c.idx, class, &c.body(), &msg, rules)? });
    }
    Ok(Record { kernel_ids: kids.to_vec(), spends, out_ids: out_ids.to_vec() })
}

#[derive(Clone)]
struct Tx { record: Record, outputs: Vec<Out4>, kernels: Vec<Kernel3>, offset: Scalar }
impl Tx {
    fn weight(&self) -> u64 { body_weight(self.record.spends.len(), self.outputs.len(), self.kernels.len()) }
    /// Relay policy: the kernels' fees must cover weight x ACCEPT_FEE_BASE.
    fn accept_fee_ok(&self) -> Result<(), String> {
        let fee = self.kernels.iter().try_fold(0u64, |a, k| a.checked_add(k.feat.fee())).ok_or("fees overflow")?;
        let min = self.weight().checked_mul(ACCEPT_FEE_BASE).ok_or("weight overflow")?;
        if fee < min { Err(format!("fee {fee} below the relay minimum {min}")) } else { Ok(()) }
    }
}
#[derive(Clone)]
struct Block { height: u64, outputs: Vec<Out4>, kernels: Vec<Kernel3>, offset: Scalar, records: Vec<Record> }
impl Block {
    fn bytes(&self) -> usize { self.outputs.len() * OUT_BYTES + self.kernels.iter().map(|k| kernel3_ser(k).len()).sum::<usize>() + 32 + self.records.iter().map(|r| r.bytes()).sum::<usize>() }
    /// Every spend counts, also a cut-through one: its record and signature stay in the block.
    fn weight(&self) -> u64 { body_weight(self.records.iter().map(|r| r.spends.len()).sum(), self.outputs.len(), self.kernels.len()) }
}
fn check_weight(b: &Block) -> Result<(), String> {
    let w = b.weight();
    if w > MAX_BLOCK_WEIGHT { Err(format!("block weight {w} over {MAX_BLOCK_WEIGHT}")) } else { Ok(()) }
}

fn build_tx(gs: &Gens, rg: &rp2::Rp2Gens, ins: &[(&Coin, &Wallet)], outs: &[(u64, &Wallet)], feat: KFeat, force_x: Option<Scalar>) -> (Tx, Vec<Coin>) {
    try_build_tx(gs, rg, ins, outs, feat, force_x, true).unwrap()
}
/// An input selected twice would be signed and then refused by the block ("input spent twice").
fn distinct_inputs(ins: &[(&Coin, &Wallet)]) -> Result<(), String> {
    let mut seen = HashSet::new();
    if ins.iter().any(|(c, _)| !seen.insert(c.body())) { Err("the same input is selected twice".into()) } else { Ok(()) }
}
fn try_build_tx(gs: &Gens, rg: &rp2::Rp2Gens, ins: &[(&Coin, &Wallet)], outs: &[(u64, &Wallet)], feat: KFeat, force_x: Option<Scalar>, rules: bool) -> Result<(Tx, Vec<Coin>), String> {
    distinct_inputs(ins)?;
    let vin = ins.iter().try_fold(0u64, |a, (c, _)| a.checked_add(c.v)).ok_or("amount overflow")?;
    let vout = outs.iter().map(|(v, _)| *v).chain([feat.fee()]).try_fold(0u64, |a, v| a.checked_add(v)).ok_or("amount overflow")?;
    if vin != vout { return Err(format!("inputs {vin} != outputs + fee {vout}")); }
    let (mut outputs, mut coins) = (vec![], vec![]);
    for (v, w) in outs { let (o, c) = make_output(gs, rg, w, *v, OUT_PLAIN); outputs.push(o); coins.push(c); }
    let blinds = coins.iter().fold(Scalar::ZERO, |a, c| a + c.r) - ins.iter().fold(Scalar::ZERO, |a, (c, _)| a + c.r);
    let x = force_x.unwrap_or_else(|| Os.scalar());
    let kernel = kernel_det(gs, feat, &x);
    let out_ids: Vec<[u8; 32]> = outputs.iter().map(out_id).collect();
    let record = sign_record(&[kernel_id(&kernel)], ins, &out_ids, gots::NORMAL, rules)?;
    Ok((Tx { record, outputs, kernels: vec![kernel], offset: blinds - x }, coins))
}
/// A wallet's ordinary send: `amount` to `to`, change to `change_to`. Before anything is proved
/// or signed it checks the amounts and the relay minimum for the outputs it will really make
/// (no change output when the change is zero), so a refused send leaves W1-W4 state untouched.
fn send(gs: &Gens, rg: &rp2::Rp2Gens, ins: &[(&Coin, &Wallet)], amount: u64, to: &Wallet, change_to: &Wallet, fee: u64) -> Result<(Tx, Vec<Coin>), String> {
    distinct_inputs(ins)?;
    let total = ins.iter().try_fold(0u64, |a, (c, _)| a.checked_add(c.v)).ok_or("amount overflow")?;
    let change = amount.checked_add(fee).and_then(|d| total.checked_sub(d))
        .ok_or_else(|| format!("inputs {total} do not cover the payment {amount} and the fee {fee}"))?;
    let mut outs = vec![(amount, to)];
    if change > 0 { outs.push((change, change_to)); }
    let min = body_weight(ins.len(), outs.len(), 1) * ACCEPT_FEE_BASE;
    if fee < min { return Err(format!("fee {fee} below the relay minimum {min} for {} input(s) and {} output(s)", ins.len(), outs.len())); }
    try_build_tx(gs, rg, ins, &outs, KFeat::Plain { fee }, None, true)
}
/// The sweep of one output at fee level k: one input, one output to the same wallet, every part
/// derived from (seed, output index, k), so it is the same message however often it is built.
/// The new index is a hash, not arithmetic on the old one: chains of sweeps never run out of range.
/// An output worth no more than the fee cannot be swept (the wallet reports it as dust).
fn build_sweep(gs: &Gens, rg: &rp2::Rp2Gens, w: &Wallet, c: &Coin, k: u8) -> Result<(Tx, Coin), String> {
    let fee = *SWEEP_FEES.get(k as usize).ok_or("sweep fee level out of range")?;
    if c.v <= fee { return Err(format!("dust: value {} is not above the sweep fee {fee}", c.v)); }
    let idx = idx_of(&hs(&[b"opt2/sweep/idx/v2", &w.seed, &c.idx.to_le_bytes(), &[k]]));
    let r = wallet::blind(&w.seed, idx);
    let v = c.v - fee;
    let skh = w.key(idx).skh;
    let (cc, d, rp) = rp2::prove_cs(rg, v, &r, &skh, &mut rand::rngs::OsRng); // the proof is not part of the output id
    let com = Com { c: cc, d };
    let note = note_make5(&w.view, &com, v, idx);
    let out = Out4 { features: OUT_PLAIN, com, rp, skh, note };
    let x = reduce(&hs(&[b"opt2/sweep/x/v1", &w.seed, &c.idx.to_le_bytes(), &[k]]));
    let kernel = kernel_det(gs, KFeat::Plain { fee }, &x);
    let record = sign_record(&[kernel_id(&kernel)], &[(c, w)], &[out_id(&out)], k, true)?;
    Ok((Tx { record, outputs: vec![out], kernels: vec![kernel], offset: r - c.r - x }, Coin { com, r, v, idx, features: OUT_PLAIN, note }))
}
fn build_coinbase(gs: &Gens, rg: &rp2::Rp2Gens, w: &Wallet, value: u64) -> (Tx, Coin) {
    let (o, c) = make_output(gs, rg, w, value, OUT_COINBASE);
    let k = kernel_det(gs, KFeat::Coinbase, &c.r);
    let rec = Record { kernel_ids: vec![kernel_id(&k)], spends: vec![], out_ids: vec![out_id(&o)] };
    (Tx { record: rec, outputs: vec![o], kernels: vec![k], offset: Scalar::ZERO }, c)
}
fn block(height: u64, txs: &[Tx]) -> Block {
    let mut b = Block { height, outputs: vec![], kernels: vec![], offset: Scalar::ZERO, records: vec![] };
    for t in txs { b.outputs.extend(t.outputs.iter().cloned()); b.kernels.extend(t.kernels.iter().cloned()); b.records.push(t.record.clone()); b.offset += t.offset; }
    let spent: HashSet<[u8; 32]> = b.records.iter().flat_map(|r| r.spends.iter().map(|s| s.body)).collect();
    b.outputs.retain(|o| !spent.contains(&body_id(o.features, &o.com, &o.note)));
    b
}

#[derive(Clone)]
struct Entry { out: Out4, height: u64 }
#[derive(Clone, Default)]
/// The unspent set is keyed by output id. History kept by a pruning node: every kernel, the total
/// offset and reward, and one records root per block header; records only within the horizon.
struct Chain { utxo: HashMap<[u8; 32], Entry>, coms: HashSet<Vec<u8>>, nrd: HashMap<Vec<u8>, u64>,
    kernels: Vec<Kernel3>, offset: Scalar, minted: u64, roots: Vec<(u64, [u8; 32])>, records: Vec<(u64, Vec<Record>)>,
    /// legacy (Pedersen) outputs not yet migrated, their total issuance, what has been revealed, and seals
    legacy: HashSet<Vec<u8>>, legacy_supply: u64, revealed: u64, seals: HashMap<[u8; 32], u64> }
fn records_root(rs: &[Record]) -> [u8; 32] {
    let mut h = Sha256::new(); h.update(b"opt2/records-root/v5"); h.update((rs.len() as u32).to_le_bytes());
    for r in rs { h.update(hs(&[&r.ser()])); }
    h.finalize().into()
}
/// Recover the output id each spend of a record consumes.
fn spend_ids(r: &Record) -> Option<Vec<[u8; 32]>> {
    let bodies: Vec<[u8; 32]> = r.spends.iter().map(|s| s.body).collect();
    let msg = record_msg(&r.kernel_ids, &bodies, &r.out_ids);
    r.spends.iter().map(|s| gots::recover(&GP, &s.body, &msg, &s.sig).map(|skh| id_of(&s.body, &skh))).collect()
}

fn validate(gs: &Gens, rg: &rp2::Rp2Gens, ch: &Chain, b: &Block) -> Result<(), String> {
    check_weight(b)?;
    // fees and reward in checked arithmetic: a wrapped u64 must never reach the balance
    let fees = b.kernels.iter().try_fold(0u64, |a, k| a.checked_add(k.feat.fee())).ok_or("fees overflow")?;
    let minted = REWARD.checked_add(fees).ok_or("reward + fees overflow")?;
    // all range proofs of the block in one batch
    let items: Vec<(P, P, [u8; 32], &rp2::ProofCs)> = b.outputs.iter().map(|o| (o.com.c, o.com.d, o.skh, &o.rp)).collect();
    if !rp2::verify_batch_cs(rg, &items, &mut weight) { return Err("range proof".into()); }
    let mut kset: HashMap<[u8; 32], (usize, bool)> = HashMap::new();
    let mut nrd_here = HashSet::new();
    for k in &b.kernels {
        if !kernel3_verify(gs, k) { return Err("kernel proof or features".into()); }
        match k.feat {
            KFeat::HeightLocked { lock_height, .. } if lock_height > b.height => return Err("kernel lock height not reached".into()),
            KFeat::NoRecentDuplicate { relative_height, .. } => {
                let e = com_bytes(&k.excess);
                if !nrd_here.insert(e.clone()) { return Err("NRD kernel duplicated in the block".into()); }
                if let Some(h) = ch.nrd.get(&e) { if b.height.saturating_sub(*h) < relative_height as u64 { return Err("NRD kernel within its relative height".into()); } }
            }
            _ => {}
        }
        let ent = kset.entry(kernel_id(k)).or_insert((0, k.feat == KFeat::Coinbase)); ent.0 += 1;
    }
    let by_id: HashMap<[u8; 32], &Out4> = b.outputs.iter().map(|o| (out_id(o), o)).collect();
    let mut claimed: HashMap<[u8; 32], bool> = HashMap::new();
    for r in &b.records {
        let mut cb_kernels = 0;
        for kid in &r.kernel_ids {
            match kset.get_mut(kid) { Some((n, cb)) if *n > 0 => { *n -= 1; if *cb { cb_kernels += 1; } } _ => return Err("record names a kernel not in the block".into()) }
        }
        if r.spends.is_empty() {
            if cb_kernels != r.kernel_ids.len() || r.kernel_ids.is_empty() { return Err("record without spends must hold only coinbase kernels".into()); }
            for id in &r.out_ids { match by_id.get(id) {
                Some(o) if o.features == OUT_COINBASE => {}
                Some(_) => return Err("plain output in a coinbase record".into()),
                None => return Err("coinbase output missing (coinbase outputs cannot be cut through)".into()),
            } }
        } else {
            if cb_kernels > 0 { return Err("coinbase kernel in a record with spends".into()); }
            for id in &r.out_ids { if let Some(o) = by_id.get(id) { if o.features != OUT_PLAIN { return Err("coinbase output in a record with spends".into()); } } }
        }
        for id in &r.out_ids { if claimed.insert(*id, false).is_some() { return Err("duplicate output id".into()); } }
    }
    if kset.values().any(|(n, _)| *n != 0) { return Err("kernel not covered by a record".into()); }
    // a key hash may not repeat among unspent outputs: two outputs on one GOTS tree would make its
    // leaves sign messages for two outputs (a payment request entry must be paid once)
    let live: HashSet<[u8; 32]> = ch.utxo.values().map(|e| e.out.skh).collect();
    let mut here = HashSet::new();
    for o in &b.outputs {
        if live.contains(&o.skh) || !here.insert(o.skh) { return Err("key hash already used by an unspent output".into()); }
    }
    for o in &b.outputs {
        if ch.coms.contains(&com_bytes(&o.com)) { return Err("duplicate commitment".into()); }
        match claimed.get_mut(&out_id(o)) { Some(s) if !*s => *s = true, _ => return Err("output not claimed by any record".into()) }
    }
    let mut inputs = vec![];
    let mut seen = HashSet::new();
    for r in &b.records {
        let bodies: Vec<[u8; 32]> = r.spends.iter().map(|s| s.body).collect();
        let msg = record_msg(&r.kernel_ids, &bodies, &r.out_ids);
        for s in &r.spends {
            if !seen.insert(s.body) { return Err("input spent twice".into()); }
            let skh = gots::recover(&GP, &s.body, &msg, &s.sig).ok_or("malformed spend signature")?;
            let id = id_of(&s.body, &skh);
            if let Some(used) = claimed.get_mut(&id) {
                if by_id.contains_key(&id) { return Err("output spent in its own block but not cut through".into()); }
                if *used { return Err("cut-through output spent twice".into()); }
                *used = true; continue;
            }
            match ch.utxo.get(&id) {
                Some(e) if e.out.features == OUT_COINBASE && b.height < e.height + COINBASE_MATURITY => return Err("coinbase output not mature".into()),
                Some(e) => inputs.push(e.out.com),
                None => return Err("no unspent output with this body id and the recovered key hash".into()),
            }
        }
    }
    if claimed.values().any(|u| !*u) { return Err("a record names an output that is neither in the block nor spent in it".into()); }
    let cb_outs: Vec<Com> = b.outputs.iter().filter(|o| o.features == OUT_COINBASE).map(|o| o.com).collect();
    let cb_kernels: Vec<Kernel3> = b.kernels.iter().filter(|k| k.feat == KFeat::Coinbase).cloned().collect();
    if !coinbase3_ok(gs, &cb_outs, &cb_kernels, minted) { return Err("coinbase amount".into()); }
    let outs: Vec<Com> = b.outputs.iter().map(|o| o.com).collect();
    if !balance3_ok(gs, &inputs, &outs, &b.kernels, &b.offset, minted) { return Err("balance".into()); }
    Ok(())
}
fn apply(ch: &mut Chain, b: &Block) {
    for r in &b.records { for id in spend_ids(r).unwrap() { if let Some(e) = ch.utxo.remove(&id) { ch.coms.remove(&com_bytes(&e.out.com)); } } }
    for o in &b.outputs { ch.coms.insert(com_bytes(&o.com)); ch.utxo.insert(out_id(o), Entry { out: o.clone(), height: b.height }); }
    ch.kernels.extend(b.kernels.iter().cloned()); ch.offset += b.offset; ch.minted += REWARD;
    ch.roots.push((b.height, records_root(&b.records))); ch.records.push((b.height, b.records.clone()));
    for k in &b.kernels { if let KFeat::NoRecentDuplicate { .. } = k.feat { ch.nrd.insert(com_bytes(&k.excess), b.height); } }
}

fn check(name: &str, want_ok: bool, r: Result<(), String>, pass: &mut usize, fail: &mut usize) {
    let ok = r.is_ok() == want_ok;
    if ok { *pass += 1 } else { *fail += 1 }
    println!("{} {name}: {}", if ok { "PASS" } else { "FAIL" }, match r { Ok(()) => "accepted".to_string(), Err(e) => format!("rejected ({e})") });
}
fn flag(name: &str, cond: bool, pass: &mut usize, fail: &mut usize) {
    if cond { *pass += 1 } else { *fail += 1 }
    println!("{} {name}", if cond { "PASS" } else { "FAIL" });
}

/// Restore without key trees: the note and the recomputed commitment identify the wallet's
/// outputs; a GOTS tree is built only when an output is spent.
/// Both restores leave the wallet ready to use: every output found is marked for W3 (its first
/// spend is a sweep). New outputs take random indices, so no counter has to be rebuilt.
/// The fast one does not build key trees, so it does not check `skh`: its finds are provisional
/// until the first spend builds the tree (a wrong `skh` would need a forged note and commitment).
fn restore_fast(gs: &Gens, w: &Wallet, outs: &[Out4]) -> (Vec<(u64, u64)>, usize) {
    let (mut found, mut wrong) = (vec![], 0);
    for o in outs {
        if let Some((v, idx)) = note_open5(&w.view, &o.com, &o.note) {
            if commit(gs, v, &wallet::blind(&w.seed, idx)) == o.com { found.push((v, idx)); w.unknown.borrow_mut().insert(idx); } else { wrong += 1; }
        }
    }
    (found, wrong)
}
fn restore(gs: &Gens, w: &Wallet, outs: &[Out4]) -> (Vec<(u64, u64)>, usize) {
    let (coins, wrong) = restore_coins(gs, w, outs);
    (coins.iter().map(|c| (c.v, c.idx)).collect(), wrong)
}
fn restore_coins(gs: &Gens, w: &Wallet, outs: &[Out4]) -> (Vec<Coin>, usize) {
    let (mut found, mut wrong) = (vec![], 0);
    for o in outs {
        if let Some((v, idx)) = note_open5(&w.view, &o.com, &o.note) {
            let r = wallet::blind(&w.seed, idx);
            if commit(gs, v, &r) == o.com && w.key(idx).skh == o.skh {
                w.unknown.borrow_mut().insert(idx);
                found.push(Coin { com: o.com, r, v, idx, features: o.features, note: o.note });
            } else { wrong += 1; }
        }
    }
    (found, wrong)
}

// ---------- switch type 2 with a GOTS key ----------
fn hs(parts: &[&[u8]]) -> [u8; 32] { let mut h = Sha256::new(); for p in parts { h.update(p); } h.finalize().into() }
fn reduce(h: &[u8]) -> Scalar { use k256::elliptic_curve::ops::Reduce; <Scalar as Reduce<k256::U256>>::reduce_bytes(k256::FieldBytes::from_slice(h)) }
fn commit_bytes(p: &P) -> [u8; 33] {
    let e = p.to_affine().to_encoded_point(false);
    let y = k256::FieldElement::from_bytes(k256::FieldBytes::from_slice(e.y().unwrap())).unwrap();
    let mut c = [0u8; 33];
    c[0] = 8 | (!bool::from(y.sqrt().is_some())) as u8;
    c[1..].copy_from_slice(e.x().unwrap());
    c
}
fn compressed(p: &P) -> [u8; 33] { p.to_affine().to_encoded_point(true).as_bytes().try_into().unwrap() }
fn switch_hash2(c1: &P, c2: &P, skh: &[u8; 32]) -> Scalar { reduce(&hs(&[&commit_bytes(c1), &compressed(c2), skh])) }
struct Claim { c1: P, c2: P, v: u64, cp_c: Scalar, cp_s: Scalar, sig: Vec<u8>, dest: [u8; 32] }
impl Claim { fn bytes(&self) -> usize { 33 + 33 + 8 + 64 + self.sig.len() + 32 } }
// ---------- migration of legacy Pedersen outputs (the dormant switch rule) ----------
// A legacy output C = r G + v H, r = x + H(C1 || C2 [|| skh]), C1 = x G + v H, C2 = x J.
// It leaves by a reveal (C1, C2, v) with a Chaum-Pedersen proof that (C1 - v H, C2) share x;
// v is then public and enters switch-mode through a kernel, under a cap on total issuance.
// Ownership: type 2 by a GOTS signature for the skh hashed into r (one step); type 1 by a seal,
// a hash of the reveal and its destination, posted SEAL_DELAY blocks earlier.
const SEAL_DELAY: u64 = 10;
/// Legacy key paths live in their own index range, so their GOTS trees never guard a new output.
const LEGACY_BASE: u64 = 1 << 55;
#[derive(Clone)]
struct LegacyCoin { c: P, x: Scalar, v: u64, kind: u8, idx: u64 }
fn switch_hash1(c1: &P, c2: &P) -> Scalar { reduce(&hs(&[&commit_bytes(c1), &compressed(c2)])) }
fn legacy_make(gs: &Gens, w: &Wallet, idx: u64, v: u64, kind: u8) -> LegacyCoin {
    let x = reduce(&hs(&[b"opt2/legacy-x/v1", &w.seed, &idx.to_le_bytes()]));
    let (c1, c2) = (gs.g * x + gs.h * Scalar::from(v), gs.j * x);
    let h = if kind == 2 { switch_hash2(&c1, &c2, &w.key(idx).skh) } else { switch_hash1(&c1, &c2) };
    LegacyCoin { c: c1 + gs.g * h, x, v, kind, idx }
}
#[derive(Clone)]
struct Reveal { c: P, c1: P, c2: P, v: u64, cp_c: Scalar, cp_s: Scalar, sig: Option<Vec<u8>> }
impl Reveal { fn bytes(&self) -> usize { 33 * 3 + 8 + 64 + self.sig.as_ref().map_or(0, |s| 1 + s.len()) } }
#[derive(Clone)]
struct MigTx { reveals: Vec<Reveal>, outputs: Vec<Out4>, kernel: Kernel3, offset: Scalar }
/// Weights of section 6.4: a reveal 5 (type 1) or 28 (type 2), each output 55, the kernel 5.
const REVEAL1_WEIGHT: u64 = 5;
const REVEAL2_WEIGHT: u64 = 28;
impl MigTx { fn weight(&self) -> u64 { self.reveals.iter().map(|r| if r.sig.is_some() { REVEAL2_WEIGHT } else { REVEAL1_WEIGHT }).sum::<u64>() + self.outputs.len() as u64 * OUTPUT_WEIGHT + KERNEL_WEIGHT } }
fn mig_msg(kid: &[u8; 32], out_ids: &[[u8; 32]], cs: &[P]) -> [u8; 32] {
    let mut h = Sha256::new(); h.update(b"opt2/migrate/v1"); h.update(kid);
    h.update((out_ids.len() as u32).to_le_bytes()); for o in out_ids { h.update(o); }
    h.update((cs.len() as u32).to_le_bytes()); for c in cs { h.update(compressed(c)); }
    h.finalize().into()
}
fn seal_of(r: &Reveal, msg: &[u8; 32]) -> [u8; 32] {
    hs(&[b"opt2/seal/v1", &compressed(&r.c), &compressed(&r.c1), &compressed(&r.c2), &r.v.to_le_bytes(), msg])
}
/// The owner moves legacy coins into one switch-mode output of `to`. Returns the transaction and,
/// for type-1 inputs, the seals to post first.
/// Deterministic: the output index, the kernel secret and the proof nonces come from the seeds and
/// the legacy commitments, so a rebuild after losing local state gives the same message, the same
/// type-2 signature and a reveal that matches the type-1 seal already posted.
/// The inputs are put in a canonical order (by commitment), so the claim depends on the set of
/// legacy outputs, not on the order a wallet happens to list them in.
fn build_migration(gs: &Gens, rg: &rp2::Rp2Gens, ins: &[(&LegacyCoin, &Wallet)], to: &Wallet) -> Result<(MigTx, Coin, Vec<[u8; 32]>), String> {
    if ins.is_empty() { return Err("no legacy outputs selected".into()); }
    let total = ins.iter().try_fold(0u64, |a, (c, _)| a.checked_add(c.v)).ok_or("legacy total overflows u64")?;
    let mut ins = ins.to_vec();
    ins.sort_by_key(|(c, _)| compressed(&c.c));
    if ins.windows(2).any(|p| p[0].0.c == p[1].0.c) { return Err("the same legacy output is selected twice".into()); }
    let cs: Vec<P> = ins.iter().map(|(c, _)| c.c).collect();
    let cs_bytes: Vec<u8> = cs.iter().flat_map(|c| compressed(c)).collect();
    let (out, coin) = make_output_at(gs, rg, to, total, OUT_PLAIN, idx_of(&hs(&[b"opt2/migrate/idx/v1", &to.seed, &cs_bytes])));
    let x = reduce(&hs(&[b"opt2/migrate/x/v1", &ins[0].1.seed, &cs_bytes, &out_id(&out)]));
    let kernel = kernel_det(gs, KFeat::Plain { fee: 0 }, &x);
    let msg = mig_msg(&kernel_id(&kernel), &[out_id(&out)], &cs);
    let mut seals = vec![];
    let reveals = ins.iter().map(|(lc, w)| {
        let (c1, c2) = (gs.g * lc.x + gs.h * Scalar::from(lc.v), gs.j * lc.x);
        let wn = reduce(&hs(&[b"opt2/migrate/cp/v1", &w.seed, &compressed(&lc.c), &msg]));
        let cc = cp_challenge(&lc.c, &(c1 - gs.h * Scalar::from(lc.v)), &c2, &(gs.g * wn), &(gs.j * wn), lc.v);
        let mut rv = Reveal { c: lc.c, c1, c2, v: lc.v, cp_c: cc, cp_s: wn + cc * lc.x, sig: None };
        if lc.kind == 2 { rv.sig = Some(gots::sign(&w.key(lc.idx), gots::NORMAL, &compressed(&lc.c), &msg)); } else { seals.push(seal_of(&rv, &msg)); }
        rv
    }).collect();
    Ok((MigTx { reveals, outputs: vec![out], kernel, offset: coin.r - x }, coin, seals))
}
fn validate_migration(gs: &Gens, rg: &rp2::Rp2Gens, ch: &Chain, height: u64, m: &MigTx) -> Result<(), String> {
    if m.weight() > MAX_BLOCK_WEIGHT { return Err(format!("migration weight {} over {MAX_BLOCK_WEIGHT}", m.weight())); }
    let items: Vec<(P, P, [u8; 32], &rp2::ProofCs)> = m.outputs.iter().map(|o| (o.com.c, o.com.d, o.skh, &o.rp)).collect();
    if !rp2::verify_batch_cs(rg, &items, &mut weight) { return Err("range proof".into()); }
    if !kernel3_verify(gs, &m.kernel) { return Err("kernel".into()); }
    let live: HashSet<[u8; 32]> = ch.utxo.values().map(|e| e.out.skh).collect();
    for o in &m.outputs { if live.contains(&o.skh) || ch.coms.contains(&com_bytes(&o.com)) { return Err("output repeats a live key hash or commitment".into()); } }
    let out_ids: Vec<[u8; 32]> = m.outputs.iter().map(out_id).collect();
    let cs: Vec<P> = m.reveals.iter().map(|r| r.c).collect();
    let msg = mig_msg(&kernel_id(&m.kernel), &out_ids, &cs);
    let mut seen = HashSet::new();
    let mut total = 0u64;
    for r in &m.reveals {
        let key = compressed(&r.c).to_vec();
        if !ch.legacy.contains(&key) || !seen.insert(key) { return Err("legacy output unknown, already migrated or repeated".into()); }
        let p = r.c1 - gs.h * Scalar::from(r.v);
        let (r1, r2) = (gs.g * r.cp_s - p * r.cp_c, gs.j * r.cp_s - r.c2 * r.cp_c);
        if cp_challenge(&r.c, &p, &r.c2, &r1, &r2, r.v) != r.cp_c { return Err("value proof".into()); }
        match &r.sig {
            Some(sig) => {
                let skh = gots::recover(&GP, &compressed(&r.c), &msg, sig).ok_or("malformed signature")?;
                if r.c != r.c1 + gs.g * switch_hash2(&r.c1, &r.c2, &skh) { return Err("type 2: the key does not belong to the output".into()); }
            }
            None => {
                if r.c != r.c1 + gs.g * switch_hash1(&r.c1, &r.c2) { return Err("type 1: hash link".into()); }
                match ch.seals.get(&seal_of(r, &msg)) {
                    Some(hs) if *hs + SEAL_DELAY <= height => {}
                    Some(_) => return Err("type 1: seal too recent".into()),
                    None => return Err("type 1: no seal for this reveal and destination".into()),
                }
            }
        }
        total = total.checked_add(r.v).ok_or("revealed total overflows")?;
    }
    if ch.revealed.checked_add(total).map_or(true, |t| t > ch.legacy_supply) { return Err("supply cap: revealed total would exceed legacy issuance".into()); }
    let lhs = m.outputs.iter().fold(Com::ZERO, |a, o| a.add(&o.com)).sub(&Com { c: gs.h * Scalar::from(total), d: P::IDENTITY });
    let rhs = m.kernel.excess.add(&Com { c: gs.g * m.offset, d: gs.j * m.offset });
    if lhs != rhs { return Err("balance".into()); }
    Ok(())
}
fn apply_migration(ch: &mut Chain, height: u64, m: &MigTx) {
    let total: u64 = m.reveals.iter().map(|r| r.v).sum();
    for r in &m.reveals { ch.legacy.remove(&compressed(&r.c).to_vec()); }
    ch.revealed += total; ch.minted += total;
    for o in &m.outputs { ch.coms.insert(com_bytes(&o.com)); ch.utxo.insert(out_id(o), Entry { out: o.clone(), height }); }
    ch.kernels.push(m.kernel.clone()); ch.offset += m.offset;
}

fn cp_challenge(c: &P, p: &P, c2: &P, r1: &P, r2: &P, v: u64) -> Scalar {
    reduce(&hs(&[b"t2/cp/v1", &compressed(c), &compressed(p), &compressed(c2), &compressed(r1), &compressed(r2), &v.to_le_bytes()]))
}
fn claim_msg(c: &P, dest: &[u8; 32]) -> [u8; 32] { hs(&[b"t2/claim/v1", &compressed(c), dest]) }
fn make_claim(gs: &Gens, c: &P, x: &Scalar, v: u64, key: &gots::Key, dest: [u8; 32]) -> Claim {
    let c1 = gs.g * x + gs.h * Scalar::from(v);
    let c2 = gs.j * x;
    let w = Os.scalar();
    let cc = cp_challenge(c, &(c1 - gs.h * Scalar::from(v)), &c2, &(gs.g * w), &(gs.j * w), v);
    Claim { c1, c2, v, cp_c: cc, cp_s: w + cc * x, sig: gots::sign(key, gots::NORMAL, &compressed(c), &claim_msg(c, &dest)), dest }
}
fn verify_claim(gs: &Gens, c: &P, cl: &Claim) -> Result<(), &'static str> {
    let skh = gots::recover(&GP, &compressed(c), &claim_msg(c, &cl.dest), &cl.sig).ok_or("malformed signature")?;
    if *c != cl.c1 + gs.g * switch_hash2(&cl.c1, &cl.c2, &skh) { return Err("hash link (key does not belong to the output)"); }
    let p = cl.c1 - gs.h * Scalar::from(cl.v);
    let r1 = gs.g * cl.cp_s - p * cl.cp_c;
    let r2 = gs.j * cl.cp_s - cl.c2 * cl.cp_c;
    if cp_challenge(c, &p, &cl.c2, &r1, &r2, cl.v) != cl.cp_c { return Err("value proof"); }
    Ok(())
}

/// Runs every check of the prototype and prints one line per check. Returns (passed, failed).
pub fn run_all() -> (usize, usize) {
    let gs = gens();
    let rg = rp2::rp2_gens(&gs);
    let (mut pass, mut fail) = (0usize, 0usize);
    let mut rng = rand::rngs::OsRng;

    // ---- RP2: single vs batch verification ----
    let n = 64;
    let skhs: Vec<[u8; 32]> = (0..n).map(|i| [i as u8; 32]).collect();
    let mut proofs = vec![];
    let t = Instant::now();
    for i in 0..n { let v = rng.next_u64(); let r = Os.scalar(); proofs.push(rp2::prove(&rg, v, &r, &skhs[i], &mut rng)); }
    let tp = t.elapsed().as_secs_f64() / n as f64;
    let t = Instant::now();
    let single_ok = proofs.iter().enumerate().all(|(i, (c, d, pr))| rp2::verify(&rg, c, d, &skhs[i], pr));
    let ts = t.elapsed().as_secs_f64() / n as f64;
    let items: Vec<(P, P, [u8; 32], &rp2::Proof)> = proofs.iter().enumerate().map(|(i, (c, d, pr))| (*c, *d, skhs[i], pr)).collect();
    let t = Instant::now();
    let batch_ok = rp2::verify_batch(&rg, &items, &mut weight);
    let tb = t.elapsed().as_secs_f64() / n as f64;
    let t = Instant::now();
    let one_ok = rp2::verify_batch(&rg, &items[..1], &mut weight);
    let t1 = t.elapsed().as_secs_f64();
    println!("RP2 prove {:.2} ms; verify one by one {:.2} ms; batch of 1 {:.2} ms; batch of {n} {:.2} ms per proof (k256, one core)", tp * 1e3, ts * 1e3, t1 * 1e3, tb * 1e3);
    flag(&format!("{n} honest proofs pass one by one and in a batch"), single_ok && batch_ok && one_ok, &mut pass, &mut fail);
    // one bad proof in the batch
    let mut bad: Vec<(P, P, [u8; 32], rp2::Proof)> = proofs.iter().enumerate().map(|(i, (c, d, pr))| (*c, *d, skhs[i], pr.clone())).collect();
    bad[17].3.us[3] += Scalar::ONE;
    let bad_items: Vec<(P, P, [u8; 32], &rp2::Proof)> = bad.iter().map(|(c, d, s, p)| (*c, *d, *s, p)).collect();
    flag("batch with one changed u_i is rejected", !rp2::verify_batch(&rg, &bad_items, &mut weight), &mut pass, &mut fail);
    let mut bad2 = bad.clone(); bad2[17].3 = proofs[17].2.clone(); bad2[40].3.m[5] += gs.h;
    let bad_items: Vec<(P, P, [u8; 32], &rp2::Proof)> = bad2.iter().map(|(c, d, s, p)| (*c, *d, *s, p)).collect();
    flag("batch with one changed M_i is rejected", !rp2::verify_batch(&rg, &bad_items, &mut weight), &mut pass, &mut fail);
    let mut bad3 = bad2.clone(); bad3[40].3 = proofs[40].2.clone(); bad3[9].0 += gs.h;
    let bad_items: Vec<(P, P, [u8; 32], &rp2::Proof)> = bad3.iter().map(|(c, d, s, p)| (*c, *d, *s, p)).collect();
    flag("batch where one C is raised by H (value + 1) is rejected", !rp2::verify_batch(&rg, &bad_items, &mut weight), &mut pass, &mut fail);
    // cheating provers through the batch path
    let inv2 = Option::<Scalar>::from(Scalar::from(2u64).invert()).unwrap();
    let cheats: Vec<(&str, Scalar, Vec<Scalar>)> = vec![
        ("digit 16", Scalar::from(16u64), { let mut x = vec![Scalar::ZERO; 16]; x[0] = Scalar::from(16u64); x }),
        ("v = -1", -Scalar::ONE, { let mut x = vec![Scalar::ZERO; 16]; x[0] = -Scalar::ONE; x }),
        ("v = 2^64 + 5", Scalar::from(u64::MAX) + Scalar::from(6u64), { let mut x: Vec<Scalar> = (0..16).map(|i| Scalar::from((5u64 >> (4 * i)) & 15)).collect(); x[15] = Scalar::from(16u64); x }),
        ("v = 1/2", inv2, { let mut x = vec![Scalar::ZERO; 16]; x[0] = inv2; x }),
    ];
    for (name, value, digits) in cheats {
        let mut accepted = 0;
        for _ in 0..50 {
            let (c, d, pr) = rp2::prove_raw(&rg, &Os.scalar(), &value, &digits, &skhs[0], &mut rng);
            let mut its = items[..7].to_vec(); its.push((c, d, skhs[0], &pr));
            if rp2::verify_batch(&rg, &its, &mut weight) { accepted += 1; }
        }
        flag(&format!("cheating prover ({name}) hidden in a batch of 8: accepted {accepted} of 50"), accepted == 0, &mut pass, &mut fail);
    }

    // ---- commitment form: one multi-scalar multiplication for everything ----
    let mut cfs = vec![];
    for i in 0..n { let v = rng.next_u64(); cfs.push(rp2::prove_cs(&rg, v, &Os.scalar(), &skhs[i], &mut rng)); }
    let cf_items: Vec<(P, P, [u8; 32], &rp2::ProofCs)> = cfs.iter().enumerate().map(|(i, (c, d, pr))| (*c, *d, skhs[i], pr)).collect();
    let mut cf_ok = true;
    let mut times = vec![];
    for size in [1usize, 8, 64] {
        let t = Instant::now();
        cf_ok &= rp2::verify_batch_cs(&rg, &cf_items[..size], &mut weight);
        times.push((size, t.elapsed().as_secs_f64() / size as f64));
    }
    println!("RP2-CS proof {} B; verify per proof: {}", rp2::proof_cs_ser(&cfs[0].2).len(), times.iter().map(|(s, t)| format!("batch of {s} {:.2} ms", t * 1e3)).collect::<Vec<_>>().join(", "));
    flag("RP2-CS: 64 honest proofs pass in batches of 1, 8, 64", cf_ok, &mut pass, &mut fail);
    // fixed-base tables: same verdicts, timed against the plain verifier
    {
        let mut same = true;
        for size in [1usize, 8, 64] {
            let t0 = Instant::now(); let a = rp2::verify_batch_cs_plain(&rg, &cf_items[..size], &mut weight); let tp = t0.elapsed().as_secs_f64() / size as f64;
            let t1 = Instant::now(); let b = rp2::verify_batch_cs(&rg, &cf_items[..size], &mut weight); let tf = t1.elapsed().as_secs_f64() / size as f64;
            same &= a && b;
            println!("RP2-CS verify per proof, batch of {size}: plain {:.2} ms, fixed-base tables {:.2} ms", tp * 1e3, tf * 1e3);
        }
        for which in 0..4 {
            let mut b: Vec<(P, P, [u8; 32], rp2::ProofCs)> = cfs[..8].iter().enumerate().map(|(i, (c, d, pr))| (*c, *d, skhs[i], pr.clone())).collect();
            match which { 0 => b[5].3.us[9] += Scalar::ONE, 1 => b[5].3.z += Scalar::ONE, 2 => b[5].3.p[2] += gs.g, _ => b[5].1 += gs.j }
            let it: Vec<(P, P, [u8; 32], &rp2::ProofCs)> = b.iter().map(|(c, d, s, p)| (*c, *d, *s, p)).collect();
            same &= !rp2::verify_batch_cs_plain(&rg, &it, &mut weight) && !rp2::verify_batch_cs(&rg, &it, &mut weight);
        }
        // proofs are independent, so a node can check a block's proofs on all cores
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
        let t0 = Instant::now();
        let rgr = &rg;
        let ok_par = std::thread::scope(|sc| {
            let hs: Vec<_> = cf_items.chunks(cf_items.len().div_ceil(threads)).map(|ch| sc.spawn(move || rp2::verify_batch_cs(rgr, ch, &mut weight))).collect();
            hs.into_iter().all(|h| h.join().unwrap())
        });
        let tpar = t0.elapsed().as_secs_f64() / cf_items.len() as f64;
        println!("RP2-CS verify of 64 proofs on {threads} threads: {:.2} ms per proof (wall clock)", tpar * 1e3);
        same &= ok_par;
        flag("RP2-CS: the table verifier gives the same verdicts as the plain one (3 honest batches, 4 changed ones: u_i, z, P_i, D)", same, &mut pass, &mut fail);
    }
    let rt: Vec<rp2::ProofCs> = cfs.iter().map(|(_, _, p)| rp2::proof_cs_de(&rp2::proof_cs_ser(p)).unwrap()).collect();
    let rt_items: Vec<(P, P, [u8; 32], &rp2::ProofCs)> = cfs.iter().zip(&rt).enumerate().map(|(i, ((c, d, _), p))| (*c, *d, skhs[i], p)).collect();
    flag(&format!("RP2-CS: proofs verify after a byte round trip ({} B each)", rp2::PROOF_BYTES_CS), rp2::verify_batch_cs(&rg, &rt_items, &mut weight), &mut pass, &mut fail);
    let mut tampered = 0; let mut rejected = 0;
    for which in 0..8 {
        let mut b: Vec<(P, P, [u8; 32], rp2::ProofCs)> = cfs[..8].iter().enumerate().map(|(i, (c, d, pr))| (*c, *d, skhs[i], pr.clone())).collect();
        match which { 0 => b[3].3.a1 += gs.g, 1 => b[3].3.a2 += gs.j, 2 => b[3].3.sigma += Scalar::ONE, 3 => b[3].3.t[7] += gs.h, 4 => b[3].3.us[0] += Scalar::ONE, 5 => b[3].3.g += Scalar::ONE, 6 => b[3].3.p[4] += gs.h, _ => b[3].0 += gs.h }
        let it: Vec<(P, P, [u8; 32], &rp2::ProofCs)> = b.iter().map(|(c, d, s, p)| (*c, *d, *s, p)).collect();
        tampered += 1; if !rp2::verify_batch_cs(&rg, &it, &mut weight) { rejected += 1; }
    }
    flag(&format!("RP2-CS: {rejected} of {tampered} changes (a1, a2, sigma, a T_j, a u_i, gamma, a P_i, C + H) rejected in a batch of 8"), rejected == tampered, &mut pass, &mut fail);
    let inv2 = Option::<Scalar>::from(Scalar::from(2u64).invert()).unwrap();
    for (name, value, digits) in [
        ("digit 16", Scalar::from(16u64), { let mut x = vec![Scalar::ZERO; 16]; x[0] = Scalar::from(16u64); x }),
        ("v = -1", -Scalar::ONE, { let mut x = vec![Scalar::ZERO; 16]; x[0] = -Scalar::ONE; x }),
        ("v = 1/2", inv2, { let mut x = vec![Scalar::ZERO; 16]; x[0] = inv2; x }),
    ] {
        let mut accepted = 0;
        for _ in 0..50 {
            let (c, d, pr) = rp2::prove_cs_raw(&rg, &Os.scalar(), &value, &digits, &skhs[0], &mut rng);
            let mut its = cf_items[..7].to_vec(); its.push((c, d, skhs[0], &pr));
            if rp2::verify_batch_cs(&rg, &its, &mut weight) { accepted += 1; }
        }
        flag(&format!("RP2-CS cheating prover ({name}) in a batch of 8: accepted {accepted} of 50"), accepted == 0, &mut pass, &mut fail);
    }

    // ---- GOTS key, signature, recovery ----
    let t = Instant::now();
    let probe = gots::keygen(GP, &[5u8; 32], 0);
    let tk = t.elapsed().as_secs_f64();
    let ctx = [1u8; 66];
    let s = gots::sign(&probe, gots::NORMAL, &ctx, b"m");
    flag("GOTS: signature recovers the key hash", gots::recover(&GP, &ctx, b"m", &s) == Some(probe.skh), &mut pass, &mut fail);
    flag("GOTS: another context (another spent output) recovers another key hash", gots::recover(&GP, &[2u8; 66], b"m", &s) != Some(probe.skh), &mut pass, &mut fail);
    println!("GOTS n={} h={}: keygen {:.0} ms per output, signature {} B", GP.n, GP.h, tk * 1e3, GP.sig_bytes());

    // ---- a chain ----
    let miner = Wallet::new([1u8; 32]);
    let alice = Wallet::new([2u8; 32]);
    let bob = Wallet::new([3u8; 32]);
    let mallory = Wallet::new([66u8; 32]);
    let mut ch = Chain::default();
    let (cb1, cb1_coin) = build_coinbase(&gs, &rg, &miner, REWARD);
    let b1 = block(1, &[cb1.clone()]);
    check("block 1, coinbase only", true, validate(&gs, &rg, &ch, &b1), &mut pass, &mut fail);
    let (cbx, _) = build_coinbase(&gs, &rg, &miner, REWARD + 1);
    check("coinbase claiming reward + 1", false, validate(&gs, &rg, &ch, &block(1, &[cbx])), &mut pass, &mut fail);
    check("block without coinbase", false, validate(&gs, &rg, &ch, &block(1, &[])), &mut pass, &mut fail);
    let mut cbp = cb1.clone(); cbp.outputs[0].features = OUT_PLAIN; cbp.record.out_ids = vec![out_id(&cbp.outputs[0])];
    check("coinbase output marked plain", false, validate(&gs, &rg, &ch, &block(1, &[cbp])), &mut pass, &mut fail);
    apply(&mut ch, &b1);

    let fee = 1_000_000;
    // signed without the wallet rules: this test needs a second message for the coinbase output
    let (t_early, _) = try_build_tx(&gs, &rg, &[(&cb1_coin, &miner)], &[(REWARD - fee, &alice)], KFeat::Plain { fee }, None, false).unwrap();
    let (cb, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    check("spend of a coinbase output at height 100 (immature)", false, validate(&gs, &rg, &ch, &block(100, &[cb, t_early])), &mut pass, &mut fail);

    let h = 1 + COINBASE_MATURITY;
    let (t1, t1_coins) = build_tx(&gs, &rg, &[(&cb1_coin, &miner)], &[(REWARD - fee - 5_000_000_000, &alice), (5_000_000_000, &miner)], KFeat::HeightLocked { fee, lock_height: h }, None);
    let (cb2, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    let b2 = block(h, &[cb2, t1.clone()]);
    let t = Instant::now();
    let r = validate(&gs, &rg, &ch, &b2);
    let tv2 = t.elapsed().as_secs_f64();
    check(&format!("mature coinbase spend, height-locked kernel, 1 -> 2 (block checked in {:.1} ms)", tv2 * 1e3), true, r, &mut pass, &mut fail);
    apply(&mut ch, &b2);
    let tx_bytes = t1.record.bytes() + t1.outputs.len() * OUT_BYTES + kernel3_ser(&t1.kernels[0]).len() + 32;
    println!("SIZE 1 -> 2 transaction {} B: record {} B (spend {} B), outputs 2 x {OUT_BYTES} B, kernel {} B, offset 32 B", tx_bytes, t1.record.bytes(), 32 + GP.sig_bytes(), kernel3_ser(&t1.kernels[0]).len());

    // NRD
    let a_coin = t1_coins[0].clone();
    let xr = Os.scalar();
    let (t_nrd, t_nrd_coins) = build_tx(&gs, &rg, &[(&a_coin, &alice)], &[(1_000_000_000, &bob), (a_coin.v - 1_000_000_000 - fee, &alice)], KFeat::NoRecentDuplicate { fee, relative_height: 10 }, Some(xr));
    let (cb3, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    let b3 = block(h + 1, &[cb3, t_nrd]);
    check("NRD kernel (relative height 10)", true, validate(&gs, &rg, &ch, &b3), &mut pass, &mut fail);
    apply(&mut ch, &b3);
    let b_coin = t_nrd_coins[0].clone();
    let dup = |height: u64| {
        let (t, _) = build_tx(&gs, &rg, &[(&b_coin, &bob)], &[(b_coin.v - fee, &bob)], KFeat::NoRecentDuplicate { fee, relative_height: 10 }, Some(xr));
        let (cb, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
        block(height, &[cb, t])
    };
    check("same NRD excess 5 blocks later", false, validate(&gs, &rg, &ch, &dup(h + 6)), &mut pass, &mut fail);

    // ---- block with cut-through: alice pays bob, bob pays alice back in the same block ----
    let a2 = t_nrd_coins[1].clone();
    let (ta, ta_coins) = build_tx(&gs, &rg, &[(&a2, &alice)], &[(2_000_000_000, &bob), (a2.v - 2_000_000_000 - fee, &alice)], KFeat::Plain { fee }, None);
    let (tb, _) = build_tx(&gs, &rg, &[(&ta_coins[0], &bob)], &[(2_000_000_000 - fee, &alice)], KFeat::Plain { fee }, None);
    let (cb4, _) = build_coinbase(&gs, &rg, &miner, REWARD + 2 * fee);
    let b4 = block(h + 2, &[cb4, ta.clone(), tb.clone()]);
    check(&format!("block with an output cut through ({} B)", b4.bytes()), true, validate(&gs, &rg, &ch, &b4), &mut pass, &mut fail);
    let mut nb = b4.clone(); nb.outputs.push(ta.outputs[0].clone());
    check("same block without cut-through", false, validate(&gs, &rg, &ch, &nb), &mut pass, &mut fail);
    let mut b4n = b4.clone(); b4n.records[2].spends[0].body[0] ^= 1;
    check("cut-through spend naming a wrong body id", false, validate(&gs, &rg, &ch, &b4n), &mut pass, &mut fail);

    // ---- attacks on that block by a quantum attacker (knows every r and v) ----
    let change = ta.outputs[1].clone(); // alice's change, stays in the block
    let change_r = ta_coins[1].r;
    // A1a: replace alice's change by mallory's output of the same value, fix the offset, keep the record
    let (m_out, m_coin) = make_output(&gs, &rg, &mallory, ta_coins[1].v, OUT_PLAIN);
    let pos = b4.outputs.iter().position(|o| o.com == change.com).unwrap();
    let mut a1 = b4.clone(); a1.outputs[pos] = m_out.clone(); a1.offset += m_coin.r - change_r;
    check("A1a redirect alice's change to mallory, offset fixed, record kept", false, validate(&gs, &rg, &ch, &a1), &mut pass, &mut fail);
    let mut a1b = a1.clone(); a1b.records[1].out_ids[1] = out_id(&m_out);
    check("A1b same, and the record names mallory's output", false, validate(&gs, &rg, &ch, &a1b), &mut pass, &mut fail);
    // A2: alice's change with the same C, D but mallory's key hash, with a fresh range proof
    let (c2c, c2d, rp_m) = rp2::prove_cs(&rg, ta_coins[1].v, &change_r, &mallory.key(m_coin.idx).skh, &mut rng);
    let stolen = Out4 { features: OUT_PLAIN, com: Com { c: c2c, d: c2d }, rp: rp_m, skh: mallory.key(m_coin.idx).skh, note: change.note };
    let mut a2b = b4.clone(); a2b.outputs[pos] = stolen.clone();
    check("A2 same C, D, mallory's key hash, valid range proof", false, validate(&gs, &rg, &ch, &a2b), &mut pass, &mut fail);
    let mut a2c = a2b.clone(); a2c.records[1].out_ids[1] = out_id(&stolen);
    check("A2' same, and the record names it", false, validate(&gs, &rg, &ch, &a2c), &mut pass, &mut fail);
    let mut a3 = b4.clone(); a3.records.remove(2);
    check("A3a drop the record of the cut-through spend", false, validate(&gs, &rg, &ch, &a3), &mut pass, &mut fail);
    let mut a3b = b4.clone(); a3b.outputs.remove(pos);
    check("A3b remove alice's change without a spend", false, validate(&gs, &rg, &ch, &a3b), &mut pass, &mut fail);
    let mut a5 = b4.clone(); let k = a5.records[2].kernel_ids.pop().unwrap(); a5.records[1].kernel_ids.push(k);
    check("A5 kernel moved to another record", false, validate(&gs, &rg, &ch, &a5), &mut pass, &mut fail);
    let mut a7 = b4.clone(); let l = a7.records[1].spends[0].sig.len(); a7.records[1].spends[0].sig[l - 5] ^= 1;
    check("A7 one byte of a spend signature changed", false, validate(&gs, &rg, &ch, &a7), &mut pass, &mut fail);
    let mut a8 = b4.clone(); a8.records[1].spends[0].sig = tb.record.spends[0].sig.clone();
    check("A8 signature of another spend copied in", false, validate(&gs, &rg, &ch, &a8), &mut pass, &mut fail);
    apply(&mut ch, &b4);
    // A4: mallory spends alice's change with his key
    let fake = Coin { com: change.com, r: change_r, v: ta_coins[1].v, idx: m_coin.idx, features: OUT_PLAIN, note: change.note };
    let (t_m, _) = build_tx(&gs, &rg, &[(&fake, &mallory)], &[(fake.v - fee, &mallory)], KFeat::Plain { fee }, None);
    let (cb5, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    check("A4 mallory spends alice's change with his own key", false, validate(&gs, &rg, &ch, &block(h + 3, &[cb5.clone(), t_m])), &mut pass, &mut fail);
    let (cb5b, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    check("A6 replay of alice's spent input", false, validate(&gs, &rg, &ch, &block(h + 3, &[cb5b, ta.clone()])), &mut pass, &mut fail);
    // I1: inflation through a negative output, signed by its owner
    let ac = ta_coins[1].clone();
    let (o_big, c_big) = make_output(&gs, &rg, &alice, ac.v - fee + 1, OUT_PLAIN);
    let r_neg = Os.scalar();
    let (nc, nd, npr) = rp2::prove_cs_raw(&rg, &r_neg, &(-Scalar::ONE), &{ let mut x = vec![Scalar::ZERO; 16]; x[0] = -Scalar::ONE; x }, &alice.key(0).skh, &mut rng);
    let o_neg = Out4 { features: OUT_PLAIN, com: Com { c: nc, d: nd }, rp: npr, skh: alice.key(0).skh, note: [0u8; NOTE_BYTES] };
    let x = Os.scalar();
    let kern = kernel_det(&gs, KFeat::Plain { fee }, &x);
    let rec = sign_record(&[kernel_id(&kern)], &[(&ac, &alice)], &[out_id(&o_big), out_id(&o_neg)], gots::NORMAL, true).unwrap();
    let t_inf = Tx { record: rec, outputs: vec![o_big, o_neg], kernels: vec![kern], offset: c_big.r + r_neg - ac.r - x };
    let (cb6, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    let b_inf = block(h + 3, &[cb6, t_inf]);
    let mut b_skip = b_inf.clone(); // the same block if range proofs were not checked: balance holds
    let outs: Vec<Com> = b_skip.outputs.iter().map(|o| o.com).collect();
    let bal = balance3_ok(&gs, &[ac.com], &outs, &b_skip.kernels, &b_skip.offset, REWARD + 2 * fee - fee);
    b_skip.height += 0;
    flag("I1 the inflating block balances (only the range proof can stop it)", bal, &mut pass, &mut fail);
    check("I1 inflation by one output of value -1", false, validate(&gs, &rg, &ch, &b_inf), &mut pass, &mut fail);

    // ---- GOTS randomizer, reserved leaves and wallet rules ----
    let k0 = alice.key(ac.idx);
    let s1 = gots::sign(&k0, gots::NORMAL, b"ctx", b"same message");
    let s2 = gots::sign(&k0, gots::NORMAL, b"ctx", b"same message");
    flag("GOTS: the same message signs identically (randomizer is deterministic)", s1 == s2, &mut pass, &mut fail);
    flag(&format!("GOTS: a normal message gets a leaf outside the reserved ones (leaf {})", gots::leaf_of(&s1)), gots::leaf_of(&s1) >= gots::RESERVED, &mut pass, &mut fail);
    let s3 = gots::sign(&k0, 3, b"ctx", b"sweep");
    flag("GOTS: a sweep of class 3 uses reserved leaf 3", gots::leaf_of(&s3) == 3 && gots::verify(&GP, &k0.skh, b"ctx", b"sweep", &s3), &mut pass, &mut fail);
    let mut s4 = s1.clone(); s4[0] = 0; s4[1] = 3;
    flag("GOTS: a normal signature relabelled as reserved leaf 3 is rejected", !gots::verify(&GP, &k0.skh, b"ctx", b"same message", &s4), &mut pass, &mut fail);
    let mut s5 = s1.clone(); s5[5] ^= 1;
    flag("GOTS: a changed randomizer is rejected", !gots::verify(&GP, &k0.skh, b"ctx", b"same message", &s5), &mut pass, &mut fail);
    // alice's change was signed in the rejected inflating transaction; a new normal spend is refused
    let r = try_build_tx(&gs, &rg, &[(&ac, &alice)], &[(ac.v - fee, &bob)], KFeat::Plain { fee }, None, true);
    flag(&format!("W1/W2: a second, different normal spend of the same output is refused by the wallet ({})", r.as_ref().err().map(|e| e.as_str()).unwrap_or("signed!")), r.is_err(), &mut pass, &mut fail);
    let (sw1, sw_coin) = build_sweep(&gs, &rg, &alice, &ac, 2).unwrap();
    let (sw2, _) = build_sweep(&gs, &rg, &alice, &ac, 2).unwrap();
    let same = sw1.record.spends[0].sig == sw2.record.spends[0].sig && sw1.record.out_ids == sw2.record.out_ids
        && kernel3_ser(&sw1.kernels[0]) == kernel3_ser(&sw2.kernels[0]) && sw1.offset == sw2.offset;
    flag("sweep built twice: identical record, signature, kernel and offset", same, &mut pass, &mut fail);
    let inf_leaf = gots::leaf_of(&b_inf.records[1].spends[0].sig);
    flag(&format!("the abandoned transaction used normal leaf {inf_leaf}, the sweep reserved leaf {}", gots::leaf_of(&sw1.record.spends[0].sig)), inf_leaf >= gots::RESERVED && gots::leaf_of(&sw1.record.spends[0].sig) == 2, &mut pass, &mut fail);
    let (cb7, _) = build_coinbase(&gs, &rg, &miner, REWARD + SWEEP_FEES[2]);
    let b_sw = block(h + 3, &[cb7, sw1]);
    check(&format!("sweep of the abandoned output ({} B record)", b_sw.records[1].bytes()), true, validate(&gs, &rg, &ch, &b_sw), &mut pass, &mut fail);
    apply(&mut ch, &b_sw);
    // restore: outputs from before the restore must be swept before a normal spend
    let alice_r = Wallet::new(alice.seed);
    let outs_now: Vec<Out4> = ch.utxo.values().map(|e| e.out.clone()).collect();
    let (mine, _) = restore_coins(&gs, &alice_r, &outs_now); // marks every output found for W3
    let old = mine.iter().find(|c| c.idx != sw_coin.idx).unwrap().clone();
    let r = try_build_tx(&gs, &rg, &[(&old, &alice_r)], &[(old.v - fee, &bob)], KFeat::Plain { fee }, None, true);
    flag(&format!("W3: after a restore, a normal spend of an older output is refused ({})", r.as_ref().err().map(|e| e.as_str()).unwrap_or("signed!")), r.is_err(), &mut pass, &mut fail);
    let (sw3, sw3_coin) = build_sweep(&gs, &rg, &alice_r, &old, 0).unwrap();
    let (cb8, _) = build_coinbase(&gs, &rg, &miner, REWARD + SWEEP_FEES[0]);
    let b_sw3 = block(h + 4, &[cb8, sw3]);
    check("W3: the restored wallet sweeps it", true, validate(&gs, &rg, &ch, &b_sw3), &mut pass, &mut fail);
    apply(&mut ch, &b_sw3);
    let (t_new, _) = build_tx(&gs, &rg, &[(&sw3_coin, &alice_r)], &[(sw3_coin.v - fee, &bob)], KFeat::Plain { fee }, None);
    let (cb9, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    let b_new = block(h + 5, &[cb9, t_new]);
    check("W3: the swept output is then spent normally", true, validate(&gs, &rg, &ch, &b_new), &mut pass, &mut fail);
    apply(&mut ch, &b_new);

    // ---- migration of legacy Pedersen outputs ----
    let carol = Wallet::new([21u8; 32]); // holds type-2 legacy outputs
    let dave = Wallet::new([22u8; 32]);  // holds type-1 legacy outputs
    let lc2 = legacy_make(&gs, &carol, LEGACY_BASE + 1, 7_000_000_000, 2);
    let lc2b = legacy_make(&gs, &carol, LEGACY_BASE + 2, 2_000_000_000, 2);
    let lc1 = legacy_make(&gs, &dave, LEGACY_BASE + 1, 5_000_000_000, 1);
    for lc in [&lc2, &lc2b, &lc1] { ch.legacy.insert(compressed(&lc.c).to_vec()); ch.legacy_supply += lc.v; }
    let hm = h + 8;
    let (m2, m2_coin, _) = build_migration(&gs, &rg, &[(&lc2, &carol)], &carol).unwrap();
    println!("MIGRATE type-2 reveal {} B per input (amount revealed: {})", m2.reveals[0].bytes(), m2.reveals[0].v);
    // a thief who sees carol's reveal in the mempool and redirects it with its own key
    let (mt, _, _) = build_migration(&gs, &rg, &[(&lc2, &mallory)], &mallory).unwrap();
    let mut thief = mt.clone(); thief.reveals[0] = Reveal { sig: thief.reveals[0].sig.clone(), ..m2.reveals[0].clone() };
    check("type 2: a thief reuses carol's reveal with its own GOTS key and destination", false, validate_migration(&gs, &rg, &ch, hm, &thief), &mut pass, &mut fail);
    let mut wrongv = m2.clone(); wrongv.reveals[0].v += 1;
    check("type 2: the reveal with value + 1", false, validate_migration(&gs, &rg, &ch, hm, &wrongv), &mut pass, &mut fail);
    let mut redirect = m2.clone(); let (o_m, _) = make_output(&gs, &rg, &mallory, lc2.v, OUT_PLAIN); redirect.outputs[0] = o_m;
    check("type 2: carol's signed reveal with the output swapped for the thief's", false, validate_migration(&gs, &rg, &ch, hm, &redirect), &mut pass, &mut fail);
    check("type 2: carol moves her legacy output in one step", true, validate_migration(&gs, &rg, &ch, hm, &m2), &mut pass, &mut fail);
    apply_migration(&mut ch, hm, &m2);
    let (m2again, _, _) = build_migration(&gs, &rg, &[(&lc2, &carol)], &carol).unwrap();
    check("type 2: the same legacy output migrated again (fresh destination)", false, validate_migration(&gs, &rg, &ch, hm, &m2again), &mut pass, &mut fail);
    // type 1: seal, wait, reveal
    let (m1, _, seals) = build_migration(&gs, &rg, &[(&lc1, &dave)], &dave).unwrap();
    check("type 1: reveal without a seal", false, validate_migration(&gs, &rg, &ch, hm, &m1), &mut pass, &mut fail);
    ch.seals.insert(seals[0], hm);
    check(&format!("type 1: reveal {} blocks after the seal", SEAL_DELAY - 1), false, validate_migration(&gs, &rg, &ch, hm + SEAL_DELAY - 1, &m1), &mut pass, &mut fail);
    let (mt1, _, _) = build_migration(&gs, &rg, &[(&lc1, &mallory)], &mallory).unwrap();
    let mut thief1 = mt1.clone(); thief1.reveals[0] = m1.reveals[0].clone();
    check("type 1: a thief copies dave's reveal with its own destination (no seal of its own)", false, validate_migration(&gs, &rg, &ch, hm + SEAL_DELAY, &thief1), &mut pass, &mut fail);
    ch.seals.insert(seal_of(&thief1.reveals[0], &mig_msg(&kernel_id(&thief1.kernel), &[out_id(&thief1.outputs[0])], &[lc1.c])), hm + SEAL_DELAY);
    check("type 1: ... and with a fresh seal posted after seeing the reveal", false, validate_migration(&gs, &rg, &ch, hm + SEAL_DELAY, &thief1), &mut pass, &mut fail);
    check(&format!("type 1: dave reveals {} blocks after his seal", SEAL_DELAY), true, validate_migration(&gs, &rg, &ch, hm + SEAL_DELAY, &m1), &mut pass, &mut fail);
    apply_migration(&mut ch, hm + SEAL_DELAY, &m1);
    // a forged legacy output that issuance never accounted for (made by someone who knew log H)
    let forged = legacy_make(&gs, &mallory, LEGACY_BASE + 7, 4_000_000_000, 2);
    ch.legacy.insert(compressed(&forged.c).to_vec());
    let (mf, _, _) = build_migration(&gs, &rg, &[(&forged, &mallory)], &mallory).unwrap();
    check(&format!("forged legacy output: per-output checks cannot tell, the supply cap stops it (revealed {} of {})", ch.revealed, ch.legacy_supply), false, validate_migration(&gs, &rg, &ch, hm + SEAL_DELAY, &mf), &mut pass, &mut fail);
    let (m2b, _, _) = build_migration(&gs, &rg, &[(&lc2b, &carol)], &carol).unwrap();
    check("an honest migration still fits under the cap", true, validate_migration(&gs, &rg, &ch, hm + SEAL_DELAY, &m2b), &mut pass, &mut fail);
    apply_migration(&mut ch, hm + SEAL_DELAY, &m2b);
    // carol spends her migrated coin normally
    let (t_c, _) = build_tx(&gs, &rg, &[(&m2_coin, &carol)], &[(m2_coin.v - fee, &bob)], KFeat::Plain { fee }, None);
    let (cbc, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
    let b_c = block(hm + SEAL_DELAY + 1, &[cbc, t_c]);
    check("carol spends her migrated coin in switch-mode", true, validate(&gs, &rg, &ch, &b_c), &mut pass, &mut fail);
    apply(&mut ch, &b_c);

    // ---- a full block's verification time: 1 coinbase + 15 transactions 1 -> 2 ----
    {
        let mut c2 = ch.clone();
        let mut w = Wallet::new([77u8; 32]);
        let mut coins = vec![];
        let (cbz, cz) = build_coinbase(&gs, &rg, &w, REWARD);
        let bz = block(h + 4, &[cbz]); apply(&mut c2, &bz);
        let mut prev = cz;
        // make 15 spendable coins by a chain of splits, then spend all 15 in one block
        for k in 0..15u64 {
            let (t, cs) = build_tx(&gs, &rg, &[(&prev, &w)], &[(1_000_000_000, &w), (prev.v - 1_000_000_000 - fee, &w)], KFeat::Plain { fee }, None);
            let (cb, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
            let bk = block(h + 5 + COINBASE_MATURITY + k, &[cb, t]); apply(&mut c2, &bk);
            coins.push(cs[0].clone()); prev = cs[1].clone();
        }
        let mut txs = vec![];
        for cn in &coins { let (t, _) = build_tx(&gs, &rg, &[(cn, &w)], &[(400_000_000, &bob), (cn.v - 400_000_000 - fee, &w)], KFeat::Plain { fee }, None); txs.push(t); }
        let (cb, _) = build_coinbase(&gs, &rg, &miner, REWARD + 15 * fee);
        let mut all = vec![cb]; all.extend(txs);
        let big = block(h + 100 + COINBASE_MATURITY, &all);
        let t = Instant::now();
        let r = validate(&gs, &rg, &c2, &big);
        let tv = t.elapsed().as_secs_f64();
        check(&format!("block of 15 transactions 1 -> 2 + coinbase ({} outputs, {} B), checked in {:.1} ms", big.outputs.len(), big.bytes(), tv * 1e3), true, r, &mut pass, &mut fail);
    }

    // ---- wallet edge cases from the independent review of 1 January 2027 ----
    {
        // the key hash is the type-2 RFC's, the review's vector for the same public key
        let k = gots::keygen(GP, &[41u8; 32], 0);
        let pk = k.public_key();
        let rfc = hs(&[b"GrinPQ/skh/v1", &[gots::SCHEME_ID], &pk]);
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        flag(&format!("GOTS key hash = SHA256(\"GrinPQ/skh/v1\" || 2 || pk) of the RFC: {}", hex(&k.skh)),
            pk.len() == 34 && rfc == k.skh && hex(&pk) == "100c0e3202fabefac909e901a7385e4cc2e4395d583290121a32330038a729b3b81c"
            && hex(&k.skh) == "071206aecbe0562e8554903a6d5d7261140c357837ffcd13e24ed4dac6923f0a", &mut pass, &mut fail);
        // restore leaves a usable wallet: the next output does not repeat a key, old ones are marked W3
        let w = Wallet::new([33u8; 32]);
        let mut c3 = Chain::default();
        let (b1, _) = build_coinbase(&gs, &rg, &w, REWARD);
        let b = block(1, &[b1]); validate(&gs, &rg, &c3, &b).unwrap(); apply(&mut c3, &b);
        let fresh = Wallet::new(w.seed);
        let (found, _) = restore(&gs, &fresh, &b.outputs);
        let (b2, _) = build_coinbase(&gs, &rg, &fresh, REWARD);
        let marked = found.len() == 1 && fresh.unknown.borrow().contains(&found[0].1);
        check(&format!("after a restore the next coinbase of the same seed is accepted, the found output is marked for W3 ({marked})"),
            true, if marked { validate(&gs, &rg, &c3, &block(2, &[b2])) } else { Err("not marked".into()) }, &mut pass, &mut fail);
        // a sweep needs a value above its fee: fee - 1 and fee are dust, fee + 1 sweeps to 1 nanogrin
        let (cbm, mut mcoin) = build_coinbase(&gs, &rg, &miner, REWARD);
        let mut c4 = Chain::default();
        let b = block(1, &[cbm]); validate(&gs, &rg, &c4, &b).unwrap(); apply(&mut c4, &b);
        let f0 = SWEEP_FEES[0];
        let fee = body_weight(1, 4, 1) * ACCEPT_FEE_BASE;
        let (t, cs) = build_tx(&gs, &rg, &[(&mcoin, &miner)], &[(f0 - 1, &w), (f0, &w), (f0 + 1, &w), (mcoin.v - 3 * f0 - fee, &miner)], KFeat::Plain { fee }, None);
        let (cb, _) = build_coinbase(&gs, &rg, &miner, REWARD + fee);
        let b = block(1 + COINBASE_MATURITY, &[cb, t]); validate(&gs, &rg, &c4, &b).unwrap(); apply(&mut c4, &b);
        mcoin = cs[3].clone();
        let (e1, e2) = (build_sweep(&gs, &rg, &w, &cs[0], 0).err(), build_sweep(&gs, &rg, &w, &cs[1], 0).err());
        flag(&format!("sweep of {} and of {} nanogrin (fee {f0}) refused: {:?}", f0 - 1, f0, e2), e1.is_some() && e2.is_some(), &mut pass, &mut fail);
        let (sw, after) = build_sweep(&gs, &rg, &w, &cs[2], 0).unwrap();
        let (cb, _) = build_coinbase(&gs, &rg, &miner, REWARD + f0);
        check(&format!("sweep of {} nanogrin leaves {} and is accepted", f0 + 1, after.v), true, validate(&gs, &rg, &c4, &block(2 + COINBASE_MATURITY, &[cb, sw])), &mut pass, &mut fail);
        // a send below the relay minimum is refused before signing; the exact minimum then goes through
        let s = Wallet::new([39u8; 32]);
        let (cbs, scoin) = build_coinbase(&gs, &rg, &s, REWARD);
        let b = block(2 + COINBASE_MATURITY, &[cbs]); validate(&gs, &rg, &c4, &b).unwrap(); apply(&mut c4, &b);
        let min2 = body_weight(1, 2, 1) * ACCEPT_FEE_BASE;
        let low = send(&gs, &rg, &[(&scoin, &s)], 1_000_000_000, &bob, &s, min2 - 1).err();
        let clean = s.signed.borrow().is_empty() && s.used.borrow().is_empty();
        let (ok, _) = send(&gs, &rg, &[(&scoin, &s)], 1_000_000_000, &bob, &s, min2).unwrap();
        let (cb, _) = build_coinbase(&gs, &rg, &miner, REWARD + min2);
        check(&format!("send: fee one below the minimum refused before signing ({low:?}, wallet untouched: {clean}); the exact minimum {min2} on the same input relays and is accepted"),
            true, if low.is_some() && clean { ok.accept_fee_ok().and_then(|_| validate(&gs, &rg, &c4, &block(3 + COINBASE_MATURITY + COINBASE_MATURITY, &[cb, ok]))) } else { Err("not refused early".into()) }, &mut pass, &mut fail);
        let dup = send(&gs, &rg, &[(&scoin, &s), (&scoin, &s)], 1_000_000_000, &bob, &s, body_weight(2, 2, 1) * ACCEPT_FEE_BASE).err();
        flag(&format!("send: the same input selected twice is refused before signing ({dup:?})"), dup.is_some() && s.signed.borrow().len() == 1, &mut pass, &mut fail);
        let z = Wallet::new([40u8; 32]);
        let (_, zcoin) = build_coinbase(&gs, &rg, &z, REWARD);
        let min1 = body_weight(1, 1, 1) * ACCEPT_FEE_BASE;
        let (zt, _) = send(&gs, &rg, &[(&zcoin, &z)], REWARD - min1, &bob, &z, min1).unwrap();
        flag(&format!("send with zero change makes one output and pays the 1 -> 1 minimum {min1}"), zt.outputs.len() == 1 && zt.accept_fee_ok().is_ok(), &mut pass, &mut fail);
        let mut wrap = block(3 + COINBASE_MATURITY, &[]);
        for _ in 0..2 { wrap.kernels.push(kernel_det(&gs, KFeat::Plain { fee: u64::MAX / 2 + 1 }, &Os.scalar())); }
        let r = validate(&gs, &rg, &c4, &wrap);
        flag(&format!("a block whose kernel fees overflow u64 is refused before the balance, no wrap ({:?})", r.as_ref().err()), r.as_ref().err().map_or(false, |e| e.contains("overflow")), &mut pass, &mut fail);
        let big = Coin { v: u64::MAX, ..mcoin.clone() };
        let r = try_build_tx(&gs, &rg, &[(&big, &miner)], &[(u64::MAX, &w), (1, &w)], KFeat::Plain { fee: 0 }, None, true);
        flag(&format!("amounts that overflow u64 are refused by the builder ({:?})", r.as_ref().err()), r.is_err(), &mut pass, &mut fail);
        // ten sweeps in a row, each after a fresh restore: every index new, every block accepted
        let w2 = Wallet::new([38u8; 32]);
        let mut c5 = Chain::default();
        let (base, mut coin) = build_coinbase(&gs, &rg, &w2, REWARD);
        let b = block(1, &[base]); validate(&gs, &rg, &c5, &b).unwrap(); apply(&mut c5, &b);
        let (mut idxs, mut ok) = (HashSet::from([coin.idx]), true);
        for i in 1..=10u64 {
            let fresh = Wallet::new(w2.seed);
            let outs: Vec<Out4> = c5.utxo.values().map(|e| e.out.clone()).collect();
            let (mine, _) = restore_coins(&gs, &fresh, &outs);
            ok &= mine.len() == 1 && mine[0].idx == coin.idx;
            let (sw, next) = build_sweep(&gs, &rg, &fresh, &mine[0], 0).unwrap();
            let (cb, _) = build_coinbase(&gs, &rg, &miner, REWARD + SWEEP_FEES[0]);
            let b = block(i + COINBASE_MATURITY, &[cb, sw]);
            ok &= idxs.insert(next.idx) && validate(&gs, &rg, &c5, &b).is_ok();
            apply(&mut c5, &b); coin = next;
        }
        flag("ten sweeps, each after a fresh restore: ten new indices, ten blocks accepted", ok, &mut pass, &mut fail);
        // a migration rebuilt from the seed alone gives the same bytes
        for kind in [2u8, 1] {
            let (w, fresh) = (Wallet::new([34u8; 32]), Wallet::new([34u8; 32]));
            let mut cm = Chain::default();
            let old = legacy_make(&gs, &w, LEGACY_BASE + 10 + kind as u64, REWARD, kind);
            cm.legacy.insert(compressed(&old.c).to_vec()); cm.legacy_supply = old.v;
            let (t, _, seals) = build_migration(&gs, &rg, &[(&old, &w)], &w).unwrap();
            for s in seals { cm.seals.insert(s, 1); }
            let (t2, _, _) = build_migration(&gs, &rg, &[(&old, &fresh)], &fresh).unwrap();
            let same = out_id(&t.outputs[0]) == out_id(&t2.outputs[0]) && kernel_id(&t.kernel) == kernel_id(&t2.kernel)
                && t.reveals[0].sig == t2.reveals[0].sig && t.reveals[0].cp_s == t2.reveals[0].cp_s && t.offset == t2.offset;
            let r = validate_migration(&gs, &rg, &cm, 1 + SEAL_DELAY, &t2);
            check(&format!("type {kind} migration rebuilt from the seed alone: same output, kernel, proof{}; passes against the old state (same bytes: {same})",
                if kind == 2 { " and signature" } else { " and seal" }), true, if same { r } else { Err("rebuild differs".into()) }, &mut pass, &mut fail);
        }
        // two legacy outputs (type 1 and type 2) in one claim: the order they are listed in does not matter
        {
            let (w, fresh) = (Wallet::new([35u8; 32]), Wallet::new([35u8; 32]));
            let (a, b) = (legacy_make(&gs, &w, LEGACY_BASE + 31, REWARD, 1), legacy_make(&gs, &w, LEGACY_BASE + 32, REWARD, 2));
            let mut cm = Chain::default();
            for c in [&a, &b] { cm.legacy.insert(compressed(&c.c).to_vec()); }
            cm.legacy_supply = 2 * REWARD;
            let (t, _, seals) = build_migration(&gs, &rg, &[(&a, &w), (&b, &w)], &w).unwrap();
            for s in &seals { cm.seals.insert(*s, 1); }
            let (fa, fb) = (legacy_make(&gs, &fresh, LEGACY_BASE + 31, REWARD, 1), legacy_make(&gs, &fresh, LEGACY_BASE + 32, REWARD, 2));
            let (t2, _, seals2) = build_migration(&gs, &rg, &[(&fb, &fresh), (&fa, &fresh)], &fresh).unwrap();
            let same = seals == seals2 && out_id(&t.outputs[0]) == out_id(&t2.outputs[0]) && t.reveals.iter().zip(&t2.reveals).all(|(x, y)| x.sig == y.sig);
            check(&format!("a two-output claim rebuilt from the seed with its inputs listed in reverse: same seal, signature and output ({same})"),
                true, if same { validate_migration(&gs, &rg, &cm, 1 + SEAL_DELAY, &t2) } else { Err("order changed the claim".into()) }, &mut pass, &mut fail);
            let empty = build_migration(&gs, &rg, &[], &w).err();
            let big = legacy_make(&gs, &w, LEGACY_BASE + 33, u64::MAX, 1);
            let over = build_migration(&gs, &rg, &[(&big, &w), (&a, &w)], &w).err();
            let twice = build_migration(&gs, &rg, &[(&a, &w), (&a, &w)], &w).err();
            flag(&format!("the migration builder returns errors, no panic: {empty:?}, {over:?}, {twice:?}"), empty.is_some() && over.is_some() && twice.is_some(), &mut pass, &mut fail);
        }
        let old = legacy_make(&gs, &w, LEGACY_BASE + 20, REWARD, 2);
        let mut cm = Chain::default();
        cm.legacy.insert(compressed(&old.c).to_vec()); cm.legacy_supply = u64::MAX; cm.revealed = u64::MAX - 1;
        let (t, _, _) = build_migration(&gs, &rg, &[(&old, &w)], &w).unwrap();
        check("supply cap: a reveal that would overflow the revealed total", false, validate_migration(&gs, &rg, &cm, 1, &t), &mut pass, &mut fail);
    }

    // ---- block weight and fees ----
    {
        let w = Wallet::new([78u8; 32]);
        let (cbw, cw) = build_coinbase(&gs, &rg, &w, REWARD);
        let tx_w = body_weight(1, 2, 1);
        let fee_min = tx_w * ACCEPT_FEE_BASE;
        let (t_ok, _) = build_tx(&gs, &rg, &[(&cw, &w)], &[(1_000_000_000, &bob), (cw.v - 1_000_000_000 - fee_min, &w)], KFeat::Plain { fee: fee_min }, None);
        let bytes = t_ok.record.bytes() + t_ok.outputs.len() * OUT_BYTES + kernel3_ser(&t_ok.kernels[0]).len() + 32;
        flag(&format!("weights follow bytes: a 1 -> 2 transaction weighs {tx_w} = {} B at 34 B per unit, its real size is {bytes} B", tx_w * 34),
            (tx_w * 34).abs_diff(bytes as u64) * 100 <= bytes as u64 * 3, &mut pass, &mut fail);
        check(&format!("relay policy: 1 -> 2 transaction with fee {fee_min} (weight {tx_w} x {ACCEPT_FEE_BASE})"), true, t_ok.accept_fee_ok(), &mut pass, &mut fail);
        let w2 = Wallet::new([79u8; 32]);
        let (_, cw2) = build_coinbase(&gs, &rg, &w2, REWARD);
        let (t_low, _) = build_tx(&gs, &rg, &[(&cw2, &w2)], &[(1_000_000_000, &bob), (cw2.v - 1_000_000_000 - fee_min + 1, &w2)], KFeat::Plain { fee: fee_min - 1 }, None);
        check("relay policy: the same with fee one nanogrin lower", false, t_low.accept_fee_ok(), &mut pass, &mut fail);
        let (sw, _) = build_sweep(&gs, &rg, &w, &cw, 0).unwrap();
        check("relay policy: a sweep at the lowest ladder fee", true, sw.accept_fee_ok(), &mut pass, &mut fail);
        // the limit: a coinbase (60) plus a 1 -> n transaction; 725 outputs fit, 726 do not
        let fill = |n: usize| { let mut b = block(1, &[cbw.clone(), t_ok.clone()]); let o = b.outputs[1].clone(); while b.outputs.len() < n + 1 { b.outputs.push(o.clone()); } b };
        let (b_in, b_over) = (fill(725), fill(726));
        check(&format!("block weight {} (coinbase + 1 spend + 725 outputs + 2 kernels) is within the limit", b_in.weight()), true, check_weight(&b_in), &mut pass, &mut fail);
        let r = validate(&gs, &rg, &ch, &b_over);
        flag(&format!("block weight {} is refused before anything else is checked: {:?}", b_over.weight(), r.as_ref().err()), r.as_ref().err().map_or(false, |e| e.starts_with("block weight")), &mut pass, &mut fail);
        let per_tx = |i: usize, o: usize| (MAX_BLOCK_WEIGHT - OUTPUT_WEIGHT - KERNEL_WEIGHT) / body_weight(i, o, 1); // after the coinbase
        println!("CAPACITY per block: {} transactions 1 -> 2, {} of 2 -> 2 (Grin today, after its coinbase: 869 and 850); only outputs {} ({} B), only spends {} ({} B), only kernels {} ({} B)",
            per_tx(1, 2), per_tx(2, 2), MAX_BLOCK_WEIGHT / OUTPUT_WEIGHT, MAX_BLOCK_WEIGHT / OUTPUT_WEIGHT * (OUT_BYTES as u64 + 32),
            MAX_BLOCK_WEIGHT / SPEND_WEIGHT, MAX_BLOCK_WEIGHT / SPEND_WEIGHT * (32 + GP.sig_bytes() as u64),
            MAX_BLOCK_WEIGHT / KERNEL_WEIGHT, MAX_BLOCK_WEIGHT / KERNEL_WEIGHT * (139 + 32));
        // worst-case verification of a full block, from per-item timings
        let msg = [9u8; 32];
        let sig = gots::sign(&probe, gots::NORMAL, &ctx, &msg);
        let t = Instant::now(); for _ in 0..200 { assert!(gots::recover(&GP, &ctx, &msg, &sig).is_some()); }
        let t_sp = t.elapsed().as_secs_f64() / 200.0;
        let t = Instant::now(); for _ in 0..200 { assert!(kernel3_verify(&gs, &t_ok.kernels[0])); }
        let t_k = t.elapsed().as_secs_f64() / 200.0;
        println!("WORST CASE one core: a block of only spends {:.2} s ({:.0} us each), only kernels {:.2} s ({:.0} us each, not batched); only outputs from the batch timing above",
            t_sp * (MAX_BLOCK_WEIGHT / SPEND_WEIGHT) as f64, t_sp * 1e6, t_k * (MAX_BLOCK_WEIGHT / KERNEL_WEIGHT) as f64, t_k * 1e6);
    }

    // ---- horizon: records pruned, fast sync from kernels and the unspent set ----
    {
        let rec_bytes: usize = ch.records.iter().flat_map(|(_, rs)| rs.iter()).map(|r| r.bytes()).sum();
        let ker_bytes: usize = ch.kernels.iter().map(|k| kernel3_ser(k).len()).sum();
        let ntx: usize = ch.records.iter().map(|(_, rs)| rs.len()).sum();
        let roots_ok = ch.records.iter().zip(&ch.roots).all(|((h, rs), (h2, root))| h == h2 && records_root(rs) == *root);
        flag("archive node: every block's records match the records root in its header", roots_ok, &mut pass, &mut fail);
        let (bi, ri) = ch.records.iter().enumerate().find_map(|(i, (_, rs))| rs.iter().position(|r| !r.spends.is_empty()).map(|j| (i, j))).unwrap();
        let mut forged = ch.records[bi].1.clone(); forged[ri].spends[0].sig[40] ^= 1;
        flag("archive node: a changed historical record no longer matches its header root", records_root(&forged) != ch.roots[bi].1, &mut pass, &mut fail);
        let tip = ch.roots.last().unwrap().0 + HORIZON + 1;
        let mut pr = ch.clone(); pr.records.retain(|(h, _)| h + HORIZON >= tip);
        let fast = |c: &Chain| -> Result<(), String> {
            if !c.kernels.iter().all(|k| kernel3_verify(&gs, k)) { return Err("kernel".into()); }
            let items: Vec<(P, P, [u8; 32], &rp2::ProofCs)> = c.utxo.values().map(|e| (e.out.com.c, e.out.com.d, e.out.skh, &e.out.rp)).collect();
            if !rp2::verify_batch_cs(&rg, &items, &mut weight) { return Err("range proof".into()); }
            let u = c.utxo.values().fold(Com::ZERO, |a, e| a.add(&e.out.com));
            let k = c.kernels.iter().fold(Com::ZERO, |a, k| a.add(&k.excess));
            let rhs = k.add(&Com { c: gs.g * c.offset + gs.h * Scalar::from(c.minted), d: gs.j * c.offset });
            if u != rhs { return Err("supply: unspent outputs do not sum to kernels + offset + reward".into()); }
            Ok(())
        };
        println!("HORIZON after pruning: records kept {} B -> 0 B; kernels {} B for {} transactions and coinbases ({:.0} B each) + 32 B records root per block", rec_bytes, ker_bytes, ntx, ker_bytes as f64 / ch.kernels.len() as f64);
        check(&format!("fast sync of the pruned state ({} unspent outputs, {} kernels, no records)", pr.utxo.len(), pr.kernels.len()), true, fast(&pr), &mut pass, &mut fail);
        let mut bad = pr.clone();
        let (o, _) = make_output(&gs, &rg, &mallory, 1_000_000_000, OUT_PLAIN);
        bad.utxo.insert(out_id(&o), Entry { out: o, height: tip });
        check("fast sync: an unspent output that no history created (inflation)", false, fast(&bad), &mut pass, &mut fail);
    }

    // ---- restore ----
    let mut outs: Vec<Out4> = ch.utxo.values().map(|e| e.out.clone()).collect();
    outs.sort_by_key(|o| com_bytes(&o.com));
    let total = outs.len();
    let mut all = 0;
    for (name, w) in [("miner", &miner), ("alice", &alice), ("bob", &bob), ("carol", &carol), ("dave", &dave)] {
        let fresh = Wallet::new(w.seed);
        let t = Instant::now();
        let (found, wrong) = restore(&gs, &fresh, &outs);
        let tr = t.elapsed().as_secs_f64();
        all += found.len();
        let t = Instant::now();
        let (fast, wrong2) = restore_fast(&gs, &Wallet::new(w.seed), &outs);
        let tf = t.elapsed().as_secs_f64();
        println!("RESTORE {name}: {} of {total} unspent outputs, value {}, {:.0} ms with key trees, {:.1} ms without", found.len(), found.iter().map(|(v, _)| v).sum::<u64>(), tr * 1e3, tf * 1e3);
        flag(&format!("restore {name} without key trees finds the same outputs"), fast == found && wrong2 == 0, &mut pass, &mut fail);
        flag(&format!("restore {name}: no false matches"), wrong == 0, &mut pass, &mut fail);
    }
    flag("every unspent output is recovered by exactly one seed", all == total, &mut pass, &mut fail);

    // ---- switch type 2 with a GOTS key ----
    let seed = [9u8; 32];
    let x = reduce(&hs(&[b"t2/x", &seed]));
    let v = 12_345_678_900u64;
    let key = gots::keygen(GP, &seed, 1000);
    let c1 = gs.g * x + gs.h * Scalar::from(v);
    let c2 = gs.j * x;
    let c = gs.g * (x + switch_hash2(&c1, &c2, &key.skh)) + gs.h * Scalar::from(v);
    let dest = [0xAAu8; 32];
    let cl = make_claim(&gs, &c, &x, v, &key, dest);
    println!("TYPE2 claim with GOTS: {} B (with ML-DSA-44: 3,871 B)", cl.bytes());
    flag("type 2: the owner's claim is accepted", verify_claim(&gs, &c, &cl).is_ok(), &mut pass, &mut fail);
    let thief = gots::keygen(GP, &[10u8; 32], 0);
    let mut tcl = make_claim(&gs, &c, &x, v, &thief, [0xBBu8; 32]);
    let r = verify_claim(&gs, &c, &tcl);
    flag(&format!("type 2: a thief who knows x and v, with his own key: {:?}", r.err()), r.is_err(), &mut pass, &mut fail);
    tcl = Claim { dest: [0xBBu8; 32], ..make_claim(&gs, &c, &x, v, &key, dest) };
    let r = verify_claim(&gs, &c, &tcl);
    flag(&format!("type 2: the owner's signature with another destination: {:?}", r.err()), r.is_err(), &mut pass, &mut fail);

    println!("SIZE output {OUT_BYTES} B (features 1 + C,D 66 + RP2-CS {} + skh 32 + note {NOTE_BYTES}); spend {} B (body id 32 + GOTS {}); Plain kernel 139 B", rp2::PROOF_BYTES_CS, 32 + GP.sig_bytes(), GP.sig_bytes());
    println!("RESULT pass={pass} fail={fail}");
    (pass, fail)
}
