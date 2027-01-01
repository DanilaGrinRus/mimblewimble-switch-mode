//! GOTS: a hash-only spend signature shaped for Grin.
//!
//! Each output has its own small Merkle tree of 2^h WOTS+ one-time keys (w = 16, n-byte hashes,
//! tweakable SHA-256 with per-output public seed and addresses, as in SPHINCS+/XMSS). The output
//! commits to skh = SHA256(tag || params || pub_seed || root), so no public key is ever revealed.
//! v4: the message digest is bound to a context (the spent commitment) instead of skh, so a
//! verifier recovers skh from the signature; that lets a spend of a cut-through output carry no key.
//! The leaf used is derived from the message itself, so a wallet needs no counter: re-signing the
//! same message is harmless (same signature), and two different messages share a leaf with
//! probability 2^-h. Security rests only on SHA-256.
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug)]
pub struct Params { pub n: usize, pub h: u32 }
impl Params {
    fn len1(&self) -> usize { 2 * self.n } // base-16 digits of the n-byte digest
    fn len2(&self) -> usize { 3 }          // checksum <= 15 * len1 <= 960 < 16^3
    fn len(&self) -> usize { self.len1() + self.len2() }
    pub fn sig_bytes(&self) -> usize { 2 + 16 + 16 + self.len() * self.n + self.h as usize * self.n }
}

fn addr(kind: u8, leaf: u32, chain: u16, pos: u16) -> [u8; 12] {
    let mut a = [0u8; 12];
    a[0] = kind; a[1..5].copy_from_slice(&leaf.to_be_bytes()); a[5..7].copy_from_slice(&chain.to_be_bytes()); a[7..9].copy_from_slice(&pos.to_be_bytes());
    a
}
/// Tweakable hash Th(P, A, M), truncated to n bytes.
fn th(p: &Params, pub_seed: &[u8; 16], a: &[u8; 12], m: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new(); h.update(pub_seed); h.update(a); h.update(m); h.finalize()[..p.n].to_vec()
}
fn prf(p: &Params, sk_seed: &[u8; 32], a: &[u8; 12]) -> Vec<u8> {
    let mut h = Sha256::new(); h.update(b"GrinOTS/prf"); h.update(sk_seed); h.update(a); h.finalize()[..p.n].to_vec()
}
fn chain(p: &Params, ps: &[u8; 16], leaf: u32, c: u16, mut x: Vec<u8>, from: u16, steps: u16) -> Vec<u8> {
    for j in from..from + steps { x = th(p, ps, &addr(0, leaf, c, j), &x); }
    x
}
/// Digits of the message digest plus the checksum.
fn digits(p: &Params, d: &[u8]) -> Vec<u16> {
    let mut v: Vec<u16> = d[..p.n].iter().flat_map(|b| [(b >> 4) as u16, (b & 15) as u16]).collect();
    let cs: u16 = v.iter().map(|x| 15 - x).sum();
    v.extend([(cs >> 8) & 15, (cs >> 4) & 15, cs & 15]);
    v
}

pub struct Key { pub p: Params, sk_seed: [u8; 32], pub pub_seed: [u8; 16], tree: Vec<Vec<Vec<u8>>>, pub skh: [u8; 32] }

fn leaf_pk(p: &Params, sk: &[u8; 32], ps: &[u8; 16], leaf: u32) -> Vec<u8> {
    let mut ends = Vec::with_capacity(p.len() * p.n);
    for c in 0..p.len() as u16 { ends.extend(chain(p, ps, leaf, c, prf(p, sk, &addr(0, leaf, c, 0)), 0, 15)); }
    th(p, ps, &addr(1, leaf, 0, 0), &ends)
}
/// The 34-byte public key `n || h || pub_seed || root`, as in the type-2 RFC (scheme 2).
pub fn public_key(p: &Params, ps: &[u8; 16], root: &[u8]) -> Vec<u8> { [&[p.n as u8, p.h as u8][..], ps, root].concat() }
/// Scheme identifier of GOTS in the type-2 RFC.
pub const SCHEME_ID: u8 = 2;
/// `skh = SHA256("GrinPQ/skh/v1" || scheme_id || pk)`, the encoding of the type-2 RFC.
fn skh_of(p: &Params, ps: &[u8; 16], root: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new(); h.update(b"GrinPQ/skh/v1"); h.update([SCHEME_ID]); h.update(public_key(p, ps, root)); h.finalize().into()
}
impl Key { pub fn public_key(&self) -> Vec<u8> { public_key(&self.p, &self.pub_seed, &self.tree[self.p.h as usize][0]) } }
/// Keys of one output, derived from the wallet seed and the output index.
pub fn keygen(p: Params, seed: &[u8; 32], idx: u64) -> Key {
    let d = |tag: &[u8]| -> [u8; 32] { let mut h = Sha256::new(); h.update(tag); h.update(seed); h.update(idx.to_le_bytes()); h.finalize().into() };
    let sk_seed = d(b"GrinOTS/sk-seed");
    let pub_seed: [u8; 16] = d(b"GrinOTS/pub-seed")[..16].try_into().unwrap();
    let mut level: Vec<Vec<u8>> = (0..1u32 << p.h).map(|l| leaf_pk(&p, &sk_seed, &pub_seed, l)).collect();
    let mut tree = vec![level.clone()];
    for lv in 0..p.h {
        level = level.chunks(2).enumerate().map(|(i, c)| th(&p, &pub_seed, &addr(2, i as u32, lv as u16, 0), &[c[0].clone(), c[1].clone()].concat())).collect();
        tree.push(level.clone());
    }
    let skh = skh_of(&p, &pub_seed, &tree[p.h as usize][0]);
    Key { p, sk_seed, pub_seed, tree, skh }
}
/// Leaves 0..RESERVED are reserved: leaf k signs only the wallet's deterministic "sweep" message
/// of fee level k. Every other message is a normal one and gets a leaf in RESERVED..2^h from its
/// digest. The digest is randomized with R = PRF(sk_seed, class, ctx, m), sent in the signature,
/// as SPHINCS+ does: deterministic (the same message gives the same signature) but unknown to
/// whoever chose part of m, so no collision can be prepared in advance.
pub const RESERVED: u32 = 8;
pub const NORMAL: u8 = 0xff;
fn digest(p: &Params, class: u8, r: &[u8; 16], ps: &[u8; 16], ctx: &[u8], m: &[u8]) -> ([u8; 32], u32) {
    let mut h = Sha256::new(); h.update(b"GrinOTS/msg/v3"); h.update([class]); h.update(r); h.update(ps);
    h.update((ctx.len() as u32).to_le_bytes()); h.update(ctx); h.update(m);
    let d: [u8; 32] = h.finalize().into();
    let leaf = if class == NORMAL {
        RESERVED + u32::from_be_bytes(d[p.n..p.n + 4].try_into().unwrap()) % ((1u32 << p.h) - RESERVED)
    } else { class as u32 };
    (d, leaf)
}
/// `class` is NORMAL, or a reserved leaf (fee level) for the sweep message.
pub fn sign(k: &Key, class: u8, ctx: &[u8], m: &[u8]) -> Vec<u8> { sign_ctr(k, class, ctx, m, 0) }
/// The randomizer; a non-zero counter moves a normal message to another leaf (wallet rule W4).
/// Counter 0 gives the same bytes as before, so ordinary signatures do not change.
fn randomizer(k: &Key, class: u8, ctx: &[u8], m: &[u8], ctr: u32) -> [u8; 16] {
    let mut h = Sha256::new(); h.update(b"GrinOTS/R/v1"); h.update(k.sk_seed); h.update([class]); h.update((ctx.len() as u32).to_le_bytes()); h.update(ctx); h.update(m);
    if ctr != 0 { h.update(ctr.to_le_bytes()); }
    h.finalize()[..16].try_into().unwrap()
}
/// The leaf a signature with this counter would use, without building it.
pub fn leaf_for(k: &Key, class: u8, ctx: &[u8], m: &[u8], ctr: u32) -> u32 {
    digest(&k.p, class, &randomizer(k, class, ctx, m, ctr), &k.pub_seed, ctx, m).1
}
pub fn sign_ctr(k: &Key, class: u8, ctx: &[u8], m: &[u8], ctr: u32) -> Vec<u8> {
    assert!(class == NORMAL || (class as u32) < RESERVED);
    let p = &k.p;
    let r = randomizer(k, class, ctx, m, ctr);
    let (d, leaf) = digest(p, class, &r, &k.pub_seed, ctx, m);
    let mut s = Vec::with_capacity(p.sig_bytes());
    s.extend((leaf as u16).to_be_bytes()); s.extend(r); s.extend(k.pub_seed);
    for (c, dig) in digits(p, &d).iter().enumerate() {
        s.extend(chain(p, &k.pub_seed, leaf, c as u16, prf(p, &k.sk_seed, &addr(0, leaf, c as u16, 0)), 0, *dig));
    }
    let mut i = leaf as usize;
    for lv in 0..p.h as usize { s.extend(&k.tree[lv][i ^ 1]); i >>= 1; }
    s
}
pub fn leaf_of(s: &[u8]) -> u32 { u16::from_be_bytes([s[0], s[1]]) as u32 }
pub fn verify(p: &Params, skh: &[u8; 32], ctx: &[u8], m: &[u8], s: &[u8]) -> bool { recover(p, ctx, m, s) == Some(*skh) }
/// Recompute the key hash a signature belongs to (None if malformed). A leaf below RESERVED
/// is a sweep signature of that class; any other leaf must be the one the digest gives.
pub fn recover(p: &Params, ctx: &[u8], m: &[u8], s: &[u8]) -> Option<[u8; 32]> {
    if s.len() != p.sig_bytes() { return None; }
    let leaf = u16::from_be_bytes([s[0], s[1]]) as u32;
    if leaf >= 1u32 << p.h { return None; }
    let r: [u8; 16] = s[2..18].try_into().unwrap();
    let ps: [u8; 16] = s[18..34].try_into().unwrap();
    let class = if leaf < RESERVED { leaf as u8 } else { NORMAL };
    let (d, want_leaf) = digest(p, class, &r, &ps, ctx, m);
    if leaf != want_leaf { return None; }
    let mut ends = Vec::with_capacity(p.len() * p.n);
    for (c, dig) in digits(p, &d).iter().enumerate() {
        let o = 34 + c * p.n;
        ends.extend(chain(p, &ps, leaf, c as u16, s[o..o + p.n].to_vec(), *dig, 15 - dig));
    }
    let mut node = th(p, &ps, &addr(1, leaf, 0, 0), &ends);
    let mut i = leaf;
    let base = 34 + p.len() * p.n;
    for lv in 0..p.h as usize {
        let sib = &s[base + lv * p.n..base + (lv + 1) * p.n];
        let pair = if i & 1 == 0 { [node.clone(), sib.to_vec()].concat() } else { [sib.to_vec(), node.clone()].concat() };
        node = th(p, &ps, &addr(2, i >> 1, lv as u16, 0), &pair);
        i >>= 1;
    }
    Some(skh_of(p, &ps, &node))
}

