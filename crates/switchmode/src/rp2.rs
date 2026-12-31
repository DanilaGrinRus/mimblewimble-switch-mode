//! RP2: a compact range proof for switch-mode outputs, statistically sound.
//!
//! Output commitment (C, D) = (rG + vH, rJ), v < 2^64. Digits v = sum 16^i d_i, i = 0..15.
//! Digit commitments share the output's randomness r (D = rJ): P_i = rG_i + d_iH for i < 15;
//! P_15 is derived as (C - sum_{i<15} 16^i P_i) / 16^15, which equals rG_15 + d_15H for the public
//! generator G_15 = (G - sum_{i<15} 16^i G_i) / 16^15. So v = sum 16^i d_i holds by construction.
//! Every vector commitment here is perfectly binding: its J-component fixes the randomness, then
//! each component fixes one value.
//!
//! Range check d_i in {0..15}: p(d) = prod_{k=0}^{15} (d - k) = 0, batched with powers of y and
//! checked at one random point gamma of the degree-16 polynomial
//!     F(X) = sum_i y^(i+1) prod_k (m_i + X (d_i - k)),
//! whose top coefficient is sum_i y^(i+1) p(d_i). The prover commits F's lower 16 coefficients
//! before gamma, reveals u_i = m_i + gamma d_i, and proves with a Chaum-Pedersen proof that the
//! committed coefficients evaluate to L = sum_i y^(i+1) prod_k (u_i - gamma k).
use k256::elliptic_curve::ops::{LinearCombination, Reduce};
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::elliptic_curve::{Field, PrimeField};
use k256::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint as P, Scalar, U256};
use switchmode_core::{gens, Gens};
use sha2::{Digest, Sha256, Sha512};
use k256::elliptic_curve::bigint::U512;

pub const K: usize = 16; // digits, base 16
const PT: usize = 33;
const SC: usize = 32;
pub const PROOF_BYTES: usize = (K - 1) * PT + PT + K * PT + PT + K * PT + K * SC + SC + 2 * SC;

fn reduce(h: &[u8]) -> Scalar { <Scalar as Reduce<U256>>::reduce_bytes(FieldBytes::from_slice(h)) }
/// Fiat-Shamir challenges come from SHA-512 (lambda = 512) reduced mod n, so the t^3 / 2^lambda
/// term of the Chiesa-Manohar-Spooner bound is negligible (t^3 / 2^512).
fn reduce512(h: &[u8]) -> Scalar { <Scalar as Reduce<U512>>::reduce(U512::from_be_slice(h)) }
pub fn ser(p: &P) -> [u8; 33] {
    if *p == P::IDENTITY { return [0u8; 33]; }
    p.to_affine().to_encoded_point(true).as_bytes().try_into().unwrap()
}
pub fn de(b: &[u8]) -> Option<P> {
    if b.iter().all(|x| *x == 0) { return Some(P::IDENTITY); }
    let e = EncodedPoint::from_bytes(b).ok()?;
    Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&e)).map(P::from)
}
fn de_s(b: &[u8]) -> Option<Scalar> { Option::from(Scalar::from_repr(*FieldBytes::from_slice(b))) }
fn hash_to_point(tag: &[u8], i: u32) -> P {
    for ctr in 0u32.. {
        let mut h = Sha256::new(); h.update(tag); h.update(i.to_le_bytes()); h.update(ctr.to_le_bytes());
        let mut b = vec![0x02]; b.extend(h.finalize());
        if let Some(p) = de(&b) { return p; }
    }
    unreachable!()
}

pub struct Rp2Gens { pub g: P, pub h: P, pub j: P, pub gi: Vec<P>, pub ki: Vec<P>, pub sixteen: Vec<Scalar>, pub inv16_15: Scalar,
    /// fixed-base tables for G_i, H, J (the verifier's recomputation of the masks)
    pub tgi: Vec<FixedTable>, pub th: FixedTable, pub tj: FixedTable }

/// Fixed-base multiplication: for each 4-bit window w and digit k in 1..15 the affine point
/// k * 16^w * B, so k*B costs at most 64 mixed additions and no doublings.
pub struct FixedTable { t: Vec<AffinePoint> }
impl FixedTable {
    pub fn new(b: &P) -> FixedTable {
        let mut pts = Vec::with_capacity(64 * 15);
        let mut base = *b;
        for _ in 0..64 {
            let mut acc = base;
            for _ in 0..15 { pts.push(acc); acc += base; }
            base = acc; // 16 * base
        }
        let mut t = vec![AffinePoint::IDENTITY; pts.len()];
        <P as k256::elliptic_curve::group::Curve>::batch_normalize(&pts, &mut t);
        FixedTable { t }
    }
    pub fn mul(&self, s: &Scalar) -> P {
        let bytes = s.to_bytes();
        let mut acc = P::IDENTITY;
        for w in 0..64 {
            let byte = bytes[31 - w / 2];
            let nib = if w % 2 == 0 { byte & 15 } else { byte >> 4 } as usize;
            if nib != 0 { acc += &self.t[w * 15 + nib - 1]; }
        }
        acc
    }
}
pub fn rp2_gens(gs: &Gens) -> Rp2Gens {
    let mut sixteen = vec![Scalar::ONE];
    for _ in 1..K { let l = *sixteen.last().unwrap(); sixteen.push(l * Scalar::from(16u64)); }
    let inv16_15 = Option::<Scalar>::from(sixteen[K - 1].invert()).unwrap();
    let mut gi: Vec<P> = (0..K as u32 - 1).map(|i| hash_to_point(b"opt2/rp2/G", i)).collect();
    let acc = gi.iter().zip(&sixteen).fold(P::IDENTITY, |a, (g, s)| a + *g * s);
    gi.push((gs.g - acc) * inv16_15);
    let ki = (0..K as u32).map(|i| hash_to_point(b"opt2/rp2/K", i)).collect();
    let tgi = gi.iter().map(FixedTable::new).collect();
    Rp2Gens { g: gs.g, h: gs.h, j: gs.j, tgi, th: FixedTable::new(&gs.h), tj: FixedTable::new(&gs.j), gi, ki, sixteen, inv16_15 }
}

#[derive(Clone)]
pub struct Proof { pub p: Vec<P>, pub s: P, pub m: Vec<P>, pub u: P, pub t: Vec<P>, pub us: Vec<Scalar>, pub z: Scalar, pub cp_c: Scalar, pub cp_s: Scalar }

pub fn proof_ser(pr: &Proof) -> Vec<u8> {
    let mut v = Vec::with_capacity(PROOF_BYTES);
    for x in &pr.p { v.extend(ser(x)); } v.extend(ser(&pr.s));
    for x in &pr.m { v.extend(ser(x)); } v.extend(ser(&pr.u));
    for x in &pr.t { v.extend(ser(x)); }
    for x in &pr.us { v.extend(x.to_bytes()); }
    for x in [&pr.z, &pr.cp_c, &pr.cp_s] { v.extend(x.to_bytes()); }
    v
}
pub fn proof_de(b: &[u8]) -> Option<Proof> {
    if b.len() != PROOF_BYTES { return None; }
    let mut o = 0usize;
    let pt = |o: &mut usize| -> Option<P> { let r = de(&b[*o..*o + PT]); *o += PT; r };
    let p = (0..K - 1).map(|_| pt(&mut o)).collect::<Option<Vec<_>>>()?;
    let s = pt(&mut o)?;
    let m = (0..K).map(|_| pt(&mut o)).collect::<Option<Vec<_>>>()?;
    let u = pt(&mut o)?;
    let t = (0..K).map(|_| pt(&mut o)).collect::<Option<Vec<_>>>()?;
    let mut sc = |o: &mut usize| -> Option<Scalar> { let r = de_s(&b[*o..*o + SC]); *o += SC; r };
    let us = (0..K).map(|_| sc(&mut o)).collect::<Option<Vec<_>>>()?;
    Some(Proof { p, s, m, u, t, us, z: sc(&mut o)?, cp_c: sc(&mut o)?, cp_s: sc(&mut o)? })
}

fn challenge_y(c: &P, d: &P, skh: &[u8; 32], p: &[P], s: &P, m: &[P]) -> Scalar {
    let mut h = Sha512::new(); h.update(b"opt2/rp2/y/v2"); h.update(ser(c)); h.update(ser(d)); h.update(skh);
    for x in p { h.update(ser(x)); } h.update(ser(s)); for x in m { h.update(ser(x)); }
    reduce512(&h.finalize())
}
fn challenge_g(y: &Scalar, u: &P, t: &[P]) -> Scalar {
    let mut h = Sha512::new(); h.update(b"opt2/rp2/gamma/v2"); h.update(y.to_bytes()); h.update(ser(u));
    for x in t { h.update(ser(x)); }
    reduce512(&h.finalize())
}
fn challenge_cp(g: &Scalar, x: &P, u: &P, a1: &P, a2: &P) -> Scalar {
    let mut h = Sha512::new(); h.update(b"opt2/rp2/cp/v2"); h.update(g.to_bytes());
    for p in [x, u, a1, a2] { h.update(ser(p)); }
    reduce512(&h.finalize())
}

/// prod_{k=0}^{15} (a + X (b - k)) as coefficients of X^0..X^16
fn digit_poly(a: Scalar, b: Scalar) -> Vec<Scalar> {
    let mut q = vec![Scalar::ONE];
    for k in 0..K as u64 {
        let lin_b = b - Scalar::from(k);
        let mut n = vec![Scalar::ZERO; q.len() + 1];
        for (i, c) in q.iter().enumerate() { n[i] += *c * a; n[i + 1] += *c * lin_b; }
        q = n;
    }
    q
}
fn eval_at(u: &[Scalar], y: &Scalar, g: &Scalar) -> Scalar {
    let mut yp = *y; let mut l = Scalar::ZERO;
    for ui in u {
        let mut prod = Scalar::ONE;
        for k in 0..K as u64 { prod *= *ui - *g * Scalar::from(k); }
        l += yp * prod; yp *= y;
    }
    l
}

/// Prover. `digits` are field elements so tests can try out-of-range ones; an honest prover
/// passes the base-16 digits of v.
pub fn prove_raw(rg: &Rp2Gens, r: &Scalar, value: &Scalar, digits: &[Scalar], skh: &[u8; 32], rng: &mut impl rand::RngCore) -> (P, P, Proof) {
    let c = rg.g * r + rg.h * value;
    let d = rg.j * r;
    let p: Vec<P> = (0..K - 1).map(|i| rg.gi[i] * r + rg.h * digits[i]).collect();
    let ms: Vec<Scalar> = (0..K).map(|_| Scalar::random(&mut *rng)).collect();
    let s = Scalar::random(&mut *rng);
    let s_pt = rg.j * s;
    let m: Vec<P> = (0..K).map(|i| rg.gi[i] * s + rg.h * ms[i]).collect();
    let y = challenge_y(&c, &d, skh, &p, &s_pt, &m);
    let mut f = vec![Scalar::ZERO; K + 1];
    let mut yp = y;
    for i in 0..K { for (j, co) in digit_poly(ms[i], digits[i]).iter().enumerate() { f[j] += yp * co; } yp *= y; }
    // an honest prover has f[16] = 0; a cheating one can only commit the lower 16 coefficients
    let tau = Scalar::random(&mut *rng);
    let u_pt = rg.j * tau;
    let t: Vec<P> = (0..K).map(|j| rg.ki[j] * tau + rg.h * f[j]).collect();
    let g = challenge_g(&y, &u_pt, &t);
    let us: Vec<Scalar> = (0..K).map(|i| ms[i] + g * digits[i]).collect();
    let z = s + g * r;
    let l = eval_at(&us, &y, &g);
    let mut gp = Scalar::ONE; let mut kstar = P::IDENTITY; let mut tstar = P::IDENTITY;
    for jdx in 0..K { kstar += rg.ki[jdx] * gp; tstar += t[jdx] * gp; gp *= g; }
    let x = tstar - rg.h * l;
    let k = Scalar::random(&mut *rng);
    let (a1, a2) = (kstar * k, rg.j * k);
    let cp_c = challenge_cp(&g, &x, &u_pt, &a1, &a2);
    let cp_s = k + cp_c * tau;
    (c, d, Proof { p, s: s_pt, m, u: u_pt, t, us, z, cp_c, cp_s })
}
pub fn prove(rg: &Rp2Gens, v: u64, r: &Scalar, skh: &[u8; 32], rng: &mut impl rand::RngCore) -> (P, P, Proof) {
    let digits: Vec<Scalar> = (0..K).map(|i| Scalar::from((v >> (4 * i)) & 15)).collect();
    prove_raw(rg, r, &Scalar::from(v), &digits, skh, rng)
}

pub fn verify(rg: &Rp2Gens, c: &P, d: &P, skh: &[u8; 32], pr: &Proof) -> bool {
    if pr.p.len() != K - 1 || pr.m.len() != K || pr.t.len() != K || pr.us.len() != K { return false; }
    // derived last digit commitment
    let acc = pr.p.iter().zip(&rg.sixteen).fold(P::IDENTITY, |a, (p, s)| a + *p * s);
    let mut p_all = pr.p.clone();
    p_all.push((*c - acc) * rg.inv16_15);
    let y = challenge_y(c, d, skh, &pr.p, &pr.s, &pr.m);
    let g = challenge_g(&y, &pr.u, &pr.t);
    // u_i = m_i + g d_i and z = s + g r, at the commitment level
    if pr.s + *d * g != rg.j * pr.z { return false; }
    for i in 0..K {
        if pr.m[i] + p_all[i] * g != P::lincomb(&rg.gi[i], &pr.z, &rg.h, &pr.us[i]) { return false; }
    }
    // committed coefficients evaluate to L at g
    let l = eval_at(&pr.us, &y, &g);
    let mut gp = Scalar::ONE; let mut kstar = P::IDENTITY; let mut tstar = P::IDENTITY;
    for jdx in 0..K { kstar += rg.ki[jdx] * gp; tstar += pr.t[jdx] * gp; gp *= g; }
    let x = tstar - rg.h * l;
    let a1 = kstar * pr.cp_s - x * pr.cp_c;
    let a2 = rg.j * pr.cp_s - pr.u * pr.cp_c;
    challenge_cp(&g, &x, &pr.u, &a1, &a2) == pr.cp_c
}


/// Batch verification. Per proof the Chaum-Pedersen check is done on its own (its commitment is
/// hashed), as one 33-point multi-scalar multiplication. All other relations of all proofs
/// (S + gD = zJ and M_i + gP_i = zG_i + u_iH) are checked together, each with its own 128-bit
/// random weight, in one multi-scalar multiplication whose fixed generators are shared.
pub fn verify_batch(rg: &Rp2Gens, items: &[(P, P, [u8; 32], &Proof)], weight: &mut dyn FnMut() -> Scalar) -> bool {
    let mut pts: Vec<P> = Vec::with_capacity(items.len() * 34);
    let mut scs: Vec<Scalar> = Vec::with_capacity(items.len() * 34);
    let (mut cj, mut ch) = (Scalar::ZERO, Scalar::ZERO);
    let mut cg = vec![Scalar::ZERO; K];
    let mut gpows = vec![Scalar::ONE; K];
    for (c, d, skh, pr) in items {
        if pr.p.len() != K - 1 || pr.m.len() != K || pr.t.len() != K || pr.us.len() != K { return false; }
        let y = challenge_y(c, d, skh, &pr.p, &pr.s, &pr.m);
        let g = challenge_g(&y, &pr.u, &pr.t);
        // Chaum-Pedersen: a1 = sum K_j g^j s - sum T_j g^j c + H L c, a2 = J s - U c
        for j in 1..K { gpows[j] = gpows[j - 1] * g; }
        let l = eval_at(&pr.us, &y, &g);
        let mut kp: Vec<P> = Vec::with_capacity(2 * K + 1);
        let mut ks: Vec<Scalar> = Vec::with_capacity(2 * K + 1);
        for j in 0..K { kp.push(rg.ki[j]); ks.push(gpows[j] * pr.cp_s); kp.push(pr.t[j]); ks.push(-(gpows[j] * pr.cp_c)); }
        kp.push(rg.h); ks.push(l * pr.cp_c);
        let a1 = switchmode_core::msm(&[], &[], &kp, &ks);
        let a2 = P::lincomb(&rg.j, &pr.cp_s, &pr.u, &(-pr.cp_c));
        let mut x = P::IDENTITY; for j in 0..K { x += pr.t[j] * gpows[j]; } x -= rg.h * l;
        if challenge_cp(&g, &x, &pr.u, &a1, &a2) != pr.cp_c { return false; }
        // linear relations
        let w0 = weight();
        pts.push(pr.s); scs.push(w0); pts.push(*d); scs.push(w0 * g); cj -= w0 * pr.z;
        let w15 = weight();
        let f = w15 * g * rg.inv16_15; // coefficient of C in the derived P_15, times g
        pts.push(*c); scs.push(f);
        for i in 0..K {
            let wi = if i == K - 1 { w15 } else { weight() };
            pts.push(pr.m[i]); scs.push(wi);
            if i < K - 1 { pts.push(pr.p[i]); scs.push(wi * g - f * rg.sixteen[i]); }
            cg[i] -= wi * pr.z; ch -= wi * pr.us[i];
        }
    }
    pts.push(rg.j); scs.push(cj); pts.push(rg.h); scs.push(ch);
    for i in 0..K { pts.push(rg.gi[i]); scs.push(cg[i]); }
    switchmode_core::msm(&[], &[], &pts, &scs) == P::IDENTITY
}

// ---------------------------------------------------------------------------------------------
// Commitment form ("CF"): the Chaum-Pedersen part sends its commitments a1, a2 and the response,
// instead of the challenge and the response; its challenge hashes the scalar L instead of the
// point X = sum g^j T_j - L H (X is fixed by T_j, already in the transcript of g, and by L).
// Then a verifier needs no per-proof point operation, and every relation of every proof goes
// into one multi-scalar multiplication. Proof size: +66 - 32 = 2,259 bytes.
// ---------------------------------------------------------------------------------------------
pub const PROOF_BYTES_CF: usize = PROOF_BYTES + 2 * PT - SC;
#[derive(Clone)]
pub struct ProofCf { pub base: Proof, pub a1: P, pub a2: P }
/// Hashes the whole last round message (u_i, z, a1, a2) and L, as in the CMS hash chain.
fn challenge_cf(g: &Scalar, l: &Scalar, u: &P, a1: &P, a2: &P, us: &[Scalar], z: &Scalar) -> Scalar {
    let mut h = Sha512::new(); h.update(b"opt2/rp2/cp-cf/v2"); h.update(g.to_bytes()); h.update(l.to_bytes());
    for p in [u, a1, a2] { h.update(ser(p)); }
    for x in us { h.update(x.to_bytes()); } h.update(z.to_bytes());
    reduce512(&h.finalize())
}
pub fn prove_cf_raw(rg: &Rp2Gens, r: &Scalar, value: &Scalar, digits: &[Scalar], skh: &[u8; 32], rng: &mut impl rand::RngCore) -> (P, P, ProofCf) {
    let c = rg.g * r + rg.h * value;
    let d = rg.j * r;
    let p: Vec<P> = (0..K - 1).map(|i| rg.gi[i] * r + rg.h * digits[i]).collect();
    let ms: Vec<Scalar> = (0..K).map(|_| Scalar::random(&mut *rng)).collect();
    let s = Scalar::random(&mut *rng);
    let s_pt = rg.j * s;
    let m: Vec<P> = (0..K).map(|i| rg.gi[i] * s + rg.h * ms[i]).collect();
    let y = challenge_y(&c, &d, skh, &p, &s_pt, &m);
    let mut f = vec![Scalar::ZERO; K + 1];
    let mut yp = y;
    for i in 0..K { for (j, co) in digit_poly(ms[i], digits[i]).iter().enumerate() { f[j] += yp * co; } yp *= y; }
    let tau = Scalar::random(&mut *rng);
    let u_pt = rg.j * tau;
    let t: Vec<P> = (0..K).map(|j| rg.ki[j] * tau + rg.h * f[j]).collect();
    let g = challenge_g(&y, &u_pt, &t);
    let us: Vec<Scalar> = (0..K).map(|i| ms[i] + g * digits[i]).collect();
    let z = s + g * r;
    let l = eval_at(&us, &y, &g);
    let mut gp = Scalar::ONE; let mut kstar = P::IDENTITY;
    for jdx in 0..K { kstar += rg.ki[jdx] * gp; gp *= g; }
    let k = Scalar::random(&mut *rng);
    let (a1, a2) = (kstar * k, rg.j * k);
    let cc = challenge_cf(&g, &l, &u_pt, &a1, &a2, &us, &z);
    let cp_s = k + cc * tau;
    (c, d, ProofCf { base: Proof { p, s: s_pt, m, u: u_pt, t, us, z, cp_c: Scalar::ZERO, cp_s }, a1, a2 })
}
pub fn prove_cf(rg: &Rp2Gens, v: u64, r: &Scalar, skh: &[u8; 32], rng: &mut impl rand::RngCore) -> (P, P, ProofCf) {
    let digits: Vec<Scalar> = (0..K).map(|i| Scalar::from((v >> (4 * i)) & 15)).collect();
    prove_cf_raw(rg, r, &Scalar::from(v), &digits, skh, rng)
}
pub fn proof_cf_ser(pr: &ProofCf) -> Vec<u8> {
    let b = &pr.base;
    let mut v = Vec::with_capacity(PROOF_BYTES_CF);
    for x in &b.p { v.extend(ser(x)); } v.extend(ser(&b.s));
    for x in &b.m { v.extend(ser(x)); } v.extend(ser(&b.u));
    for x in &b.t { v.extend(ser(x)); }
    v.extend(ser(&pr.a1)); v.extend(ser(&pr.a2));
    for x in &b.us { v.extend(x.to_bytes()); }
    v.extend(b.z.to_bytes()); v.extend(b.cp_s.to_bytes());
    v
}
/// Every relation of every proof, one multi-scalar multiplication. Per proof, with its own
/// random weights:  S + gD - zJ = 0;  M_i + gP_i - zG_i - u_iH = 0 (P_15 derived from C);
/// sum_j g^j s K_j - sum_j g^j c T_j + c L H - a1 = 0;  sJ - cU - a2 = 0.
pub fn verify_batch_cf(rg: &Rp2Gens, items: &[(P, P, [u8; 32], &ProofCf)], weight: &mut dyn FnMut() -> Scalar) -> bool {
    let mut pts: Vec<P> = Vec::with_capacity(items.len() * 54 + 3 * K);
    let mut scs: Vec<Scalar> = Vec::with_capacity(items.len() * 54 + 3 * K);
    let (mut cj, mut ch) = (Scalar::ZERO, Scalar::ZERO);
    let mut cg = vec![Scalar::ZERO; K];
    let mut ck = vec![Scalar::ZERO; K];
    let mut gpows = vec![Scalar::ONE; K];
    for (c, d, skh, prc) in items {
        let pr = &prc.base;
        if pr.p.len() != K - 1 || pr.m.len() != K || pr.t.len() != K || pr.us.len() != K { return false; }
        let y = challenge_y(c, d, skh, &pr.p, &pr.s, &pr.m);
        let g = challenge_g(&y, &pr.u, &pr.t);
        for j in 1..K { gpows[j] = gpows[j - 1] * g; }
        let l = eval_at(&pr.us, &y, &g);
        let cc = challenge_cf(&g, &l, &pr.u, &prc.a1, &prc.a2, &pr.us, &pr.z);
        let (wa, wb) = (weight(), weight());
        for j in 0..K { ck[j] += wa * gpows[j] * pr.cp_s; pts.push(pr.t[j]); scs.push(-(wa * gpows[j] * cc)); }
        ch += wa * cc * l;
        pts.push(prc.a1); scs.push(-wa);
        cj += wb * pr.cp_s; pts.push(pr.u); scs.push(-(wb * cc)); pts.push(prc.a2); scs.push(-wb);
        let w0 = weight();
        pts.push(pr.s); scs.push(w0); pts.push(*d); scs.push(w0 * g); cj -= w0 * pr.z;
        let w15 = weight();
        let f = w15 * g * rg.inv16_15;
        pts.push(*c); scs.push(f);
        for i in 0..K {
            let wi = if i == K - 1 { w15 } else { weight() };
            pts.push(pr.m[i]); scs.push(wi);
            if i < K - 1 { pts.push(pr.p[i]); scs.push(wi * g - f * rg.sixteen[i]); }
            cg[i] -= wi * pr.z; ch -= wi * pr.us[i];
        }
    }
    pts.push(rg.j); scs.push(cj); pts.push(rg.h); scs.push(ch);
    for i in 0..K { pts.push(rg.gi[i]); scs.push(cg[i]); pts.push(rg.ki[i]); scs.push(ck[i]); }
    switchmode_core::msm(&[], &[], &pts, &scs) == P::IDENTITY
}

// ---------------------------------------------------------------------------------------------
// v5, challenge form ("CS"): the masks S and M_i are not sent. The verifier recomputes them from
// the challenge gamma and the responses, S = zJ - gamma D and M_i = zG_i + u_iH - gamma P_i, hashes
// them into y, and checks that gamma = H(y, U, T). Accepting transcripts correspond one to one
// with those of the commitment form, as for Schnorr signatures in (e, s) form, so soundness is
// unchanged. The Chaum-Pedersen part stays in commitment form, so it still batches.
// Proof: P_0..14, U, T_0..15, a1, a2 (34 points) and u_0..15, z, sigma, gamma (19 scalars).
// ---------------------------------------------------------------------------------------------
pub const PROOF_BYTES_CS: usize = 34 * PT + 19 * SC;
#[derive(Clone)]
pub struct ProofCs { pub p: Vec<P>, pub u: P, pub t: Vec<P>, pub a1: P, pub a2: P, pub us: Vec<Scalar>, pub z: Scalar, pub sigma: Scalar, pub g: Scalar }

fn ser_many(pts: &[P]) -> Vec<[u8; 33]> {
    let mut aff = vec![AffinePoint::IDENTITY; pts.len()];
    <P as k256::elliptic_curve::group::Curve>::batch_normalize(pts, &mut aff);
    aff.iter().map(|a| if *a == AffinePoint::IDENTITY { [0u8; 33] } else { a.to_encoded_point(true).as_bytes().try_into().unwrap() }).collect()
}
fn y_cs(c: &P, d: &P, skh: &[u8; 32], p: &[P], s: &P, m: &[P]) -> Scalar {
    let mut all = vec![*c, *d]; all.extend_from_slice(p); all.push(*s); all.extend_from_slice(m);
    let b = ser_many(&all);
    let mut h = Sha512::new(); h.update(b"opt2/rp2c/y/v1");
    h.update(b[0]); h.update(b[1]); h.update(skh); for x in &b[2..] { h.update(x); }
    reduce512(&h.finalize())
}
fn g_cs(y: &Scalar, u: &P, t: &[P]) -> Scalar {
    let mut all = vec![*u]; all.extend_from_slice(t);
    let b = ser_many(&all);
    let mut h = Sha512::new(); h.update(b"opt2/rp2c/gamma/v1"); h.update(y.to_bytes()); for x in &b { h.update(x); }
    reduce512(&h.finalize())
}
fn c_cs(g: &Scalar, l: &Scalar, u: &P, a1: &P, a2: &P, us: &[Scalar], z: &Scalar) -> Scalar {
    let b = ser_many(&[*u, *a1, *a2]);
    let mut h = Sha512::new(); h.update(b"opt2/rp2c/cp/v1"); h.update(g.to_bytes()); h.update(l.to_bytes());
    for x in &b { h.update(x); } for x in us { h.update(x.to_bytes()); } h.update(z.to_bytes());
    reduce512(&h.finalize())
}
pub fn prove_cs_raw(rg: &Rp2Gens, r: &Scalar, value: &Scalar, digits: &[Scalar], skh: &[u8; 32], rng: &mut impl rand::RngCore) -> (P, P, ProofCs) {
    let c = rg.g * r + rg.h * value;
    let d = rg.j * r;
    let p: Vec<P> = (0..K - 1).map(|i| rg.gi[i] * r + rg.h * digits[i]).collect();
    let ms: Vec<Scalar> = (0..K).map(|_| Scalar::random(&mut *rng)).collect();
    let s = Scalar::random(&mut *rng);
    let s_pt = rg.j * s;
    let m: Vec<P> = (0..K).map(|i| rg.gi[i] * s + rg.h * ms[i]).collect();
    let y = y_cs(&c, &d, skh, &p, &s_pt, &m);
    let mut f = vec![Scalar::ZERO; K + 1];
    let mut yp = y;
    for i in 0..K { for (j, co) in digit_poly(ms[i], digits[i]).iter().enumerate() { f[j] += yp * co; } yp *= y; }
    let tau = Scalar::random(&mut *rng);
    let u_pt = rg.j * tau;
    let t: Vec<P> = (0..K).map(|j| rg.ki[j] * tau + rg.h * f[j]).collect();
    let g = g_cs(&y, &u_pt, &t);
    let us: Vec<Scalar> = (0..K).map(|i| ms[i] + g * digits[i]).collect();
    let z = s + g * r;
    let l = eval_at(&us, &y, &g);
    let mut gp = Scalar::ONE; let mut kstar = P::IDENTITY;
    for jdx in 0..K { kstar += rg.ki[jdx] * gp; gp *= g; }
    let k = Scalar::random(&mut *rng);
    let (a1, a2) = (kstar * k, rg.j * k);
    let cc = c_cs(&g, &l, &u_pt, &a1, &a2, &us, &z);
    (c, d, ProofCs { p, u: u_pt, t, a1, a2, us, z, sigma: k + cc * tau, g })
}
pub fn prove_cs(rg: &Rp2Gens, v: u64, r: &Scalar, skh: &[u8; 32], rng: &mut impl rand::RngCore) -> (P, P, ProofCs) {
    let digits: Vec<Scalar> = (0..K).map(|i| Scalar::from((v >> (4 * i)) & 15)).collect();
    prove_cs_raw(rg, r, &Scalar::from(v), &digits, skh, rng)
}
pub fn proof_cs_ser(pr: &ProofCs) -> Vec<u8> {
    let mut all = pr.p.clone(); all.push(pr.u); all.extend_from_slice(&pr.t); all.push(pr.a1); all.push(pr.a2);
    let mut v = Vec::with_capacity(PROOF_BYTES_CS);
    for b in ser_many(&all) { v.extend(b); }
    for x in &pr.us { v.extend(x.to_bytes()); }
    for x in [&pr.z, &pr.sigma, &pr.g] { v.extend(x.to_bytes()); }
    v
}
pub fn proof_cs_de(b: &[u8]) -> Option<ProofCs> {
    if b.len() != PROOF_BYTES_CS { return None; }
    let pts = (0..34).map(|i| de(&b[i * PT..(i + 1) * PT])).collect::<Option<Vec<_>>>()?;
    let o = 34 * PT;
    let sc = (0..19).map(|i| de_s(&b[o + i * SC..o + (i + 1) * SC])).collect::<Option<Vec<_>>>()?;
    Some(ProofCs { p: pts[..15].to_vec(), u: pts[15], t: pts[16..32].to_vec(), a1: pts[32], a2: pts[33], us: sc[..16].to_vec(), z: sc[16], sigma: sc[17], g: sc[18] })
}
/// Batch verification of challenge-form proofs. Per proof: recompute S and the 16 M_i, hash
/// them into y, check gamma; the Chaum-Pedersen relations of all proofs go into one MSM.
pub fn verify_batch_cs(rg: &Rp2Gens, items: &[(P, P, [u8; 32], &ProofCs)], weight: &mut dyn FnMut() -> Scalar) -> bool {
    let mut pts: Vec<P> = Vec::with_capacity(items.len() * 19 + 2 * K + 2);
    let mut scs: Vec<Scalar> = Vec::with_capacity(items.len() * 19 + 2 * K + 2);
    let (mut cj, mut ch) = (Scalar::ZERO, Scalar::ZERO);
    let mut ck = vec![Scalar::ZERO; K];
    let mut gpows = vec![Scalar::ONE; K];
    for (c, d, skh, pr) in items {
        if pr.p.len() != K - 1 || pr.t.len() != K || pr.us.len() != K { return false; }
        let g = pr.g;
        // derived P_15, by Horner: sum 16^i P_i
        let mut acc = P::IDENTITY;
        for x in pr.p.iter().rev() { acc = acc.double().double().double().double() + x; }
        let mut p_all = pr.p.clone(); p_all.push((*c - acc) * rg.inv16_15);
        let s_pt = rg.tj.mul(&pr.z) - *d * g;
        let m: Vec<P> = (0..K).map(|i| rg.tgi[i].mul(&pr.z) + rg.th.mul(&pr.us[i]) - p_all[i] * g).collect();
        let y = y_cs(c, d, skh, &pr.p, &s_pt, &m);
        if g_cs(&y, &pr.u, &pr.t) != g { return false; }
        for j in 1..K { gpows[j] = gpows[j - 1] * g; }
        let l = eval_at(&pr.us, &y, &g);
        let cc = c_cs(&g, &l, &pr.u, &pr.a1, &pr.a2, &pr.us, &pr.z);
        let (wa, wb) = (weight(), weight());
        for j in 0..K { ck[j] += wa * gpows[j] * pr.sigma; pts.push(pr.t[j]); scs.push(-(wa * gpows[j] * cc)); }
        ch += wa * cc * l;
        pts.push(pr.a1); scs.push(-wa);
        cj += wb * pr.sigma; pts.push(pr.u); scs.push(-(wb * cc)); pts.push(pr.a2); scs.push(-wb);
    }
    pts.push(rg.j); scs.push(cj); pts.push(rg.h); scs.push(ch);
    for j in 0..K { pts.push(rg.ki[j]); scs.push(ck[j]); }
    switchmode_core::msm(&[], &[], &pts, &scs) == P::IDENTITY
}
/// The same without fixed-base tables (for comparison).
pub fn verify_batch_cs_plain(rg: &Rp2Gens, items: &[(P, P, [u8; 32], &ProofCs)], weight: &mut dyn FnMut() -> Scalar) -> bool {
    let mut pts: Vec<P> = Vec::with_capacity(items.len() * 19 + 2 * K + 2);
    let mut scs: Vec<Scalar> = Vec::with_capacity(items.len() * 19 + 2 * K + 2);
    let (mut cj, mut ch) = (Scalar::ZERO, Scalar::ZERO);
    let mut ck = vec![Scalar::ZERO; K];
    let mut gpows = vec![Scalar::ONE; K];
    for (c, d, skh, pr) in items {
        if pr.p.len() != K - 1 || pr.t.len() != K || pr.us.len() != K { return false; }
        let g = pr.g;
        // derived P_15, by Horner: sum 16^i P_i
        let mut acc = P::IDENTITY;
        for x in pr.p.iter().rev() { acc = acc.double().double().double().double() + x; }
        let mut p_all = pr.p.clone(); p_all.push((*c - acc) * rg.inv16_15);
        let s_pt = P::lincomb(&rg.j, &pr.z, d, &(-g));
        let m: Vec<P> = (0..K).map(|i| P::lincomb(&rg.gi[i], &pr.z, &rg.h, &pr.us[i]) - p_all[i] * g).collect();
        let y = y_cs(c, d, skh, &pr.p, &s_pt, &m);
        if g_cs(&y, &pr.u, &pr.t) != g { return false; }
        for j in 1..K { gpows[j] = gpows[j - 1] * g; }
        let l = eval_at(&pr.us, &y, &g);
        let cc = c_cs(&g, &l, &pr.u, &pr.a1, &pr.a2, &pr.us, &pr.z);
        let (wa, wb) = (weight(), weight());
        for j in 0..K { ck[j] += wa * gpows[j] * pr.sigma; pts.push(pr.t[j]); scs.push(-(wa * gpows[j] * cc)); }
        ch += wa * cc * l;
        pts.push(pr.a1); scs.push(-wa);
        cj += wb * pr.sigma; pts.push(pr.u); scs.push(-(wb * cc)); pts.push(pr.a2); scs.push(-wb);
    }
    pts.push(rg.j); scs.push(cj); pts.push(rg.h); scs.push(ch);
    for j in 0..K { pts.push(rg.ki[j]); scs.push(ck[j]); }
    switchmode_core::msm(&[], &[], &pts, &scs) == P::IDENTITY
}
