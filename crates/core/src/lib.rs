//! "Switch-mode Grin" prototype (option 2), version 2.
//!
//! Commitment to v with blinding r:  C = r*G + v*H  (exactly Grin's Pedersen commitment)
//!                                   D = r*J        (J = Grin's switch-commitment generator)
//! D fixes r and then C fixes v, so the pair is perfectly binding; it is hiding under DDH.
//! Both halves add up, so Mimblewimble balance and cut-through work as in Grin.
//!
//! Range proof: v = sum 4^i d_i over 32 base-4 digits. Each digit commitment (C_i, D_i) carries a
//! 4-way OR of Chaum-Pedersen proofs that (C_i - kH, D_i) = (r_i G, r_i J) for some k in 0..4
//! (Cramer-Damgard-Schoenmakers). All 32 ORs share ONE Fiat-Shamir challenge e (AND of ORs):
//! per digit sum_k c_ik = e, so c_i3 is implied and not sent. The last digit commitment is
//! derived from C by the verifier. With perfectly binding commitments the proof is
//! statistically sound apart from the hash.
//!
//! Kernel: excess (xG, xJ) and a Chaum-Pedersen proof that both halves share x (commits to 0),
//! bound to the fee. Generators G, H, J are Grin's (checked in `grin_generators_check`).
//! Not reviewed by a cryptographer.
use k256::elliptic_curve::group::Curve as _;
use k256::elliptic_curve::ops::{LinearCombination, Reduce};
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::elliptic_curve::PrimeField;
use k256::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar, U256};
use sha2::{Digest, Sha256};

pub const DIGITS: usize = 32; // base 4 -> 64 bits
pub const POINT: usize = 33;
pub const SCALAR: usize = 32;
/// per digit: c0, c1, c2 (c3 = e - c0 - c1 - c2) and s0..s3
pub const OR_PROOF: usize = 7 * SCALAR;
/// (C, D) + 31 digit commitments + shared challenge e + 32 OR proofs + hash of the post-quantum spend key
pub const OUTPUT_BYTES: usize = 2 * POINT + (DIGITS - 1) * 2 * POINT + SCALAR + DIGITS * OR_PROOF + 32;
/// features, fee, excess (two points), (c, s)
pub const KERNEL_BYTES: usize = 1 + 8 + 2 * POINT + 2 * SCALAR;
/// T points a verifier recomputes for one output (8 per digit); used as hints for batch verification.
/// Hints are sent uncompressed (x || y, 64 bytes; all zeros = identity) so that the verifier needs
/// no square roots; they are hashed in compressed form like everything else.
pub const HINT_POINTS: usize = DIGITS * 8;
pub const HINT_POINT: usize = 64;
pub const HINT_BYTES: usize = HINT_POINTS * HINT_POINT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Com { pub c: ProjectivePoint, pub d: ProjectivePoint }
impl Com {
    pub const ZERO: Com = Com { c: ProjectivePoint::IDENTITY, d: ProjectivePoint::IDENTITY };
    pub fn add(&self, o: &Com) -> Com { Com { c: self.c + o.c, d: self.d + o.d } }
    pub fn sub(&self, o: &Com) -> Com { Com { c: self.c - o.c, d: self.d - o.d } }
    pub fn mul(&self, k: &Scalar) -> Com { Com { c: self.c * k, d: self.d * k } }
    pub fn dbl(&self) -> Com { Com { c: self.c.double(), d: self.d.double() } }
}

pub struct Gens { pub g: ProjectivePoint, pub h: ProjectivePoint, pub j: ProjectivePoint, /// k*H for k in 0..4
    pub hk: [ProjectivePoint; 4] }

/// Grin's value generator H (grin_secp256k1zkp constants::GENERATOR_H): x || y, big-endian.
pub const GRIN_H: [u8; 64] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
    0x31, 0xd3, 0xc6, 0x86, 0x39, 0x73, 0x92, 0x6e, 0x04, 0x9e, 0x63, 0x7c, 0xb1, 0xb5, 0xf4, 0x0a,
    0x36, 0xda, 0xc2, 0x8a, 0xf1, 0x76, 0x69, 0x68, 0xc3, 0x0c, 0x23, 0x13, 0xf3, 0xa3, 0x89, 0x04];
/// Grin's switch generator J (constants::GENERATOR_PUB_J_RAW): x and y each in REVERSED byte order.
pub const GRIN_J_RAW: [u8; 64] = [
    0x5f, 0x15, 0x21, 0x36, 0x93, 0x93, 0x01, 0x2a, 0x8d, 0x8b, 0x39, 0x7e, 0x9b, 0xf4, 0x54, 0x29,
    0x2f, 0x5a, 0x1b, 0x3d, 0x38, 0x85, 0x16, 0xc2, 0xf3, 0x03, 0xfc, 0x95, 0x67, 0xf5, 0x60, 0xb8,
    0x3a, 0xc4, 0xc5, 0xa6, 0xdc, 0xa2, 0x01, 0x59, 0xfc, 0x56, 0xcf, 0x74, 0x9a, 0xa6, 0xa5, 0x65,
    0x31, 0x6a, 0xa5, 0x03, 0x74, 0x42, 0x3f, 0x42, 0x53, 0x8f, 0xaa, 0x2c, 0xd3, 0x09, 0x3f, 0xa4];

fn uncompressed(xy: &[u8; 64]) -> ProjectivePoint {
    let mut enc = [0u8; 65];
    enc[0] = 4;
    enc[1..].copy_from_slice(xy);
    let ep = EncodedPoint::from_bytes(enc).expect("encoding");
    let p: Option<AffinePoint> = AffinePoint::from_encoded_point(&ep).into();
    ProjectivePoint::from(p.expect("generator must be on the curve"))
}
fn grin_j_xy() -> [u8; 64] {
    let mut xy = [0u8; 64];
    for i in 0..32 { xy[i] = GRIN_J_RAW[31 - i]; xy[32 + i] = GRIN_J_RAW[63 - i]; }
    xy
}

pub fn gens() -> Gens {
    let h = uncompressed(&GRIN_H);
    let j = uncompressed(&grin_j_xy());
    Gens { g: ProjectivePoint::GENERATOR, h, j, hk: [ProjectivePoint::IDENTITY, h, h.double(), h.double() + h] }
}

/// H.x = SHA256(G uncompressed), J.x = SHA256(SHA256(G uncompressed)), both on the curve.
pub fn grin_generators_check() -> bool {
    let g = ProjectivePoint::GENERATOR.to_affine().to_encoded_point(false);
    let h1: [u8; 32] = Sha256::digest(g.as_bytes()).into();
    let h2: [u8; 32] = Sha256::digest(h1).into();
    let j = grin_j_xy();
    let gs = gens();
    h1[..] == GRIN_H[..32] && h2[..] == j[..32] && gs.h != gs.j && gs.h != ProjectivePoint::IDENTITY && gs.j != ProjectivePoint::IDENTITY
}

pub fn ser_point(p: &ProjectivePoint, out: &mut Vec<u8>) {
    if *p == ProjectivePoint::IDENTITY { out.extend_from_slice(&[0u8; 33]); return; }
    out.extend_from_slice(p.to_affine().to_encoded_point(true).as_bytes());
}
fn ser_affine(p: &AffinePoint, out: &mut [u8]) {
    if *p == AffinePoint::IDENTITY { out.copy_from_slice(&[0u8; 33]); return; }
    out.copy_from_slice(p.to_encoded_point(true).as_bytes());
}
pub fn de_affine(b: &[u8]) -> Option<AffinePoint> {
    if b.len() != 33 { return None; }
    if b.iter().all(|x| *x == 0) { return Some(AffinePoint::IDENTITY); }
    let ep = EncodedPoint::from_bytes(b).ok()?;
    AffinePoint::from_encoded_point(&ep).into()
}
pub fn de_point(b: &[u8]) -> Option<ProjectivePoint> { de_affine(b).map(ProjectivePoint::from) }
/// Uncompressed hint point: x || y (64 bytes), checked to be on the curve; all zeros = identity.
pub fn de_hint(b: &[u8]) -> Option<AffinePoint> {
    if b.len() != 64 { return None; }
    if b.iter().all(|x| *x == 0) { return Some(AffinePoint::IDENTITY); }
    let mut enc = [0u8; 65]; enc[0] = 4; enc[1..].copy_from_slice(b);
    let ep = EncodedPoint::from_bytes(enc).ok()?;
    AffinePoint::from_encoded_point(&ep).into()
}
pub fn ser_scalar(s: &Scalar, out: &mut Vec<u8>) { out.extend_from_slice(&s.to_bytes()); }
pub fn de_scalar(b: &[u8]) -> Option<Scalar> {
    if b.len() != 32 { return None; }
    Scalar::from_repr(*FieldBytes::from_slice(b)).into()
}
fn pt(p: &ProjectivePoint) -> Vec<u8> { let mut v = Vec::with_capacity(33); ser_point(p, &mut v); v }
fn reduce(h: &[u8]) -> Scalar { <Scalar as Reduce<U256>>::reduce_bytes(FieldBytes::from_slice(h)) }

pub fn commit(gs: &Gens, v: u64, r: &Scalar) -> Com { Com { c: gs.g * r + gs.h * Scalar::from(v), d: gs.j * r } }

/// Randomness source for the prover only; the verifier needs none.
pub trait Rng { fn scalar(&mut self) -> Scalar; }

// ---------- outputs ----------
#[derive(Clone, Debug)]
pub struct Output {
    pub com: Com,
    /// digit commitments 0..31 (the 32nd is derived)
    pub digits: Vec<Com>,
    pub e: Scalar,
    /// per digit: c0, c1, c2
    pub c: Vec<[Scalar; 3]>,
    /// per digit: s0..s3
    pub s: Vec<[Scalar; 4]>,
    pub spend_key_hash: [u8; 32],
}

fn four_pow(i: usize) -> Scalar { let mut x = Scalar::ONE; for _ in 0..i { x = x * Scalar::from(4u64); } x }
fn inv_four_pow_last() -> Scalar { Option::from(four_pow(DIGITS - 1).invert()).unwrap() }

/// The verifier's view of all 32 digit commitments: 31 sent, the last one (C - sum 4^i C_i) / 4^31.
fn digit_coms(com: &Com, sent: &[Com]) -> Vec<Com> {
    // Horner: sum 4^i C_i = (((C_30)*4 + C_29)*4 + ...) + C_0
    let mut acc = Com::ZERO;
    for d in sent.iter().rev() { acc = acc.dbl().dbl().add(d); }
    let mut all = sent.to_vec();
    all.push(com.sub(&acc).mul(&inv_four_pow_last()));
    all
}

/// Fiat-Shamir challenge, fixed byte layout (a C verifier reproduces it):
/// SHA256("opt2/range/v2" || C || D || skh || for i<31: C_i || D_i || for i<32: T1_i0..3 || T2_i0..3) mod n
fn range_challenge(com: &Com, skh: &[u8; 32], sent: &[Com], t_bytes: &[u8]) -> Scalar {
    let mut hs = Sha256::new();
    hs.update(b"opt2/range/v2");
    hs.update(pt(&com.c)); hs.update(pt(&com.d)); hs.update(skh);
    for d in sent { hs.update(pt(&d.c)); hs.update(pt(&d.d)); }
    hs.update(t_bytes);
    reduce(&hs.finalize())
}

fn t_bytes_of(ts: &[ProjectivePoint]) -> Vec<u8> {
    let mut aff = vec![AffinePoint::IDENTITY; ts.len()];
    ProjectivePoint::batch_normalize(ts, &mut aff);
    let mut out = vec![0u8; ts.len() * POINT];
    for (i, a) in aff.iter().enumerate() { ser_affine(a, &mut out[i * POINT..(i + 1) * POINT]); }
    out
}

pub fn output_create<R: Rng>(gs: &Gens, v: u64, r: &Scalar, spend_key_hash: [u8; 32], rng: &mut R) -> Output {
    let com = commit(gs, v, r);
    let mut rs = Vec::with_capacity(DIGITS);
    let mut acc = Scalar::ZERO;
    for i in 0..DIGITS - 1 { let ri = rng.scalar(); acc += ri * four_pow(i); rs.push(ri); }
    rs.push((*r - acc) * inv_four_pow_last());
    let ds: Vec<usize> = (0..DIGITS).map(|i| ((v >> (2 * i)) & 3) as usize).collect();
    let sent: Vec<Com> = (0..DIGITS - 1).map(|i| commit(gs, ds[i] as u64, &rs[i])).collect();
    let all = digit_coms(&com, &sent);
    // first moves: the real branch gets (wG, wJ), the other three are simulated
    let mut cs = vec![[Scalar::ZERO; 4]; DIGITS];
    let mut ss = vec![[Scalar::ZERO; 4]; DIGITS];
    let mut ws = vec![Scalar::ZERO; DIGITS];
    let mut ts = vec![ProjectivePoint::IDENTITY; HINT_POINTS];
    for i in 0..DIGITS {
        for k in 0..4 {
            let (t1, t2) = if k == ds[i] {
                ws[i] = rng.scalar();
                (gs.g * ws[i], gs.j * ws[i])
            } else {
                cs[i][k] = rng.scalar();
                ss[i][k] = rng.scalar();
                let p = all[i].c - gs.hk[k];
                (gs.g * ss[i][k] - p * cs[i][k], gs.j * ss[i][k] - all[i].d * cs[i][k])
            };
            ts[i * 8 + k] = t1;
            ts[i * 8 + 4 + k] = t2;
        }
    }
    let e = range_challenge(&com, &spend_key_hash, &sent, &t_bytes_of(&ts));
    for i in 0..DIGITS {
        let d = ds[i];
        let others = (0..4).filter(|k| *k != d).fold(Scalar::ZERO, |a, k| a + cs[i][k]);
        cs[i][d] = e - others;
        ss[i][d] = ws[i] + cs[i][d] * rs[i];
    }
    Output {
        com, digits: sent, e,
        c: cs.iter().map(|c| [c[0], c[1], c[2]]).collect(),
        s: ss,
        spend_key_hash,
    }
}

fn c3(o: &Output, i: usize) -> Scalar { o.e - o.c[i][0] - o.c[i][1] - o.c[i][2] }

/// The 256 T points the verifier recomputes (T1_i0..3, T2_i0..3 per digit).
pub fn output_tpoints(gs: &Gens, o: &Output) -> Vec<ProjectivePoint> {
    let all = digit_coms(&o.com, &o.digits);
    let mut ts = vec![ProjectivePoint::IDENTITY; HINT_POINTS];
    for i in 0..DIGITS {
        for k in 0..4 {
            let ck = if k < 3 { o.c[i][k] } else { c3(o, i) };
            let nc = -ck;
            let p = all[i].c - gs.hk[k];
            ts[i * 8 + k] = ProjectivePoint::lincomb(&gs.g, &o.s[i][k], &p, &nc);
            ts[i * 8 + 4 + k] = ProjectivePoint::lincomb(&gs.j, &o.s[i][k], &all[i].d, &nc);
        }
    }
    ts
}

/// Plain verification: recompute all T points and the challenge.
pub fn output_verify(gs: &Gens, o: &Output) -> bool {
    if o.digits.len() != DIGITS - 1 || o.c.len() != DIGITS || o.s.len() != DIGITS { return false; }
    let ts = output_tpoints(gs, o);
    range_challenge(&o.com, &o.spend_key_hash, &o.digits, &t_bytes_of(&ts)) == o.e
}

/// Hints for batch verification: the T points, uncompressed (anyone may supply them; they are checked).
pub fn output_hints(gs: &Gens, o: &Output) -> Vec<u8> {
    let ts = output_tpoints(gs, o);
    let mut aff = vec![AffinePoint::IDENTITY; ts.len()];
    ProjectivePoint::batch_normalize(&ts, &mut aff);
    let mut out = vec![0u8; HINT_BYTES];
    for (i, a) in aff.iter().enumerate() {
        if *a != AffinePoint::IDENTITY { out[i * 64..(i + 1) * 64].copy_from_slice(&a.to_encoded_point(false).as_bytes()[1..]); }
    }
    out
}

// ---------- multi-scalar multiplication (Pippenger, bucket method) ----------
fn window_bits(n: usize) -> usize {
    if n < 32 { 3 } else { ((usize::BITS - n.leading_zeros()) as usize * 69 / 100 + 2).min(16) }
}
fn digit_at(bytes: &[u8; 32], bit: usize, w: usize) -> usize {
    // bytes are big-endian; bit 0 is the least significant
    let mut v = 0usize;
    for b in 0..w {
        let pos = bit + b;
        if pos >= 256 { break; }
        let byte = bytes[31 - pos / 8];
        v |= (((byte >> (pos % 8)) & 1) as usize) << b;
    }
    v
}
/// sum sc_a[i]*pa[i] + sum sc_p[i]*pp[i]
pub fn msm(pa: &[AffinePoint], sc_a: &[Scalar], pp: &[ProjectivePoint], sc_p: &[Scalar]) -> ProjectivePoint {
    let n = pa.len() + pp.len();
    let w = window_bits(n);
    let ba: Vec<[u8; 32]> = sc_a.iter().map(|s| s.to_bytes().into()).collect();
    let bp: Vec<[u8; 32]> = sc_p.iter().map(|s| s.to_bytes().into()).collect();
    let windows = 256usize.div_ceil(w);
    let mut acc = ProjectivePoint::IDENTITY;
    let mut buckets = vec![ProjectivePoint::IDENTITY; (1 << w) - 1];
    for win in (0..windows).rev() {
        for _ in 0..w { acc = acc.double(); }
        for b in buckets.iter_mut() { *b = ProjectivePoint::IDENTITY; }
        let bit = win * w;
        for (p, s) in pa.iter().zip(&ba) { let d = digit_at(s, bit, w); if d != 0 { buckets[d - 1] += p; } }
        for (p, s) in pp.iter().zip(&bp) { let d = digit_at(s, bit, w); if d != 0 { buckets[d - 1] += *p; } }
        let mut running = ProjectivePoint::IDENTITY;
        let mut sum = ProjectivePoint::IDENTITY;
        for b in buckets.iter().rev() { running += *b; sum += running; }
        acc += sum;
    }
    acc
}

/// Batch verification of many outputs with their T-point hints. Each output's challenge is checked
/// by hashing its hints; all linear relations of all outputs are checked together by one
/// multi-scalar multiplication with weights from `weight` (128-bit random natively; 256-bit and
/// hash-derived when the hints come from an untrusted host, as in the zkVM).
pub fn batch_verify(gs: &Gens, items: &[(&Output, &[u8])], weight: &mut dyn FnMut() -> Scalar) -> bool {
    let inv = inv_four_pow_last();
    let mut pa: Vec<AffinePoint> = Vec::with_capacity(items.len() * HINT_POINTS);
    let mut sa: Vec<Scalar> = Vec::with_capacity(items.len() * HINT_POINTS);
    let mut pp: Vec<ProjectivePoint> = Vec::with_capacity(items.len() * 2 * DIGITS + 3);
    let mut sp: Vec<Scalar> = Vec::with_capacity(items.len() * 2 * DIGITS + 3);
    let (mut cg, mut cj, mut ch) = (Scalar::ZERO, Scalar::ZERO, Scalar::ZERO);
    for (o, hints) in items {
        if o.digits.len() != DIGITS - 1 || o.c.len() != DIGITS || o.s.len() != DIGITS || hints.len() != HINT_BYTES { return false; }
        let mut tp = Vec::with_capacity(HINT_POINTS);
        let mut tb = vec![0u8; HINT_POINTS * POINT];
        for t in 0..HINT_POINTS {
            let p = match de_hint(&hints[t * 64..(t + 1) * 64]) { Some(p) => p, None => return false };
            ser_affine(&p, &mut tb[t * POINT..(t + 1) * POINT]);
            tp.push(p);
        }
        if range_challenge(&o.com, &o.spend_key_hash, &o.digits, &tb) != o.e { return false; }
        // coefficients on C_i and D_i for the 32 digits
        let mut kc = [Scalar::ZERO; DIGITS];
        let mut kd = [Scalar::ZERO; DIGITS];
        for i in 0..DIGITS {
            for k in 0..4 {
                let ck = if k < 3 { o.c[i][k] } else { c3(o, i) };
                let s = o.s[i][k];
                let (r1, r2) = (weight(), weight());
                // r1*(s G - c (C_i - kH) - T1) + r2*(s J - c D_i - T2) = 0
                cg += r1 * s;
                cj += r2 * s;
                ch += r1 * ck * Scalar::from(k as u64);
                kc[i] -= r1 * ck;
                kd[i] -= r2 * ck;
                pa.push(tp[i * 8 + k]); sa.push(-r1);
                pa.push(tp[i * 8 + 4 + k]); sa.push(-r2);
            }
        }
        // the last digit is inv*(C - sum_{i<31} 4^i C_i): fold its coefficient into C and C_i
        let (lc, ld) = (kc[DIGITS - 1] * inv, kd[DIGITS - 1] * inv);
        pp.push(o.com.c); sp.push(lc);
        pp.push(o.com.d); sp.push(ld);
        let mut f = Scalar::ONE;
        for i in 0..DIGITS - 1 {
            pp.push(o.digits[i].c); sp.push(kc[i] - lc * f);
            pp.push(o.digits[i].d); sp.push(kd[i] - ld * f);
            f = f * Scalar::from(4u64);
        }
    }
    pp.push(gs.g); sp.push(cg);
    pp.push(gs.j); sp.push(cj);
    pp.push(gs.h); sp.push(ch);
    msm(&pa, &sa, &pp, &sp) == ProjectivePoint::IDENTITY
}

/// 128-bit weights from any 16 random bytes.
pub fn weight128(b: [u8; 16]) -> Scalar { let mut f = [0u8; 32]; f[16..].copy_from_slice(&b); Option::from(Scalar::from_repr(f.into())).unwrap() }

/// Hash-derived 256-bit weights: seed = SHA256 of everything being verified (outputs and hints).
pub struct HashWeights { seed: [u8; 32], ctr: u64 }
impl HashWeights {
    pub fn new(seed: [u8; 32]) -> Self { HashWeights { seed, ctr: 0 } }
    pub fn next(&mut self) -> Scalar {
        let mut hs = Sha256::new();
        hs.update(b"opt2/batch-weight/v2"); hs.update(self.seed); hs.update(self.ctr.to_le_bytes());
        self.ctr += 1;
        reduce(&hs.finalize())
    }
}

pub fn output_ser(o: &Output) -> Vec<u8> {
    let mut v = Vec::with_capacity(OUTPUT_BYTES);
    ser_point(&o.com.c, &mut v); ser_point(&o.com.d, &mut v);
    for d in &o.digits { ser_point(&d.c, &mut v); ser_point(&d.d, &mut v); }
    ser_scalar(&o.e, &mut v);
    for i in 0..DIGITS {
        for c in &o.c[i] { ser_scalar(c, &mut v); }
        for s in &o.s[i] { ser_scalar(s, &mut v); }
    }
    v.extend_from_slice(&o.spend_key_hash);
    v
}

pub fn output_de(b: &[u8]) -> Option<Output> {
    if b.len() != OUTPUT_BYTES { return None; }
    let mut o = 0usize;
    let point = |o: &mut usize| { let p = de_point(&b[*o..*o + POINT]); *o += POINT; p };
    let com = Com { c: point(&mut o)?, d: point(&mut o)? };
    let mut digits = Vec::with_capacity(DIGITS - 1);
    for _ in 0..DIGITS - 1 { digits.push(Com { c: point(&mut o)?, d: point(&mut o)? }); }
    let e = de_scalar(&b[o..o + 32])?; o += 32;
    let mut c = Vec::with_capacity(DIGITS);
    let mut s = Vec::with_capacity(DIGITS);
    for _ in 0..DIGITS {
        let mut ci = [Scalar::ZERO; 3]; let mut si = [Scalar::ZERO; 4];
        for k in 0..3 { ci[k] = de_scalar(&b[o..o + 32])?; o += 32; }
        for k in 0..4 { si[k] = de_scalar(&b[o..o + 32])?; o += 32; }
        c.push(ci); s.push(si);
    }
    let mut skh = [0u8; 32]; skh.copy_from_slice(&b[o..o + 32]);
    Some(Output { com, digits, e, c, s, spend_key_hash: skh })
}

// ---------- kernel ----------
#[derive(Clone, Debug)]
pub struct Kernel { pub fee: u64, pub excess: Com, pub c: Scalar, pub s: Scalar }

/// SHA256("opt2/kernel/v2" || features=0 || fee LE || E_c || E_d || R_c || R_d) mod n
fn kernel_challenge(fee: u64, ex: &Com, rc: &ProjectivePoint, rd: &ProjectivePoint) -> Scalar {
    let mut hs = Sha256::new();
    hs.update(b"opt2/kernel/v2"); hs.update([0u8]); hs.update(fee.to_le_bytes());
    hs.update(pt(&ex.c)); hs.update(pt(&ex.d)); hs.update(pt(rc)); hs.update(pt(rd));
    reduce(&hs.finalize())
}

pub fn kernel_create<R: Rng>(gs: &Gens, fee: u64, x: &Scalar, rng: &mut R) -> Kernel {
    let excess = Com { c: gs.g * x, d: gs.j * x };
    let w = rng.scalar();
    let c = kernel_challenge(fee, &excess, &(gs.g * w), &(gs.j * w));
    Kernel { fee, excess, c, s: w + c * x }
}

pub fn kernel_verify(gs: &Gens, k: &Kernel) -> bool {
    let nc = -k.c;
    let rc = ProjectivePoint::lincomb(&gs.g, &k.s, &k.excess.c, &nc);
    let rd = ProjectivePoint::lincomb(&gs.j, &k.s, &k.excess.d, &nc);
    kernel_challenge(k.fee, &k.excess, &rc, &rd) == k.c
}

pub fn kernel_ser(k: &Kernel) -> Vec<u8> {
    let mut v = Vec::with_capacity(KERNEL_BYTES);
    v.push(0); v.extend(k.fee.to_le_bytes());
    ser_point(&k.excess.c, &mut v); ser_point(&k.excess.d, &mut v); ser_scalar(&k.c, &mut v); ser_scalar(&k.s, &mut v);
    v
}
pub fn kernel_de(b: &[u8]) -> Option<Kernel> {
    if b.len() != KERNEL_BYTES || b[0] != 0 { return None; }
    let fee = u64::from_le_bytes(b[1..9].try_into().ok()?);
    Some(Kernel { fee, excess: Com { c: de_point(&b[9..42])?, d: de_point(&b[42..75])? }, c: de_scalar(&b[75..107])?, s: de_scalar(&b[107..139])? })
}

/// Mimblewimble balance, per half:
///   sum(out.C) - sum(in.C) + fee*H == sum(excess.C) + offset*G
///   sum(out.D) - sum(in.D)         == sum(excess.D) + offset*J
pub fn balance_ok(gs: &Gens, inputs: &[Com], outputs: &[Com], kernels: &[Kernel], offset: &Scalar) -> bool {
    let fee = kernels.iter().fold(Scalar::ZERO, |a, k| a + Scalar::from(k.fee)); // as scalars: no u64 wrap
    let lhs = outputs.iter().fold(Com::ZERO, |a, c| a.add(c)).sub(&inputs.iter().fold(Com::ZERO, |a, c| a.add(c)))
        .add(&Com { c: gs.h * fee, d: ProjectivePoint::IDENTITY });
    let rhs = kernels.iter().fold(Com::ZERO, |a, k| a.add(&k.excess)).add(&Com { c: gs.g * offset, d: gs.j * offset });
    lhs == rhs
}

// =====================================================================================
// v3 additions: kernel features, coinbase, output features, wallet recovery note.
// The range proof (`Output`) and the plain kernel challenge are unchanged, so every
// earlier measurement still applies.
// =====================================================================================

/// Grin's kernel features. The challenge hashes `features byte || fields`, so a Plain kernel
/// gives exactly the v2 challenge (tag 0 || fee LE).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum KFeat {
    Plain { fee: u64 },
    Coinbase,
    HeightLocked { fee: u64, lock_height: u64 },
    NoRecentDuplicate { fee: u64, relative_height: u16 },
}
/// Grin's NRD limit: one week of blocks.
pub const NRD_MAX_RELATIVE: u16 = 7 * 1440;
impl KFeat {
    pub fn fee(&self) -> u64 {
        match *self { KFeat::Plain { fee } | KFeat::HeightLocked { fee, .. } | KFeat::NoRecentDuplicate { fee, .. } => fee, KFeat::Coinbase => 0 }
    }
    pub fn bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(17);
        match *self {
            KFeat::Plain { fee } => { v.push(0); v.extend(fee.to_le_bytes()); }
            KFeat::Coinbase => v.push(1),
            KFeat::HeightLocked { fee, lock_height } => { v.push(2); v.extend(fee.to_le_bytes()); v.extend(lock_height.to_le_bytes()); }
            KFeat::NoRecentDuplicate { fee, relative_height } => { v.push(3); v.extend(fee.to_le_bytes()); v.extend(relative_height.to_le_bytes()); }
        }
        v
    }
    fn parse(b: &[u8]) -> Option<(KFeat, usize)> {
        let u64at = |o: usize| b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap()));
        match *b.first()? {
            0 => Some((KFeat::Plain { fee: u64at(1)? }, 9)),
            1 => Some((KFeat::Coinbase, 1)),
            2 => Some((KFeat::HeightLocked { fee: u64at(1)?, lock_height: u64at(9)? }, 17)),
            3 => Some((KFeat::NoRecentDuplicate { fee: u64at(1)?, relative_height: u16::from_le_bytes(b.get(9..11)?.try_into().ok()?) }, 11)),
            _ => None,
        }
    }
    /// Context-free rules (Grin): NRD relative height in 1..=one week.
    pub fn well_formed(&self) -> bool {
        match *self { KFeat::NoRecentDuplicate { relative_height, .. } => relative_height >= 1 && relative_height <= NRD_MAX_RELATIVE, _ => true }
    }
}

#[derive(Clone, Debug)]
pub struct Kernel3 { pub feat: KFeat, pub excess: Com, pub c: Scalar, pub s: Scalar }

fn kernel3_challenge(feat: &KFeat, ex: &Com, rc: &ProjectivePoint, rd: &ProjectivePoint) -> Scalar {
    let mut hs = Sha256::new();
    hs.update(b"opt2/kernel/v2"); hs.update(feat.bytes());
    hs.update(pt(&ex.c)); hs.update(pt(&ex.d)); hs.update(pt(rc)); hs.update(pt(rd));
    reduce(&hs.finalize())
}
pub fn kernel3_create<R: Rng>(gs: &Gens, feat: KFeat, x: &Scalar, rng: &mut R) -> Kernel3 {
    let excess = Com { c: gs.g * x, d: gs.j * x };
    let w = rng.scalar();
    let c = kernel3_challenge(&feat, &excess, &(gs.g * w), &(gs.j * w));
    Kernel3 { feat, excess, c, s: w + c * x }
}
pub fn kernel3_verify(gs: &Gens, k: &Kernel3) -> bool {
    if !k.feat.well_formed() { return false; }
    let nc = -k.c;
    let rc = ProjectivePoint::lincomb(&gs.g, &k.s, &k.excess.c, &nc);
    let rd = ProjectivePoint::lincomb(&gs.j, &k.s, &k.excess.d, &nc);
    kernel3_challenge(&k.feat, &k.excess, &rc, &rd) == k.c
}
pub fn kernel3_ser(k: &Kernel3) -> Vec<u8> {
    let mut v = k.feat.bytes();
    ser_point(&k.excess.c, &mut v); ser_point(&k.excess.d, &mut v); ser_scalar(&k.c, &mut v); ser_scalar(&k.s, &mut v);
    v
}
/// Returns the kernel and the number of bytes it used.
pub fn kernel3_de(b: &[u8]) -> Option<(Kernel3, usize)> {
    let (feat, o) = KFeat::parse(b)?;
    let r = b.get(o..o + 130)?;
    Some((Kernel3 { feat, excess: Com { c: de_point(&r[0..33])?, d: de_point(&r[33..66])? }, c: de_scalar(&r[66..98])?, s: de_scalar(&r[98..130])? }, o + 130))
}

/// Block balance, both halves, with the coinbase reward minted:
///   sum(out) - sum(in) + fees*(H,0) - minted*(H,0) == sum(excess) + offset*(G,J)
/// For a transaction minted = 0. For a block minted = reward + fees, so it reduces to
///   sum(out) - sum(in) == sum(excess) + offset*(G,J) + reward*(H,0).
pub fn balance3_ok(gs: &Gens, inputs: &[Com], outputs: &[Com], kernels: &[Kernel3], offset: &Scalar, minted: u64) -> bool {
    // summed as scalars: no u64 wrap (callers check the u64 total before)
    let fee = kernels.iter().fold(Scalar::ZERO, |a, k| a + Scalar::from(k.feat.fee()));
    let net = fee - Scalar::from(minted);
    let lhs = outputs.iter().fold(Com::ZERO, |a, c| a.add(c)).sub(&inputs.iter().fold(Com::ZERO, |a, c| a.add(c)))
        .add(&Com { c: gs.h * net, d: ProjectivePoint::IDENTITY });
    let rhs = kernels.iter().fold(Com::ZERO, |a, k| a.add(&k.excess)).add(&Com { c: gs.g * offset, d: gs.j * offset });
    lhs == rhs
}
/// Grin's coinbase check, without the offset: the coinbase outputs commit to exactly
/// reward + fees, balanced by the coinbase kernels alone.
pub fn coinbase3_ok(gs: &Gens, cb_outputs: &[Com], cb_kernels: &[Kernel3], reward_plus_fees: u64) -> bool {
    let lhs = cb_outputs.iter().fold(Com::ZERO, |a, c| a.add(c)).sub(&Com { c: gs.h * Scalar::from(reward_plus_fees), d: ProjectivePoint::IDENTITY });
    let rhs = cb_kernels.iter().fold(Com::ZERO, |a, k| a.add(&k.excess));
    lhs == rhs
}

/// Output features (Grin: Plain = 0, Coinbase = 1) and a 32-byte recovery note.
/// Layout: features (1) || range-proof output (9,344) || note (32) = 9,377 bytes.
pub const OUT_PLAIN: u8 = 0;
pub const OUT_COINBASE: u8 = 1;
pub const NOTE_BYTES: usize = 32;
pub const OUTPUTX_BYTES: usize = 1 + OUTPUT_BYTES + NOTE_BYTES;
#[derive(Clone, Debug)]
pub struct OutputX { pub features: u8, pub body: Output, pub note: [u8; NOTE_BYTES] }
pub fn outputx_ser(o: &OutputX) -> Vec<u8> { let mut v = vec![o.features]; v.extend(output_ser(&o.body)); v.extend(o.note); v }
pub fn outputx_de(b: &[u8]) -> Option<OutputX> {
    if b.len() != OUTPUTX_BYTES || b[0] > OUT_COINBASE { return None; }
    let mut note = [0u8; NOTE_BYTES]; note.copy_from_slice(&b[1 + OUTPUT_BYTES..]);
    Some(OutputX { features: b[0], body: output_de(&b[1..1 + OUTPUT_BYTES])?, note })
}
/// Output id: binds features, commitment, spend-key hash and note.
pub fn outputx_id(o: &OutputX) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"opt2/out-id/v2"); h.update([o.features]);
    h.update(pt(&o.body.com.c)); h.update(pt(&o.body.com.d)); h.update(o.body.spend_key_hash); h.update(o.note);
    h.finalize().into()
}

/// Wallet derivation from a 32-byte seed. Every secret of an output follows from (seed, index),
/// so a seed alone restores the wallet; the note only says which outputs are ours and their value.
pub mod wallet {
    use super::*;
    fn h(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut hs = Sha256::new(); hs.update(tag); for p in parts { hs.update(p); } hs.finalize().into()
    }
    pub fn blind(seed: &[u8; 32], idx: u64) -> Scalar { reduce(&h(b"opt2/blind/v1", &[seed, &idx.to_le_bytes()])) }
    /// Seed for FIPS 204 ML-DSA key generation (xi).
    pub fn spend_key_seed(seed: &[u8; 32], idx: u64) -> [u8; 32] { h(b"opt2/spend-key/v1", &[seed, &idx.to_le_bytes()]) }
    /// The view key can scan but not spend (it does not give blinds or spend keys).
    pub fn view_key(seed: &[u8; 32]) -> [u8; 32] { h(b"opt2/view/v1", &[seed]) }
    fn stream(view: &[u8; 32], com: &Com) -> [u8; 32] { h(b"opt2/note/v1", &[view, &pt(&com.c), &pt(&com.d)]) }
    /// note = (value LE || index LE) XOR stream[0..16] || stream[16..32] (a tag for fast scanning)
    pub fn note_make(view: &[u8; 32], com: &Com, v: u64, idx: u64) -> [u8; NOTE_BYTES] {
        let s = stream(view, com);
        let mut n = [0u8; NOTE_BYTES];
        for (i, b) in v.to_le_bytes().iter().chain(idx.to_le_bytes().iter()).enumerate() { n[i] = b ^ s[i]; }
        n[16..].copy_from_slice(&s[16..]);
        n
    }
    /// Tag match and decryption only. The caller confirms by recomputing the commitment.
    pub fn note_open(view: &[u8; 32], com: &Com, note: &[u8; NOTE_BYTES]) -> Option<(u64, u64)> {
        let s = stream(view, com);
        if note[16..] != s[16..] { return None; }
        let mut p = [0u8; 16];
        for i in 0..16 { p[i] = note[i] ^ s[i]; }
        Some((u64::from_le_bytes(p[..8].try_into().unwrap()), u64::from_le_bytes(p[8..].try_into().unwrap())))
    }
}
