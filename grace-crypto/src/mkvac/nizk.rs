//! NIZK proofs for the AKVAC scheme.
//!
//! This module implements three Schnorr-style NIZKs:
//! - `ReqProof`: Proof of correct credential request (cmzcpzrec)
//! - `IssProof`: Proof of correct issuance (cmzcpzissue)
//! - `ShowProof`: OR-proof for credential presentation (cmzcpzshow)

use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

use grace_common::{smul, Point, PointExt, PointSerialize, Scalar, ScalarExt};

use crate::saga::{bbs_saga::Parameters as SagaParams, nizk::Presentation as SagaPresentation};

use super::keys::{IssuerPublic, VerifierPublic};
use super::mkvac::PublicParams;

const PROT_NAME_REQ: &[u8] = b"AKVAC-REQ";
const PROT_NAME_ISSUE: &[u8] = b"AKVAC-ISSUE";
const PROT_NAME_SHOW: &[u8] = b"AKVAC-SHOW";

/// Hash bytes to a scalar using SHA-256.
#[inline]
fn hash_to_scalar(bytes: &[u8]) -> Scalar {
    let d = Sha256::digest(bytes);
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&d[..]);
    Scalar::from_bytes_mod_order(arr)
}

// ============================================================================
// Request Proof (cmzcpzrec)
// ============================================================================

/// Schnorr-style NIZK for AKVAC request (cmzcpzrec).
#[derive(Clone, Debug)]
pub struct ReqProof {
    /// Challenge scalar.
    pub c: Scalar,

    // Responses
    /// Response for s.
    pub s_s: Scalar,
    /// Responses for a_j, j=1..n.
    pub s_attrs: Vec<Scalar>,
    /// Responses for xi'_j = a_j * xi_j, j=1..n.
    pub s_xi_prime: Vec<Scalar>,
    /// Response for bar_x0.
    pub s_bar_x0: Scalar,
    /// Response for bar_nu.
    pub s_bar_nu: Scalar,
    /// Response for r.
    pub s_r: Scalar,
    /// Response for e (BBS signature scalar).
    pub s_e: Scalar,
    /// Responses for xi_j, j=1..n+2 (from SAGA present).
    pub s_xi: Vec<Scalar>,
    /// Response for eta.
    pub s_eta: Scalar,
    /// Response for prod = e * r.
    pub s_prod: Scalar,
    /// Response for prod' = r * eta.
    pub s_prod_prime: Scalar,

    /// ProdCom = e*G + eta*H (included in statement hash).
    pub prod_com: Point,
}

fn hash_challenge_req(
    // Derived statement (6 group elements)
    s1: &Point,
    s2: &Point,
    s3: &Point,
    s4: &Point,
    s5: &Point,
    s6: &Point,
    // Accepting announcement (6 group elements)
    t1: &Point,
    t2: &Point,
    t3: &Point,
    t4: &Point,
    t5: &Point,
    t6: &Point,
) -> Scalar {
    let mut buf = Vec::new();
    buf.extend_from_slice(PROT_NAME_REQ);

    // Statement
    s1.serialize_compressed(&mut buf).unwrap();
    s2.serialize_compressed(&mut buf).unwrap();
    s3.serialize_compressed(&mut buf).unwrap();
    s4.serialize_compressed(&mut buf).unwrap();
    s5.serialize_compressed(&mut buf).unwrap();
    s6.serialize_compressed(&mut buf).unwrap();

    // Announcement
    t1.serialize_compressed(&mut buf).unwrap();
    t2.serialize_compressed(&mut buf).unwrap();
    t3.serialize_compressed(&mut buf).unwrap();
    t4.serialize_compressed(&mut buf).unwrap();
    t5.serialize_compressed(&mut buf).unwrap();
    t6.serialize_compressed(&mut buf).unwrap();

    hash_to_scalar(&buf)
}

/// Prover for cmzcpzrec (request proof).
#[allow(clippy::too_many_arguments)]
pub fn nizk_prove_req<R: RngCore + CryptoRng>(
    rng: &mut R,
    pp: &PublicParams,
    ipk: &IssuerPublic,
    params: &SagaParams,
    // Public statement inputs
    saga_pres: &SagaPresentation,
    c_j_vec: &[Point],
    bar_x0: &Point,
    bar_z0: &Point,
    c_attr: &Point,
    // Secret witness inputs
    s: &Scalar,
    attrs: &[Scalar],
    bar_x0_scalar: &Scalar,
    bar_nu: &Scalar,
    r: &Scalar,
    e: &Scalar,
    xi_vec: &[Scalar],
) -> ReqProof {
    let l = params.g_vec.len(); // l = n + 2
    let n = l - 2;
    debug_assert_eq!(c_j_vec.len(), l);
    debug_assert_eq!(attrs.len(), n);
    debug_assert_eq!(xi_vec.len(), l);

    // Product commitments
    let eta = Scalar::rand(rng);
    let prod_com = smul(&pp.g, e) + smul(&pp.h, &eta);
    let prod = *e * *r;
    let prod_prime = *r * eta;

    // 1) Randomizers (a-values)
    let a_s = Scalar::rand(rng);
    let a_attrs: Vec<Scalar> = (0..n).map(|_| Scalar::rand(rng)).collect();
    let a_xi_prime: Vec<Scalar> = (0..n).map(|_| Scalar::rand(rng)).collect();
    let a_bar_x0 = Scalar::rand(rng);
    let a_bar_nu = Scalar::rand(rng);
    let a_r = Scalar::rand(rng);
    let a_e = Scalar::rand(rng);
    let a_xi: Vec<Scalar> = (0..l).map(|_| Scalar::rand(rng)).collect();
    let a_eta = Scalar::rand(rng);
    let a_prod = Scalar::rand(rng);
    let a_prod_prime = Scalar::rand(rng);

    // 2) Announcement T = phi(a)
    // T1 = - a_xi_{n+1} G_{n+1} + a_bar_x0 G + a_bar_nu E
    let t1 =
        -smul(&params.g_vec[n], &a_xi[n]) + smul(&params.g, &a_bar_x0) + smul(&ipk.g_e, &a_bar_nu);

    // T2 = - a_xi_{n+2} G_{n+2} + a_bar_nu G
    let t2 = -smul(&params.g_vec[n + 1], &a_xi[n + 1]) + smul(&params.g, &a_bar_nu);

    // T3 = a_s G + sum_j a_j C_j - sum_j a_xi'_j G_j
    let sum_ca: Point = c_j_vec[..n]
        .iter()
        .zip(a_attrs.iter())
        .map(|(cj, a)| smul(cj, a))
        .fold(Point::zero(), |acc, p| acc + p);

    let sum_gxi: Point = params.g_vec[..n]
        .iter()
        .zip(a_xi_prime.iter())
        .map(|(gj, xi)| smul(gj, xi))
        .fold(Point::zero(), |acc, p| acc + p);

    let t3 = smul(&pp.g, &a_s) + sum_ca - sum_gxi;

    // T4 = a_r X - a_e C_A + a_prod G - sum_{j=1..l} a_xi_j Y_j
    let mut t4 = smul(&ipk.saga_pk.g_x, &a_r);
    t4 -= smul(&saga_pres.c_a, &a_e);
    t4 += smul(&pp.g, &a_prod);

    let sum_yxi: Point = ipk
        .saga_pk
        .g_y_vec
        .iter()
        .zip(a_xi.iter())
        .map(|(yj, xi)| smul(yj, xi))
        .fold(Point::zero(), |acc, p| acc + p);
    t4 -= sum_yxi;

    // T5 = a_e G + a_eta H
    let t5 = smul(&pp.g, &a_e) + smul(&pp.h, &a_eta);

    // T6 = a_prod G + a_prod' H - a_r * ProdCom
    let t6 = smul(&pp.g, &a_prod) + smul(&pp.h, &a_prod_prime) - smul(&prod_com, &a_r);

    // 3) Derive statement image S = (S1..S6)
    let s1 = *bar_x0 - c_j_vec[n]; // bar_X0 - C_{n+1}
    let s2 = *bar_z0 - c_j_vec[n + 1]; // bar_Z0 - C_{n+2}
    let s3 = *c_attr; // C_attr
    let s4 = saga_pres.t; // T
    let s5 = prod_com; // ProdCom = e*G + eta*H
    let s6 = Point::zero(); // 0

    // 4) FS challenge
    let c = hash_challenge_req(&s1, &s2, &s3, &s4, &s5, &s6, &t1, &t2, &t3, &t4, &t5, &t6);

    // 5) Responses s = a + c * witness
    let s_s = a_s + c * *s;

    let s_attrs: Vec<Scalar> = a_attrs
        .iter()
        .zip(attrs.iter())
        .map(|(a_attr, attr)| *a_attr + c * *attr)
        .collect();

    let s_xi_prime: Vec<Scalar> = a_xi_prime
        .iter()
        .zip(attrs.iter().zip(xi_vec.iter()))
        .map(|(a_xi_p, (attr, xi))| {
            let xi_prime_j = *attr * *xi;
            *a_xi_p + c * xi_prime_j
        })
        .collect();

    let s_bar_x0 = a_bar_x0 + c * *bar_x0_scalar;
    let s_bar_nu = a_bar_nu + c * *bar_nu;
    let s_r = a_r + c * *r;
    let s_e = a_e + c * *e;

    let s_xi: Vec<Scalar> = a_xi
        .iter()
        .zip(xi_vec.iter())
        .map(|(axi, xi)| *axi + c * *xi)
        .collect();

    let s_eta = a_eta + c * eta;
    let s_prod = a_prod + c * prod;
    let s_prod_prime = a_prod_prime + c * prod_prime;

    ReqProof {
        c,
        s_s,
        s_attrs,
        s_xi_prime,
        s_bar_x0,
        s_bar_nu,
        s_r,
        s_e,
        s_xi,
        s_eta,
        s_prod,
        s_prod_prime,
        prod_com,
    }
}

/// Verifier for cmzcpzrec.
pub fn nizk_verify_req(
    pp: &PublicParams,
    ipk: &IssuerPublic,
    params: &SagaParams,
    saga_pres: &SagaPresentation,
    c_j_vec: &[Point],
    bar_x0: &Point,
    bar_z0: &Point,
    c_attr: &Point,
    proof: &ReqProof,
) -> bool {
    let l = params.g_vec.len();
    let n = l - 2;

    if c_j_vec.len() != l {
        return false;
    }
    if proof.s_attrs.len() != n || proof.s_xi_prime.len() != n || proof.s_xi.len() != l {
        return false;
    }

    // Statement image S
    let s1 = *bar_x0 - c_j_vec[n];
    let s2 = *bar_z0 - c_j_vec[n + 1];
    let s3 = *c_attr;
    let s4 = saga_pres.t;
    let s5 = proof.prod_com;
    let s6 = Point::zero();

    // phi(s) - c*S (component-wise)
    // U1 = - s_xi_{n+1} G_{n+1} + s_bar_x0 G + s_bar_nu E - c*s1
    let mut u1 = -smul(&params.g_vec[n], &proof.s_xi[n]);
    u1 += smul(&params.g, &proof.s_bar_x0);
    u1 += smul(&ipk.g_e, &proof.s_bar_nu);
    u1 -= smul(&s1, &proof.c);

    // U2 = - s_xi_{n+2} G_{n+2} + s_bar_nu G - c*s2
    let mut u2 = -smul(&params.g_vec[n + 1], &proof.s_xi[n + 1]);
    u2 += smul(&params.g, &proof.s_bar_nu);
    u2 -= smul(&s2, &proof.c);

    // U3 = s_s G + sum s_attrs_j C_j - sum s_xi'_j G_j - c*s3
    let mut u3 = smul(&pp.g, &proof.s_s);
    for j in 0..n {
        u3 += smul(&c_j_vec[j], &proof.s_attrs[j]);
        u3 -= smul(&params.g_vec[j], &proof.s_xi_prime[j]);
    }
    u3 -= smul(&s3, &proof.c);

    // U4 = s_r X - s_e C_A + s_prod G - sum s_xi_j Y_j - c*s4
    let mut u4 = smul(&ipk.saga_pk.g_x, &proof.s_r);
    u4 -= smul(&saga_pres.c_a, &proof.s_e);
    u4 += smul(&pp.g, &proof.s_prod);
    for j in 0..l {
        u4 -= smul(&ipk.saga_pk.g_y_vec[j], &proof.s_xi[j]);
    }
    u4 -= smul(&s4, &proof.c);

    // U5 = s_e G + s_eta H - c*s5
    let mut u5 = smul(&pp.g, &proof.s_e) + smul(&pp.h, &proof.s_eta);
    u5 -= smul(&s5, &proof.c);

    // U6 = s_prod G + s_prod' H - s_r * ProdCom - c*s6 (s6=0)
    let u6 = smul(&pp.g, &proof.s_prod) + smul(&pp.h, &proof.s_prod_prime)
        - smul(&proof.prod_com, &proof.s_r);

    // Recompute challenge
    let c_prime = hash_challenge_req(&s1, &s2, &s3, &s4, &s5, &s6, &u1, &u2, &u3, &u4, &u5, &u6);
    c_prime == proof.c
}

// ============================================================================
// Issue Proof (cmzcpzissue)
// ============================================================================

/// Schnorr-style NIZK for AKVAC issuance (cmzcpzissue).
#[derive(Clone, Debug)]
pub struct IssProof {
    /// Challenge scalar.
    pub c: Scalar,
    /// Response for e.
    pub s_e: Scalar,
    /// Response for u.
    pub s_u: Scalar,
    /// Response for prod = e * u.
    pub s_prod: Scalar,
}

fn hash_challenge_issue(
    // Full public statement
    e_point: &Point,
    bar_u: &Point,
    bar_v: &Point,
    bar_x0: &Point,
    bar_z0: &Point,
    c_attr: &Point,
    // Accepting announcement
    t1: &Point,
    t2: &Point,
    t3: &Point,
    t4: &Point,
) -> Scalar {
    let mut buf = Vec::new();
    buf.extend_from_slice(PROT_NAME_ISSUE);

    // Statement
    e_point.serialize_compressed(&mut buf).unwrap();
    bar_u.serialize_compressed(&mut buf).unwrap();
    bar_v.serialize_compressed(&mut buf).unwrap();
    bar_x0.serialize_compressed(&mut buf).unwrap();
    bar_z0.serialize_compressed(&mut buf).unwrap();
    c_attr.serialize_compressed(&mut buf).unwrap();

    // Announcement
    t1.serialize_compressed(&mut buf).unwrap();
    t2.serialize_compressed(&mut buf).unwrap();
    t3.serialize_compressed(&mut buf).unwrap();
    t4.serialize_compressed(&mut buf).unwrap();

    hash_to_scalar(&buf)
}

/// Prover for cmzcpzissue.
/// Statement (public): (E, bar_U, bar_V, bar_X0, bar_Z0, C_attr)
/// Witness (secret): (e, u), and we also include prod = e*u
#[allow(clippy::too_many_arguments)]
pub fn nizk_prove_issue<R: RngCore + CryptoRng>(
    rng: &mut R,
    pp: &PublicParams,
    e_point: &Point,
    bar_u: &Point,
    bar_v: &Point,
    bar_x0: &Point,
    bar_z0: &Point,
    c_attr: &Point,
    e: &Scalar,
    u: &Scalar,
) -> IssProof {
    // Witness value for the product
    let prod = *e * *u;

    // a-values (randomizers)
    let a_e = Scalar::rand(rng);
    let a_u = Scalar::rand(rng);
    let a_prod = Scalar::rand(rng);

    // Announcement T = phi(a)
    // t1 = a_u G (corresponds to bar_U)
    let t1 = smul(&pp.g, &a_u);
    // t2 = a_e G (corresponds to E)
    let t2 = smul(&pp.g, &a_e);
    // t3 = a_prod G - a_u E (corresponds to 0)
    let t3 = smul(&pp.g, &a_prod) - smul(e_point, &a_u);
    // t4 = a_u*bar_X0 - a_prod*bar_Z0 + a_u*C_attr (corresponds to bar_V)
    let t4 = smul(bar_x0, &a_u) - smul(bar_z0, &a_prod) + smul(c_attr, &a_u);

    // Challenge
    let c = hash_challenge_issue(
        e_point, bar_u, bar_v, bar_x0, bar_z0, c_attr, &t1, &t2, &t3, &t4,
    );

    // Responses
    let s_e = a_e + c * *e;
    let s_u = a_u + c * *u;
    let s_prod = a_prod + c * prod;

    IssProof {
        c,
        s_e,
        s_u,
        s_prod,
    }
}

/// Verifier for cmzcpzissue.
pub fn nizk_verify_issue(
    pp: &PublicParams,
    e_point: &Point,
    bar_u: &Point,
    bar_v: &Point,
    bar_x0: &Point,
    bar_z0: &Point,
    c_attr: &Point,
    proof: &IssProof,
) -> bool {
    // Recompute accepting announcement U = phi(s) - c * S
    // u1 = s_u G - c*bar_U
    let u1 = smul(&pp.g, &proof.s_u) - smul(bar_u, &proof.c);

    // u2 = s_e G - c*E
    let u2 = smul(&pp.g, &proof.s_e) - smul(e_point, &proof.c);

    // u3 = s_prod G - s_u E - c*0
    let u3 = smul(&pp.g, &proof.s_prod) - smul(e_point, &proof.s_u);

    // u4 = s_u*bar_X0 - s_prod*bar_Z0 + s_u*C_attr - c*bar_V
    let u4 = smul(bar_x0, &proof.s_u) - smul(bar_z0, &proof.s_prod) + smul(c_attr, &proof.s_u)
        - smul(bar_v, &proof.c);

    // Challenge must match
    let c_prime = hash_challenge_issue(
        e_point, bar_u, bar_v, bar_x0, bar_z0, c_attr, &u1, &u2, &u3, &u4,
    );
    c_prime == proof.c
}

// ============================================================================
// Show Proof (cmzcpzshow)
// ============================================================================

/// Schnorr OR-proof for AKVAC presentation (cmzcpzshow).
/// Honest prover knows witness for part (1): (tilde_gamma, (a_j, gamma_j)_{j=1..n})
/// and simulates part (2) over statement X1.
#[derive(Clone, Debug)]
pub struct ShowProof {
    /// Challenge for part (1).
    pub c1: Scalar,
    /// Challenge for part (2), simulated.
    pub c2: Scalar,

    /// Response for tilde_gamma.
    pub s_tilde_gamma: Scalar,
    /// Responses for a_j.
    pub s_attrs: Vec<Scalar>,
    /// Responses for gamma_j.
    pub s_gamma_js: Vec<Scalar>,

    /// Response for part (2) (scalar for x1 in phi^(2): x1 G = X1).
    pub s2: Scalar,
}

fn hash_challenge_show(
    pres_ctx: &[u8],
    // Statement
    x_1_to_n: &[Point],
    tilde_u: &Point,
    // Part (1) announcement
    tz: &Point,
    tcj_vec: &[Point],
    // Part (2) announcement
    t2: &Point,
) -> Scalar {
    let mut buf = Vec::new();
    buf.extend_from_slice(PROT_NAME_SHOW);
    buf.extend_from_slice(pres_ctx);

    // Statement
    for xj in x_1_to_n {
        xj.serialize_compressed(&mut buf).unwrap();
    }
    tilde_u.serialize_compressed(&mut buf).unwrap();

    // Announcements
    tz.serialize_compressed(&mut buf).unwrap();
    for tcj in tcj_vec {
        tcj.serialize_compressed(&mut buf).unwrap();
    }
    t2.serialize_compressed(&mut buf).unwrap();

    hash_to_scalar(&buf)
}

/// Prover for cmzcpzshow (OR-proof).
/// Statement: (X_1..X_n, tilde_U, Z, (C_j)_1..n)
/// Witness (part 1): (tilde_gamma, (a_j, gamma_j)_1..n)
#[allow(clippy::too_many_arguments)]
pub fn nizk_prove_show<R: RngCore + CryptoRng>(
    rng: &mut R,
    pp: &PublicParams,
    vpk: &VerifierPublic,
    // Statement pieces
    tilde_u: &Point,
    _z: &Point,
    c_j_vec: &[Point],
    // Witness for part (1)
    tilde_gamma: &Scalar,
    attrs: &[Scalar],
    gamma_js: &[Scalar],
    // Context to bind
    pres_ctx: &[u8],
) -> ShowProof {
    let n = vpk.x_1_to_n.len();
    debug_assert_eq!(c_j_vec.len(), n);
    debug_assert_eq!(attrs.len(), n);
    debug_assert_eq!(gamma_js.len(), n);

    // --- Simulate branch (2) over statement X1: phi^(2)(x1)=x1 G = X1 ---
    let c2 = Scalar::rand(rng);
    let s2 = Scalar::rand(rng);
    // Announcement t2 = phi^(2)(s2) - c2 * X1 = s2 G - c2 X1
    let t2 = smul(&pp.g, &s2) - smul(&vpk.x_1_to_n[0], &c2);

    // --- Real branch (1) over (Z, (C_j)) with witness ---
    // a-values (randomizers)
    let a_tg = Scalar::rand(rng);
    let a_attrs: Vec<Scalar> = (0..n).map(|_| Scalar::rand(rng)).collect();
    let a_gammas: Vec<Scalar> = (0..n).map(|_| Scalar::rand(rng)).collect();

    // Announcement for branch (1):
    // tZ = sum_j a_gamma_j X_j - a_tg * H
    let tz_sum: Point = vpk
        .x_1_to_n
        .iter()
        .zip(a_gammas.iter())
        .map(|(xj, a_gamma_j)| smul(xj, a_gamma_j))
        .fold(Point::zero(), |acc, p| acc + p);
    let tz = tz_sum - smul(&pp.h, &a_tg);

    // tCj_j = a_aj * tilde_U + a_gamma_j * G
    let tcj_vec: Vec<Point> = a_attrs
        .iter()
        .zip(a_gammas.iter())
        .map(|(a_attr, a_gamma)| smul(tilde_u, a_attr) + smul(&pp.g, a_gamma))
        .collect();

    // Fiat-Shamir total challenge
    let c = hash_challenge_show(pres_ctx, &vpk.x_1_to_n, tilde_u, &tz, &tcj_vec, &t2);

    // Split: c1 = c - c2
    let c1 = c - c2;

    // Responses for branch (1): s = a + c1 * witness
    let s_tilde_gamma = a_tg + c1 * *tilde_gamma;
    let s_attrs: Vec<Scalar> = a_attrs
        .iter()
        .zip(attrs.iter())
        .map(|(a_attr, attr)| *a_attr + c1 * *attr)
        .collect();
    let s_gamma_js: Vec<Scalar> = a_gammas
        .iter()
        .zip(gamma_js.iter())
        .map(|(a_gamma, gamma_j)| *a_gamma + c1 * *gamma_j)
        .collect();

    ShowProof {
        c1,
        c2,
        s_tilde_gamma,
        s_attrs,
        s_gamma_js,
        s2,
    }
}

/// Verifier for cmzcpzshow.
pub fn nizk_verify_show(
    pp: &PublicParams,
    vpk: &VerifierPublic,
    pres_ctx: &[u8],
    // Statement
    tilde_u: &Point,
    z: &Point,
    c_j_vec: &[Point],
    // Proof
    proof: &ShowProof,
) -> bool {
    let n = vpk.x_1_to_n.len();
    if c_j_vec.len() != n {
        return false;
    }
    if proof.s_attrs.len() != n || proof.s_gamma_js.len() != n {
        return false;
    }

    // Recompute accepting announcements:

    // Branch (1):
    // For Z: uZ = (sum s_gamma_j X_j - s_tilde_gamma H) - c1 * Z
    let sum_x: Point = vpk
        .x_1_to_n
        .iter()
        .zip(proof.s_gamma_js.iter())
        .map(|(xj, gamma_j)| smul(xj, gamma_j))
        .fold(Point::zero(), |acc, p| acc + p);
    let mut uz = sum_x;
    uz -= smul(&pp.h, &proof.s_tilde_gamma);
    uz -= smul(z, &proof.c1);

    // For each C_j: uCj = (s_aj tilde_U + s_gamma_j G) - c1 * C_j
    let ucj_vec: Vec<Point> = (0..n)
        .map(|j| {
            smul(tilde_u, &proof.s_attrs[j]) + smul(&pp.g, &proof.s_gamma_js[j])
                - smul(&c_j_vec[j], &proof.c1)
        })
        .collect();

    // Branch (2):
    // u2 = s2 G - c2 X1
    let u2 = smul(&pp.g, &proof.s2) - smul(&vpk.x_1_to_n[0], &proof.c2);

    // Recompute total challenge
    let c_prime = hash_challenge_show(pres_ctx, &vpk.x_1_to_n, tilde_u, &uz, &ucj_vec, &u2);

    // Accept iff c1 + c2 == c'
    proof.c1 + proof.c2 == c_prime
}
