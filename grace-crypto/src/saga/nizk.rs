//! Non-interactive zero-knowledge proofs for SAGA.

use rand_core::{CryptoRng, RngCore};

use grace_common::{hash_to_scalar, smul, Point, PointExt, PointSerialize, Scalar, ScalarExt};

use super::bbs_saga::{Parameters, PublicKey, SecretKey};
use super::errors::SAGAError;
use super::mac::{Proof, Tag};
use super::PROT_NAME_MAC;

fn compute_tag_challenge(
    // statement
    x: &Point,
    y_vec: &[Point],
    e_a_minus_g0: &Point,
    // announcement
    t1: &Point,
    t2_vec: &[Point],
    t3: &Point,
) -> Scalar {
    let mut buf = Vec::new();
    buf.extend_from_slice(PROT_NAME_MAC);

    // statement
    x.serialize_compressed(&mut buf).unwrap();
    for yj in y_vec {
        yj.serialize_compressed(&mut buf).unwrap();
    }
    e_a_minus_g0.serialize_compressed(&mut buf).unwrap();

    // announcement
    t1.serialize_compressed(&mut buf).unwrap();
    for t2j in t2_vec {
        t2j.serialize_compressed(&mut buf).unwrap();
    }
    t3.serialize_compressed(&mut buf).unwrap();

    hash_to_scalar(&buf)
}

/// Prover for \nizkbbssaga:
/// Statement  : (X, (Y_j)_{j=1..l}, eA - G0)
/// Witness    : (x, (y_j)_{j=1..l})
/// Homomorph. : (x,y)->(xG, (y_j G_j),  -xA + Sigma y_j M_j)
pub fn compute_tag_proof<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &Parameters,
    pk: &PublicKey,
    sk: &SecretKey,
    g_a: &Point,
    e: &Scalar,
    messages: &[Point],
) -> Proof {
    let l = params.g_vec.len();
    debug_assert_eq!(messages.len(), l);
    debug_assert_eq!(sk.y_vec.len(), l);
    debug_assert_eq!(pk.g_y_vec.len(), l);

    // 1) Sample a = (a_x, a_y1..a_yl)
    let a_x = Scalar::rand(rng);
    let mut a_y_vec = Vec::with_capacity(l);
    for _ in 0..l {
        a_y_vec.push(Scalar::rand(rng));
    }

    // 2) Announcement T = phi(a)
    // T1 = a_x * G
    let t1 = smul(&params.g, &a_x);
    // T2_j = a_yj * G_j
    let mut t2_vec = Vec::with_capacity(l);
    for j in 0..l {
        t2_vec.push(smul(&params.g_vec[j], &a_y_vec[j]));
    }
    // T3 = - a_x * A + Sigma a_yj * M_j
    let mut t3 = -smul(g_a, &a_x);
    for j in 0..l {
        t3 += smul(&messages[j], &a_y_vec[j]);
    }

    // Statement: S = (X, Y_vec, eA - G0)
    let mut e_a_minus_g0 = smul(g_a, e);
    e_a_minus_g0 -= params.pp_saga;

    // 3) c = H(ProtName, statement, announcement)
    let c = compute_tag_challenge(&pk.g_x, &pk.g_y_vec, &e_a_minus_g0, &t1, &t2_vec, &t3);

    // 4) s = a + c * witness  (entry-wise)
    let s_x = a_x + c * sk.x;
    let mut s_y_vec = Vec::with_capacity(l);
    for j in 0..l {
        s_y_vec.push(a_y_vec[j] + c * sk.y_vec[j]);
    }

    Proof { c, s_x, s_y_vec }
}

/// Verifier for \nizkbbssaga
pub fn verify_tag_proof(
    params: &Parameters,
    pk: &PublicKey,
    g_a: &Point,
    e: &Scalar,
    messages: &[Point],
    proof: &Proof,
) -> bool {
    let l = params.g_vec.len();
    if messages.len() != l || pk.g_y_vec.len() != l || proof.s_y_vec.len() != l {
        return false;
    }

    // Statement: S = (X, Y_vec, eA - G0)
    let mut e_a_minus_g0 = smul(g_a, e);
    e_a_minus_g0 -= params.pp_saga;

    // Recompute accepting announcement  T' = phi(s) - c * S
    // phi(s): (s_x G, (s_yj G_j),  - s_x A + Sigma s_yj M_j)
    let t1_s = smul(&params.g, &proof.s_x);
    let mut t2_s_vec = Vec::with_capacity(l);
    for j in 0..l {
        t2_s_vec.push(smul(&params.g_vec[j], &proof.s_y_vec[j]));
    }
    let mut t3_s = -smul(g_a, &proof.s_x);
    for j in 0..l {
        t3_s += smul(&messages[j], &proof.s_y_vec[j]);
    }

    // subtract c*S
    let t1 = t1_s - smul(&pk.g_x, &proof.c);
    let mut t2_vec = Vec::with_capacity(l);
    for j in 0..l {
        t2_vec.push(t2_s_vec[j] - smul(&pk.g_y_vec[j], &proof.c));
    }
    let t3 = t3_s - smul(&e_a_minus_g0, &proof.c);

    // c' = H(ProtName, statement, T')
    let c_prime = compute_tag_challenge(&pk.g_x, &pk.g_y_vec, &e_a_minus_g0, &t1, &t2_vec, &t3);
    c_prime == proof.c
}

/// Output of presentation
#[derive(Clone, Debug)]
pub struct Presentation {
    pub c_a: Point,
    pub t: Point,
}

/// Present: randomize with r, xi_j and compute commitments and T.
///
/// Returns:
/// - sagapres = (C_A, T)
/// - C_j with their blinding scalars xi_j
/// - witness (r, e) to pass to the predicate
#[derive(Clone, Debug)]
pub struct Predicate {
    pub presentation: Presentation,
    // randomized commitments to messages
    pub c_j_vec: Vec<Point>,
    xi_vec: Vec<Scalar>,
    // private fields
    witness_r: Scalar,
    witness_e: Scalar,
}

impl Predicate {
    /// Predicate check (holder side):
    /// Verify T == rX - e C_A + e r G - Sigma xi_j Y_j
    pub fn check(&self, params: &Parameters, pk: &PublicKey) -> Result<bool, SAGAError> {
        let l = pk.g_y_vec.len();
        if self.xi_vec.len() != l {
            return Err(SAGAError::LengthMismatch {
                expected: l,
                got: self.xi_vec.len(),
            });
        }

        let mut rhs = smul(&pk.g_x, &self.witness_r);
        rhs -= smul(&self.presentation.c_a, &self.witness_e);
        rhs += smul(&params.g, &(self.witness_e * self.witness_r));
        for j in 0..l {
            rhs -= smul(&pk.g_y_vec[j], &self.xi_vec[j]);
        }

        Ok(rhs == self.presentation.t)
    }

    /// Get the presentation (C_A, T).
    pub fn presentation(&self) -> Presentation {
        self.presentation.clone()
    }

    /// Get the xi vector (blinding scalars for commitments).
    pub fn xi_vec(&self) -> &[Scalar] {
        &self.xi_vec
    }

    /// Get the witness r scalar.
    pub fn witness_r(&self) -> Scalar {
        self.witness_r
    }

    /// Get the witness e scalar (from the tag).
    pub fn witness_e(&self) -> Scalar {
        self.witness_e
    }
}

pub fn compute_predicate<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &Parameters,
    pk: &PublicKey,
    tag: &Tag,
    messages: &[Point],
) -> Result<Predicate, SAGAError> {
    let l = params.g_vec.len();
    if messages.len() != l {
        return Err(SAGAError::LengthMismatch {
            expected: l,
            got: messages.len(),
        });
    }
    if pk.g_y_vec.len() != l {
        return Err(SAGAError::LengthMismatch {
            expected: l,
            got: pk.g_y_vec.len(),
        });
    }

    let ok = verify_tag_proof(params, pk, &tag.g_a, &tag.e, messages, &tag.proof);
    if !ok {
        return Err(SAGAError::InvalidProof);
    }

    // r, xi_1..xi_l
    let witness_r = Scalar::rand(rng);
    let mut xi_vec = Vec::with_capacity(l); // xi
    for _ in 1..=l {
        xi_vec.push(Scalar::rand(rng));
    }

    // C_j = M_j + xi_j * G_j
    let c_j_vec: Vec<Point> = messages
        .iter()
        .zip(params.g_vec.iter())
        .zip(xi_vec.iter())
        .map(|((msg, gj), xi)| *msg + smul(gj, xi))
        .collect();

    // C_A = A + r * G
    let c_a = tag.g_a + smul(&params.g, &witness_r);

    // T = rX - e C_A + (e r) G - Sigma xi_j Y_j
    // Sequential sum S = sum_j (xi_j * Y_j)
    let sum_yxi: Point = pk
        .g_y_vec
        .iter()
        .zip(xi_vec.iter())
        .map(|(yj, xij)| smul(yj, xij))
        .fold(Point::zero(), |a, b| a + b);

    // T = rX - e C_A + e r G - sum_j xi_j Y_j
    let mut t = smul(&pk.g_x, &witness_r); // rX
    t -= smul(&c_a, &tag.e); // - e C_A
    t += smul(&params.g, &(tag.e * witness_r)); // + e r G
    t -= sum_yxi; // - Sigma xi_j Y_j

    Ok(Predicate {
        presentation: Presentation { c_a, t },
        // randomized commitments to messages
        c_j_vec,
        xi_vec,
        // private fields
        witness_r,
        witness_e: tag.e,
    })
}

/// Verify (issuer/MAC owner side):
/// Check: x C_A ?= G_0 + Sigma y_j C_j + T
pub fn verify_presentation(
    params: &Parameters,
    sk: &SecretKey,
    presentation: &Presentation,
    c_j_vec: &[Point],
) -> Result<bool, SAGAError> {
    let l = params.g_vec.len();
    if c_j_vec.len() != l || sk.y_vec.len() != l {
        return Err(SAGAError::LengthMismatch {
            expected: l,
            got: c_j_vec.len(),
        });
    }

    let lhs = smul(&presentation.c_a, &sk.x); // x C_A

    // RHS = G_0 + Sigma y_j C_j + T
    let mut rhs = params.pp_saga;
    for j in 0..l {
        rhs += smul(&c_j_vec[j], &sk.y_vec[j]);
    }
    rhs += presentation.t;

    Ok(lhs == rhs)
}
