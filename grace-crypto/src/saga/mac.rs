//! MAC computation and verification for SAGA.

use rand_core::{CryptoRng, RngCore};

use grace_common::{smul, Point, Scalar, ScalarExt};

use super::bbs_saga::{Parameters, PublicKey, SecretKey};
use super::errors::SAGAError;
use super::nizk::compute_tag_proof;

/// Schnorr-style NIZK for BBS-SAGA MAC correctness (Fiat-Shamir)
#[derive(Clone, Debug)]
pub struct Proof {
    pub c: Scalar,
    // challenge
    pub s_x: Scalar,
    // response for x
    pub s_y_vec: Vec<Scalar>, // responses for y_1..y_l
}

#[derive(Clone, Debug)]
pub struct Tag {
    pub g_a: Point,
    pub e: Scalar,
    pub proof: Proof,
}

/// Sign: A = (x+e)^(-1) * (G_0 + sum_j y_j M_j), plus NIZK over (A,e,M).
pub fn compute_tag<R: RngCore + CryptoRng>(
    rng: &mut R,
    params: &Parameters,
    sk: &SecretKey,
    pk: &PublicKey,
    messages: &[Point],
) -> Result<Tag, SAGAError> {
    let l = params.g_vec.len();
    if messages.len() != l {
        return Err(SAGAError::LengthMismatch {
            expected: l,
            got: messages.len(),
        });
    }
    if sk.y_vec.len() != l {
        return Err(SAGAError::LengthMismatch {
            expected: l,
            got: sk.y_vec.len(),
        });
    }

    // Sample e such that x + e != 0
    let e = loop {
        let e_try = Scalar::rand(rng);
        let sum = sk.x + e_try;
        // Check if sum is non-zero (zero scalar equals Scalar::ZERO)
        if sum != Scalar::ZERO {
            break e_try;
        }
    };

    // S = G_0 + Sigma y_j * M_j
    let mut g_s = params.pp_saga; // G_0
    for j in 0..l {
        g_s += smul(&messages[j], &sk.y_vec[j]);
    }

    // A = (x+e)^(-1) * S
    let sum = sk.x + e;
    if sum == Scalar::ZERO {
        return Err(SAGAError::NonInvertible);
    }
    let inv = sum.invert();
    let g_a = smul(&g_s, &inv);

    // Build a local pk-view from sk (no secret leakage; all recomputable)
    let proof = compute_tag_proof(rng, params, pk, sk, &g_a, &e, messages);

    Ok(Tag { g_a, e, proof })
}

/// Verify MAC (issuer): (x+e) A == G_0 + sum_j y_j M_j
pub fn verify_tag(
    params: &Parameters,
    sk: &SecretKey,
    tag: &Tag,
    messages: &[Point],
) -> Result<bool, SAGAError> {
    let l = params.g_vec.len();
    if messages.len() != l || sk.y_vec.len() != l {
        return Err(SAGAError::LengthMismatch {
            expected: l,
            got: messages.len(),
        });
    }

    let lhs = smul(&tag.g_a, &(sk.x + tag.e));

    let mut rhs = params.pp_saga;
    for j in 0..l {
        rhs += smul(&messages[j], &sk.y_vec[j]);
    }

    Ok(lhs == rhs)
}
