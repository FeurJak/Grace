//! Main AKVAC protocol implementation.
//!
//! This module provides the core functions for the AKVAC protocol:
//! - Setup and key generation
//! - Blind credential issuance
//! - Credential presentation and verification

use rand_core::{CryptoRng, RngCore};

use grace_common::{smul, Point, PointExt, Scalar, ScalarExt};

use crate::saga::{
    bbs_saga::{keygen as saga_keygen, Parameters as SagaParams},
    mac::compute_tag,
    nizk::{compute_predicate, verify_presentation as saga_verify_presentation},
};

use super::{
    credential::{BlindCredential, Credential, CredentialRequest, Presentation, ReceiveCredState},
    errors::AkvacError,
    keys::{IssuerPublic, IssuerSecret, VerifierPublic, VerifierSecret},
    nizk::{
        nizk_prove_issue, nizk_prove_req, nizk_prove_show, nizk_verify_issue, nizk_verify_req,
        nizk_verify_show,
    },
};

/// Public parameters for AKVAC.
#[derive(Clone, Debug)]
pub struct PublicParams {
    /// Group base G (carried from saga params).
    pub g: Point,
    /// Random presentation base H.
    pub h: Point,
    /// SAGA params with l = n + 2.
    /// Contains pp_saga = G_0 and g_vec = [G_1..G_{n+2}].
    pub saga_params: SagaParams,
}

/// AKVAC.setup(lambda, 1^n)
/// Internally sets l = n + 2 for the underlying SAGA.
pub fn akvac_setup<R: RngCore + CryptoRng>(rng: &mut R, n: usize) -> PublicParams {
    let l = n + 2;
    let saga_params = SagaParams::setup(rng, l);

    // Sample H as a random multiple of G (prime-order group)
    let h = smul(&saga_params.g, &Scalar::rand(rng));

    PublicParams {
        g: saga_params.g,
        h,
        saga_params,
    }
}

/// AKVAC.issuerkg()
pub fn issuer_keygen<R: RngCore + CryptoRng>(
    rng: &mut R,
    pp: &PublicParams,
) -> (IssuerSecret, IssuerPublic) {
    let (saga_sk, saga_pk) = saga_keygen(rng, &pp.saga_params);

    let e = Scalar::rand(rng);
    let g_e = smul(&pp.g, &e);

    (IssuerSecret { saga_sk, e }, IssuerPublic { saga_pk, g_e })
}

/// AKVAC.verifierkg(isk, ipk)
/// Builds (X_1..X_n, X_0, Z_0) and requests a SAGA MAC tau from the issuer.
pub fn verifier_keygen<R: RngCore + CryptoRng>(
    rng: &mut R,
    pp: &PublicParams,
    isk: &IssuerSecret,
    ipk: &IssuerPublic,
) -> Result<(VerifierSecret, VerifierPublic), AkvacError> {
    // l = n + 2 => n = l - 2
    let l = pp.saga_params.g_vec.len();
    assert!(l >= 2, "SAGA was not set with l = n + 2");
    let n = l - 2;

    // Sample x_0..x_n, nu
    let mut x_0_to_x_n = Vec::with_capacity(n + 1);
    for _ in 0..=n {
        x_0_to_x_n.push(Scalar::rand(rng));
    }
    assert_eq!(x_0_to_x_n.len(), n + 1);
    let nu = Scalar::rand(rng);

    // Compute X_i = x_i * G for i=1..n
    let mut x_1_to_n = Vec::with_capacity(n);
    for i in 1..=n {
        x_1_to_n.push(smul(&pp.g, &x_0_to_x_n[i]));
    }
    assert_eq!(x_1_to_n.len(), n);

    // Z_0 = nu * G
    let z_0 = smul(&pp.g, &nu);

    // X_0 = x_0 * G + nu * e * G = (x_0 + nu*e) * G
    let mut x_0 = smul(&pp.g, &x_0_to_x_n[0]);
    x_0 += smul(&pp.g, &(nu * isk.e));

    // Assemble messages for SAGA MAC in the order: (X_1..X_n, X_0, Z_0)
    let mut msgs = x_1_to_n.clone();
    msgs.push(x_0);
    msgs.push(z_0);

    // Ask issuer to MAC (using issuer's SAGA secret)
    let tau = compute_tag(rng, &pp.saga_params, &isk.saga_sk, &ipk.saga_pk, &msgs)?;

    let vsk = VerifierSecret { x_0_to_x_n };
    let vpk = VerifierPublic {
        x_1_to_n,
        x_0,
        z_0,
        tau,
    };

    Ok((vsk, vpk))
}

// ------------------------------------
// Helper: vfcred (wraps saga.verify)
// ------------------------------------
fn vfcred(
    isk: &IssuerSecret,
    pp: &PublicParams,
    saga_pres: &crate::saga::nizk::Presentation,
    c_j_vec: &[Point],
) -> Result<bool, AkvacError> {
    Ok(saga_verify_presentation(
        &pp.saga_params,
        &isk.saga_sk,
        saga_pres,
        c_j_vec,
    )?)
}

/// Generate a non-zero random scalar.
#[inline]
fn rand_nonzero<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    loop {
        let s = Scalar::rand(rng);
        if s != Scalar::ZERO {
            return s;
        }
    }
}

/// Client side (verifier) prepares a blinded request.
/// attrs: a_1..a_n in the paper; commitment C_attr = sum a_j X_j + s G
pub fn receive_cred_1<R: RngCore + CryptoRng>(
    rng: &mut R,
    pp: &PublicParams,
    ipk: &IssuerPublic,
    vpk: &VerifierPublic,
    attrs: &[Scalar],
) -> Result<(ReceiveCredState, CredentialRequest), AkvacError> {
    // n = l - 2
    let l = pp.saga_params.g_vec.len();
    let n = l - 2;
    if attrs.len() != n {
        return Err(AkvacError::LengthMismatch {
            expected: n,
            got: attrs.len(),
        });
    }

    // Present the issuer MAC tau on (X_1..X_n, X_0, Z_0)
    // Messages in the same order as when it was MACed
    let mut msgs = vpk.x_1_to_n.clone();
    msgs.push(vpk.x_0);
    msgs.push(vpk.z_0);

    let predicate = compute_predicate(rng, &pp.saga_params, &ipk.saga_pk, &vpk.tau, &msgs)?;

    // Sample s, bar_x0, bar_nu and compute the blinding of (X_0, Z_0)
    let s = Scalar::rand(rng);
    let bar_x0_scalar = Scalar::rand(rng);
    let bar_nu = Scalar::rand(rng);

    // bar_X0 = X_0 + bar_x0 * G + bar_nu * E
    let bar_x0 = vpk.x_0 + smul(&pp.g, &bar_x0_scalar) + smul(&ipk.g_e, &bar_nu);
    // bar_Z0 = Z_0 + bar_nu * G
    let bar_z0 = vpk.z_0 + smul(&pp.g, &bar_nu);

    // Commitment to attributes: C_attr = sum_j attr_j * X_j + s * G
    let sum_ax: Point = attrs
        .iter()
        .zip(vpk.x_1_to_n.iter())
        .map(|(a, xj)| smul(xj, a))
        .fold(Point::zero(), |acc, p| acc + p);
    let c_attr = smul(&pp.g, &s) + sum_ax;

    // Build C_j = M_j + xi_j G_j were returned already in predicate.c_j_vec
    assert_eq!(predicate.c_j_vec.len(), n + 2);
    let stmt_cs = predicate.c_j_vec.clone();

    let nizk = nizk_prove_req(
        rng,
        pp,
        ipk,
        &pp.saga_params,
        &predicate.presentation(),
        &stmt_cs,
        &bar_x0,
        &bar_z0,
        &c_attr,
        &s,
        attrs,
        &bar_x0_scalar,
        &bar_nu,
        &predicate.witness_r(),
        &predicate.witness_e(),
        &predicate.xi_vec(),
    );

    let state = ReceiveCredState {
        s,
        bar_x0: bar_x0_scalar,
        bar_x0_point: bar_x0,
        bar_z0_point: bar_z0,
        attrs: attrs.to_vec(),
    };

    let cred_req = CredentialRequest {
        saga_pres: predicate.presentation(),
        c_j_vec: stmt_cs,
        bar_x0,
        bar_z0,
        c_attr,
        nizk,
    };

    Ok((state, cred_req))
}

/// Issuer issues a blind credential.
pub fn issue_cred<R: RngCore + CryptoRng>(
    rng: &mut R,
    pp: &PublicParams,
    isk: &IssuerSecret,
    ipk: &IssuerPublic,
    cred_req: &CredentialRequest,
) -> Result<BlindCredential, AkvacError> {
    // Verify the NIZK proof
    if !nizk_verify_req(
        pp,
        ipk,
        &pp.saga_params,
        &cred_req.saga_pres,
        &cred_req.c_j_vec,
        &cred_req.bar_x0,
        &cred_req.bar_z0,
        &cred_req.c_attr,
        &cred_req.nizk,
    ) {
        return Err(AkvacError::ProofVerificationFailed {
            reason: "request proof does not verify".to_string(),
        });
    }

    // Verify the SAGA presentation (MAC correctness over C_j etc.)
    let verified = vfcred(isk, pp, &cred_req.saga_pres, &cred_req.c_j_vec)?;
    if !verified {
        return Err(AkvacError::ProofVerificationFailed {
            reason: "SAGA presentation does not verify".to_string(),
        });
    }

    // u <- Z_p, bar_U = u G, bar_V = u((bar_X0 - e bar_Z0) + C_attr)
    let u = Scalar::rand(rng);
    let bar_u = smul(&pp.g, &u);

    // (bar_X0 - e * bar_Z0)
    let x0_part = cred_req.bar_x0 - smul(&cred_req.bar_z0, &isk.e);
    let bar_v = smul(&(x0_part + cred_req.c_attr), &u);

    let nizk = nizk_prove_issue(
        rng,
        pp,
        &ipk.g_e,
        &bar_u,
        &bar_v,
        &cred_req.bar_x0,
        &cred_req.bar_z0,
        &cred_req.c_attr,
        &isk.e,
        &u,
    );

    Ok(BlindCredential { bar_u, bar_v, nizk })
}

/// Client finalizes the credential.
pub fn receive_cred_2(
    pp: &PublicParams,
    ipk: &IssuerPublic,
    state: &ReceiveCredState,
    blind: &BlindCredential,
    cred_req: &CredentialRequest,
) -> Result<Credential, AkvacError> {
    if !nizk_verify_issue(
        pp,
        &ipk.g_e,
        &blind.bar_u,
        &blind.bar_v,
        &cred_req.bar_x0,
        &cred_req.bar_z0,
        &cred_req.c_attr,
        &blind.nizk,
    ) {
        return Err(AkvacError::ProofVerificationFailed {
            reason: "issue proof does not verify".to_string(),
        });
    }

    let gamma = rand_nonzero(&mut rand_core::OsRng);

    let u = smul(&blind.bar_u, &gamma);
    let correction = state.s + state.bar_x0;
    let v_inner = blind.bar_v - smul(&blind.bar_u, &correction);
    let v = smul(&v_inner, &gamma);

    Ok(Credential {
        u,
        v,
        attrs: state.attrs.clone(),
    })
}

/// Show credential:
/// - Randomize (U, V) -> (tilde_U, tilde_V)
/// - Sample tilde_gamma, gamma_j in Z_p*
/// - Compute:
///   Z = sum_j gamma_j * X_j - tilde_gamma * H
///   C_V = tilde_V + tilde_gamma * H
///   C_j = attr_j * tilde_U + gamma_j * G
/// - Produce NIZK bound to (X_1..X_n, tilde_U, pres_ctx)
pub fn show_cred<R: RngCore + CryptoRng>(
    rng: &mut R,
    pp: &PublicParams,
    _ipk: &IssuerPublic,
    vpk: &VerifierPublic,
    cred: &Credential,
    pres_ctx: &[u8],
) -> Presentation {
    // gamma, tilde_gamma, gamma_j in Z_p*
    let gamma = rand_nonzero(rng);
    let tilde_gamma = rand_nonzero(rng);
    let gamma_j_vec: Vec<Scalar> = (0..vpk.x_1_to_n.len()).map(|_| rand_nonzero(rng)).collect();

    // (tilde_U, tilde_V) = (gamma*U, gamma*V)
    let tilde_u = smul(&cred.u, &gamma);
    let tilde_v = smul(&cred.v, &gamma);

    // Z = sum_j gamma_j X_j - tilde_gamma * H
    let sum_x: Point = vpk
        .x_1_to_n
        .iter()
        .zip(gamma_j_vec.iter())
        .map(|(xj, gamma_j)| smul(xj, gamma_j))
        .fold(Point::zero(), |acc, p| acc + p);
    let z = sum_x - smul(&pp.h, &tilde_gamma);

    // C_V = tilde_V + tilde_gamma * H
    let c_v = tilde_v + smul(&pp.h, &tilde_gamma);

    // C_j = attr_j * tilde_U + gamma_j * G
    assert_eq!(cred.attrs.len(), gamma_j_vec.len());
    let c_j_vec: Vec<Point> = cred
        .attrs
        .iter()
        .zip(gamma_j_vec.iter())
        .map(|(attr, gamma_j)| smul(&tilde_u, attr) + smul(&pp.g, gamma_j))
        .collect();

    // NIZK bound to (X_1..X_n, tilde_U, pres_ctx)
    let nizk = nizk_prove_show(
        rng,
        pp,
        vpk,
        &tilde_u,
        &z,
        &c_j_vec,
        &tilde_gamma,
        &cred.attrs,
        &gamma_j_vec,
        pres_ctx,
    );

    Presentation {
        tilde_u,
        z,
        c_v,
        c_j_vec,
        nizk,
    }
}

/// Verify presentation:
/// - Check NIZK cmzcpzshow over (X_1..X_n, tilde_U, pres_ctx)
/// - Check Z == x0*tilde_U + sum_j xj * C_j - C_V
pub fn verify_cred_show(
    pp: &PublicParams,
    vsk: &VerifierSecret,
    vpk: &VerifierPublic,
    pres: &Presentation,
    pres_ctx: &[u8],
) -> bool {
    if !nizk_verify_show(
        pp,
        vpk,
        pres_ctx,
        &pres.tilde_u,
        &pres.z,
        &pres.c_j_vec,
        &pres.nizk,
    ) {
        return false;
    }

    // Equation: Z ?= x0 * tilde_U + sum_j xj * C_j - C_V
    let mut rhs = smul(&pres.tilde_u, &vsk.x_0_to_x_n[0]);

    for i in 1..vsk.x_0_to_x_n.len() {
        let xj = &vsk.x_0_to_x_n[i];
        let cj = &pres.c_j_vec[i - 1];
        rhs += smul(cj, xj);
    }

    rhs -= pres.c_v;

    pres.z == rhs
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn rand_attrs<R: RngCore + CryptoRng>(rng: &mut R, n: usize) -> Vec<Scalar> {
        (0..n).map(|_| Scalar::rand(rng)).collect()
    }

    #[test]
    fn test_akvac_setup() {
        let mut rng = StdRng::seed_from_u64(42);
        let n = 3;

        let pp = akvac_setup(&mut rng, n);
        assert_eq!(pp.saga_params.g_vec.len(), n + 2);
    }

    #[test]
    fn test_issuer_keygen() {
        let mut rng = StdRng::seed_from_u64(42);
        let n = 3;

        let pp = akvac_setup(&mut rng, n);
        let (isk, ipk) = issuer_keygen(&mut rng, &pp);

        // Check that E = e * G
        assert_eq!(ipk.g_e, smul(&pp.g, &isk.e));
    }

    #[test]
    fn test_verifier_keygen() -> Result<(), AkvacError> {
        let mut rng = StdRng::seed_from_u64(42);
        let n = 3;

        let pp = akvac_setup(&mut rng, n);
        let (isk, ipk) = issuer_keygen(&mut rng, &pp);
        let (vsk, vpk) = verifier_keygen(&mut rng, &pp, &isk, &ipk)?;

        assert_eq!(vsk.x_0_to_x_n.len(), n + 1);
        assert_eq!(vpk.x_1_to_n.len(), n);

        Ok(())
    }

    #[test]
    fn test_receive_cred_1() -> Result<(), AkvacError> {
        let mut rng = StdRng::seed_from_u64(42);
        let n = 3;

        let pp = akvac_setup(&mut rng, n);
        let (isk, ipk) = issuer_keygen(&mut rng, &pp);
        let (_vsk, vpk) = verifier_keygen(&mut rng, &pp, &isk, &ipk)?;

        let attrs = rand_attrs(&mut rng, n);
        let (state, cred_req) = receive_cred_1(&mut rng, &pp, &ipk, &vpk, &attrs)?;

        assert_eq!(state.attrs.len(), n);
        assert_eq!(cred_req.c_j_vec.len(), n + 2);

        Ok(())
    }

    #[test]
    fn test_issue_cred() -> Result<(), AkvacError> {
        let mut rng = StdRng::seed_from_u64(7);
        let n = 3;

        let pp = akvac_setup(&mut rng, n);
        let (isk, ipk) = issuer_keygen(&mut rng, &pp);
        let (_vsk, vpk) = verifier_keygen(&mut rng, &pp, &isk, &ipk)?;

        let attrs = rand_attrs(&mut rng, n);
        let (_state, cred_req) = receive_cred_1(&mut rng, &pp, &ipk, &vpk, &attrs)?;

        let blind = issue_cred(&mut rng, &pp, &isk, &ipk, &cred_req)?;
        assert!(blind.bar_u != Point::zero());
        assert!(blind.bar_v != Point::zero());

        Ok(())
    }

    #[test]
    fn test_receive_cred_2() -> Result<(), AkvacError> {
        let mut rng = StdRng::seed_from_u64(7);
        let n = 3;

        let pp = akvac_setup(&mut rng, n);
        let (isk, ipk) = issuer_keygen(&mut rng, &pp);
        let (_vsk, vpk) = verifier_keygen(&mut rng, &pp, &isk, &ipk)?;

        let attrs = rand_attrs(&mut rng, n);
        let (state, cred_req) = receive_cred_1(&mut rng, &pp, &ipk, &vpk, &attrs)?;
        let blind = issue_cred(&mut rng, &pp, &isk, &ipk, &cred_req)?;
        let cred = receive_cred_2(&pp, &ipk, &state, &blind, &cred_req)?;

        assert!(cred.u != Point::zero());
        assert!(cred.v != Point::zero());
        assert_eq!(cred.attrs, attrs);

        Ok(())
    }

    #[test]
    fn test_show_and_verify() -> Result<(), AkvacError> {
        let mut rng = StdRng::seed_from_u64(7);
        let n = 3;

        let pp = akvac_setup(&mut rng, n);
        let (isk, ipk) = issuer_keygen(&mut rng, &pp);
        let (vsk, vpk) = verifier_keygen(&mut rng, &pp, &isk, &ipk)?;

        let attrs = rand_attrs(&mut rng, n);
        let (state, cred_req) = receive_cred_1(&mut rng, &pp, &ipk, &vpk, &attrs)?;
        let blind = issue_cred(&mut rng, &pp, &isk, &ipk, &cred_req)?;
        let cred = receive_cred_2(&pp, &ipk, &state, &blind, &cred_req)?;

        let pres_ctx = b"presentation context";
        let pres = show_cred(&mut rng, &pp, &ipk, &vpk, &cred, pres_ctx);

        assert!(verify_cred_show(&pp, &vsk, &vpk, &pres, pres_ctx));

        Ok(())
    }

    #[test]
    fn test_full_flow() -> Result<(), AkvacError> {
        let mut rng = StdRng::seed_from_u64(12345);
        let n = 3;

        // Setup
        let pp = akvac_setup(&mut rng, n);
        assert_eq!(pp.saga_params.g_vec.len(), n + 2);

        // Issuer & Verifier keygen
        let (isk, ipk) = issuer_keygen(&mut rng, &pp);
        let (vsk, vpk) = verifier_keygen(&mut rng, &pp, &isk, &ipk)?;
        assert_eq!(vpk.x_1_to_n.len(), n);
        assert!(vpk.x_0 != Point::zero());
        assert!(vpk.z_0 != Point::zero());

        // Client request (receive_cred_1)
        let attrs = rand_attrs(&mut rng, n);
        let (state, cred_req) = receive_cred_1(&mut rng, &pp, &ipk, &vpk, &attrs)?;
        assert_eq!(state.attrs.len(), n);
        assert!(state.bar_x0_point != Point::zero());
        assert!(state.bar_z0_point != Point::zero());
        assert_eq!(cred_req.c_j_vec.len(), n + 2);

        // Issuer issues blind credential
        let blind = issue_cred(&mut rng, &pp, &isk, &ipk, &cred_req)?;
        assert!(blind.bar_u != Point::zero());
        assert!(blind.bar_v != Point::zero());

        // Client finalizes
        let cred = receive_cred_2(&pp, &ipk, &state, &blind, &cred_req)?;
        assert!(cred.u != Point::zero());
        assert!(cred.v != Point::zero());
        assert_eq!(cred.attrs, attrs);

        // Show and verify
        let pres_ctx = b"demo-context-123";
        let pres = show_cred(&mut rng, &pp, &ipk, &vpk, &cred, pres_ctx);
        assert!(verify_cred_show(&pp, &vsk, &vpk, &pres, pres_ctx));

        Ok(())
    }

    #[test]
    fn test_wrong_attr_length() {
        let mut rng = StdRng::seed_from_u64(7);
        let n = 2;

        let pp = akvac_setup(&mut rng, n);
        let (isk, ipk) = issuer_keygen(&mut rng, &pp);
        let (_vsk, vpk) = verifier_keygen(&mut rng, &pp, &isk, &ipk).unwrap();

        // Wrong length (n-1)
        let attrs = rand_attrs(&mut rng, n - 1);
        let err = receive_cred_1(&mut rng, &pp, &ipk, &vpk, &attrs).unwrap_err();

        match err {
            AkvacError::LengthMismatch { expected, got } => {
                assert_eq!(expected, n);
                assert_eq!(got, n - 1);
            }
            _ => panic!("expected LengthMismatch, got {err:?}"),
        }
    }

    #[test]
    fn test_tampered_cj_rejected() -> Result<(), AkvacError> {
        let mut rng = StdRng::seed_from_u64(99);
        let n = 2;

        let pp = akvac_setup(&mut rng, n);
        let (isk, ipk) = issuer_keygen(&mut rng, &pp);
        let (_vsk, vpk) = verifier_keygen(&mut rng, &pp, &isk, &ipk)?;

        let attrs = rand_attrs(&mut rng, n);
        let (_state, mut cred_req) = receive_cred_1(&mut rng, &pp, &ipk, &vpk, &attrs)?;

        // Tamper one C_j to break the SAGA verification
        cred_req.c_j_vec[0] = cred_req.c_j_vec[0] + pp.g;

        // The issuer should reject
        let result = issue_cred(&mut rng, &pp, &isk, &ipk, &cred_req);
        assert!(result.is_err());

        Ok(())
    }

    #[test]
    fn test_wrong_context_rejected() -> Result<(), AkvacError> {
        let mut rng = StdRng::seed_from_u64(4242);
        let n = 3;

        let pp = akvac_setup(&mut rng, n);
        let (isk, ipk) = issuer_keygen(&mut rng, &pp);
        let (vsk, vpk) = verifier_keygen(&mut rng, &pp, &isk, &ipk)?;

        let attrs = rand_attrs(&mut rng, n);
        let (state, cred_req) = receive_cred_1(&mut rng, &pp, &ipk, &vpk, &attrs)?;
        let blind = issue_cred(&mut rng, &pp, &isk, &ipk, &cred_req)?;
        let cred = receive_cred_2(&pp, &ipk, &state, &blind, &cred_req)?;

        // Show with one context
        let pres_ctx = b"correct-context";
        let pres = show_cred(&mut rng, &pp, &ipk, &vpk, &cred, pres_ctx);

        // Verify with different context should fail
        let wrong_ctx = b"wrong-context";
        assert!(!verify_cred_show(&pp, &vsk, &vpk, &pres, wrong_ctx));

        // Verify with correct context should pass
        assert!(verify_cred_show(&pp, &vsk, &vpk, &pres, pres_ctx));

        Ok(())
    }
}
