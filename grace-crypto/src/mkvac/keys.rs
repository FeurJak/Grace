//! Key types for the AKVAC scheme.

use grace_common::{Point, Scalar};

use crate::saga::{
    bbs_saga::{PublicKey as SagaPK, SecretKey as SagaSK},
    mac::Tag,
};

/// AKVAC issuer secret key material.
#[derive(Clone)]
pub struct IssuerSecret {
    /// SAGA secret key for MAC operations.
    pub saga_sk: SagaSK,
    /// Secret scalar e for blinding.
    pub e: Scalar,
}

impl std::fmt::Debug for IssuerSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerSecret")
            .field("saga_sk", &"[REDACTED]")
            .field("e", &"[REDACTED]")
            .finish()
    }
}

/// AKVAC issuer public key material.
#[derive(Clone, Debug)]
pub struct IssuerPublic {
    /// SAGA public key.
    pub saga_pk: SagaPK,
    /// E = e * G (public commitment to e).
    pub g_e: Point,
}

/// AKVAC verifier secret key material.
#[derive(Clone)]
pub struct VerifierSecret {
    /// Secret scalars x_0..x_n.
    pub x_0_to_x_n: Vec<Scalar>,
}

impl std::fmt::Debug for VerifierSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifierSecret")
            .field("num_secrets", &self.x_0_to_x_n.len())
            .finish()
    }
}

/// AKVAC verifier public key material.
#[derive(Clone, Debug)]
pub struct VerifierPublic {
    /// Public keys X_1..X_n = x_i * G.
    pub x_1_to_n: Vec<Point>,
    /// X_0 = x_0 * G + nu * E.
    pub x_0: Point,
    /// Z_0 = nu * G.
    pub z_0: Point,
    /// tau: SAGA MAC over (X_1..X_n, X_0, Z_0).
    pub tau: Tag,
}
