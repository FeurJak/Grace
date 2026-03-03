//! Credential types for the AKVAC scheme.

use grace_common::{Point, Scalar};

use crate::saga::nizk::Presentation as SagaPresentation;

use super::nizk::{IssProof, ReqProof, ShowProof};

/// State maintained by the user during credential issuance.
#[derive(Clone)]
pub struct ReceiveCredState {
    /// Blinding factor s.
    pub s: Scalar,
    /// Blinding factor for X_0.
    pub bar_x0: Scalar,
    /// Blinded X_0 point.
    pub bar_x0_point: Point,
    /// Blinded Z_0 point.
    pub bar_z0_point: Point,
    /// The user's attributes.
    pub attrs: Vec<Scalar>,
}

impl std::fmt::Debug for ReceiveCredState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveCredState")
            .field("num_attrs", &self.attrs.len())
            .finish()
    }
}

/// Credential request sent to the issuer.
#[derive(Clone, Debug)]
pub struct CredentialRequest {
    /// SAGA presentation of the verifier's MAC.
    pub saga_pres: SagaPresentation,
    /// Commitments C_1..C_{n+2}.
    pub c_j_vec: Vec<Point>,
    /// Blinded X_0.
    pub bar_x0: Point,
    /// Blinded Z_0.
    pub bar_z0: Point,
    /// Commitment to attributes: C_attr = sum_j a_j * X_j + s * G.
    pub c_attr: Point,
    /// NIZK proof of correct request formation.
    pub nizk: ReqProof,
}

/// Blind credential returned by the issuer.
#[derive(Clone, Debug)]
pub struct BlindCredential {
    /// Blinded U component.
    pub bar_u: Point,
    /// Blinded V component.
    pub bar_v: Point,
    /// NIZK proof of correct issuance.
    pub nizk: IssProof,
}

/// Final credential held by the user.
#[derive(Clone)]
pub struct Credential {
    /// U component of the credential.
    pub u: Point,
    /// V component of the credential.
    pub v: Point,
    /// The user's attributes.
    pub attrs: Vec<Scalar>,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("num_attrs", &self.attrs.len())
            .finish()
    }
}

/// Credential presentation shown to the verifier.
#[derive(Clone, Debug)]
pub struct Presentation {
    /// Randomized U component.
    pub tilde_u: Point,
    /// Z value for verification equation.
    pub z: Point,
    /// Commitment to V.
    pub c_v: Point,
    /// Commitments C_1..C_n to attributes.
    pub c_j_vec: Vec<Point>,
    /// NIZK proof (cmzcpzshow).
    pub nizk: ShowProof,
}
