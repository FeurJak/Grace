//! Error types for the Credential-Gated KEM.

use crate::mkvac::AkvacError;
use crate::saga::SAGAError;

/// Errors that can occur in the Credential-Gated KEM.
#[derive(thiserror::Error, Debug)]
pub enum GatedKemError {
    /// Right not found in the system.
    #[error("right not found: {0}")]
    RightNotFound(String),

    /// Invalid credential presentation.
    #[error("invalid presentation: {reason}")]
    InvalidPresentation { reason: String },

    /// Decapsulation failed (no matching credential).
    #[error("decapsulation failed: no valid credential for target rights")]
    DecapsulationFailed,

    /// Invalid encapsulation.
    #[error("invalid encapsulation: {reason}")]
    InvalidEncapsulation { reason: String },

    /// Underlying MKVAC error.
    #[error("MKVAC error: {0}")]
    Mkvac(#[from] AkvacError),

    /// Underlying SAGA error.
    #[error("SAGA error: {0}")]
    Saga(#[from] SAGAError),

    /// Credential issuance failed.
    #[error("credential issuance failed: {reason}")]
    IssuanceFailed { reason: String },
}
