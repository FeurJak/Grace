//! Error types for the AKVAC scheme.

use crate::saga::SAGAError;

/// Errors that can occur in the AKVAC protocol.
#[derive(thiserror::Error, Debug)]
pub enum AkvacError {
    /// Length mismatch in input vectors.
    #[error("length mismatch: expected {expected}, got {got}")]
    LengthMismatch { expected: usize, got: usize },

    /// Underlying SAGA error.
    #[error("SAGA error: {0}")]
    Saga(#[from] SAGAError),

    /// Proof verification failed.
    #[error("proof verification failed: {reason}")]
    ProofVerificationFailed { reason: String },

    /// Invalid credential request.
    #[error("invalid credential request: {reason}")]
    InvalidRequest { reason: String },

    /// Invalid credential.
    #[error("invalid credential: {reason}")]
    InvalidCredential { reason: String },
}
