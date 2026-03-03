//! Error types for the ERS module.

use thiserror::Error;

/// Errors that can occur in the ERS module.
#[derive(Debug, Error)]
pub enum ErsError {
    #[error("entity not found: {0}")]
    EntityNotFound(String),

    #[error("entity already exists: {0}")]
    EntityAlreadyExists(String),

    #[error("entity revoked: {0}")]
    EntityRevoked(String),

    #[error("association already exists between {0} and {1}")]
    AssociationAlreadyExists(String, String),

    #[error("invalid attestation: {reason}")]
    InvalidAttestation { reason: String },

    #[error("invalid signature")]
    InvalidSignature,

    #[error("invalid nonce: expected {expected}, got {got}")]
    InvalidNonce { expected: u64, got: u64 },

    #[error("decryption failed: {reason}")]
    DecryptionFailed { reason: String },

    #[error("encryption failed: {reason}")]
    EncryptionFailed { reason: String },

    #[error("header verification failed: {reason}")]
    HeaderVerificationFailed { reason: String },

    #[error("credential refresh failed: {reason}")]
    CredentialRefreshFailed { reason: String },

    #[error("credential is stale and needs refresh")]
    StaleCredential,

    #[error("policy error: {0}")]
    PolicyError(String),

    #[error("gated kem error: {0}")]
    GatedKemError(#[from] grace_crypto::gated_kem::GatedKemError),

    #[error("internal error: {0}")]
    InternalError(String),
}
