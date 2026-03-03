//! Error types for the SAGA scheme.

/// Convenience error type for SAGA operations.
#[derive(thiserror::Error, Debug)]
pub enum SAGAError {
    #[error("length mismatch: expected {expected}, got {got}")]
    LengthMismatch { expected: usize, got: usize },
    #[error("failed to invert scalar (x+e)=0 - resample e and retry")]
    NonInvertible,
    #[error("invalid NIZK proof")]
    InvalidProof,
    #[error("invalid hierarchy configuration: {reason}")]
    InvalidHierarchy { reason: String },
}
