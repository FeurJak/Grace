//! Core cryptographic primitives for the Grace toolkit.
//!
//! This crate provides:
//! - **SAGA**: BBS-style MAC scheme with hierarchical credentials
//! - **MKVAC**: Multi-Key Verifiable Anonymous Credentials
//! - **Gated-KEM**: Credential-gated Key Encapsulation Mechanism

pub mod gated_kem;
pub mod mkvac;
pub mod saga;

// Re-export commonly used types from grace-common
pub use grace_common::{smul, Point, PointExt, Scalar, ScalarExt};
