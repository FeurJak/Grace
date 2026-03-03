//! GRACE - Gated Relationships via Anonymous Credential Exchange
//!
//! Grace is a cryptographic toolkit for building privacy-preserving relationship
//! systems using anonymous credentials.
//!
//! # Architecture
//!
//! Grace is organized into three layers:
//!
//! - **grace-common**: Shared primitives (Point, Scalar, hash functions)
//! - **grace-crypto**: Core cryptographic schemes (SAGA, MKVAC, Gated-KEM)
//! - **grace-primitives**: Domain types (Entity, Policy, Header, Domain)
//!
//! This facade crate re-exports the public API from all layers.
//!
//! # Quick Start
//!
//! ```ignore
//! use grace::{Domain, EntityId, AssociationPolicy};
//!
//! // Create a new domain
//! let mut domain = Domain::new();
//!
//! // Register entities and form associations
//! // ...
//! ```
//!
//! # Modules
//!
//! - [`saga`]: BBS-style MAC scheme with hierarchical credentials
//! - [`mkvac`]: Multi-Key Verifiable Anonymous Credentials
//! - [`gated_kem`]: Credential-gated Key Encapsulation Mechanism

// Re-export cryptographic modules
pub use grace_crypto::{gated_kem, mkvac, saga};

// Re-export common primitives
pub use grace_common::{hash_to_scalar, smul, Point, PointExt, PointSerialize, Scalar, ScalarExt};

// Re-export domain types
pub use grace_primitives::{
    AssociationAttestation, AssociationPolicy, DecryptedPayload, Domain, EntityCredential,
    EntityHeader, EntityId, EntityMetadata, EntitySecret, ErsError, ErsVersion, RevocationInfo,
    RevocationResult, SealedPayload, Signature, SigningKey, VerifyingKey,
};
