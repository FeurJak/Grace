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
//! This facade crate re-exports the public API from all layers and provides
//! storage abstractions for secure persistence of cryptographic materials.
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
//! # Storage
//!
//! Grace provides trait-based abstractions for secure storage:
//!
//! - [`kms::Kms`]: Key Management Service for wrapping/unwrapping the master key
//! - [`store::Store`]: Persistent storage for encrypted materials
//! - [`sealed`]: Utilities for encrypting/decrypting data with the master key
//!
//! # Modules
//!
//! - [`saga`]: BBS-style MAC scheme with hierarchical credentials
//! - [`mkvac`]: Multi-Key Verifiable Anonymous Credentials
//! - [`gated_kem`]: Credential-gated Key Encapsulation Mechanism
//! - [`kms`]: Key Management Service abstractions
//! - [`store`]: Storage abstractions
//! - [`sealed`]: Encryption utilities

pub mod domain;
pub mod entity;
pub mod example;
pub mod kms;
pub mod sealed;
pub mod store;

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

// Re-export key storage types
pub use kms::{InsecureMemoryKms, Kms, KmsError, MasterKey, WrappedKey};
pub use sealed::{seal, seal_bytes, unseal, unseal_bytes, SealError};
pub use store::{EncryptedBlob, MemoryStore, Store, StoreError, StoreKey};

// Re-export entity types
pub use entity::{Entity, EntityBuilder, EntityError};

// Re-export domain types
pub use domain::{DomainBuilder, DomainError, DomainHandle, SerializableDomain};

// Re-export example functions
pub use example::{run_basic_example, run_complete_flow};

// Feature-gated re-exports
#[cfg(feature = "file-kms")]
pub use kms::FileKms;

#[cfg(feature = "merkle-store")]
pub use store::{Hash, MerkleProof, MerkleStore};

#[cfg(feature = "redb-store")]
pub use store::RedbStore;
