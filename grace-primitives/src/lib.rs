//! Domain types for the Grace toolkit.
//!
//! This crate provides the Entity-Relationship Structure (ERS) module:
//! - Entity and association types
//! - Policy definitions
//! - Header and sealed payload structures
//! - Domain management

mod domain;
mod entity;
mod error;
mod header;
mod types;

pub use domain::Domain;
pub use entity::{EntityCredential, EntitySecret, Signature, SigningKey, VerifyingKey};
pub use error::ErsError;
pub use header::{DecryptedPayload, EntityHeader, EntityMetadata, SealedPayload};
pub use types::{
    AssociationAttestation, AssociationPolicy, EntityId, ErsVersion, RevocationInfo,
    RevocationResult,
};
