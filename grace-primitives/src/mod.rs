//! Entity-Relationship Structure (ERS) - Credential-Gated Association System
//!
//! This module implements an attribute-based access control system where:
//! - Instead of attributes, there are **entities** that form **associations**
//! - Access rights derive from the entity-relationship graph
//! - Associations are explicitly attested (not just claimed)
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────────┐
//! │                    Entity-Relationship Structure (ERS)                      │
//! ├─────────────────────────────────────────────────────────────────────────────┤
//! │                                                                             │
//! │  Domain                                                                     │
//! │    ├── PublicParams (gated_kem params)                                     │
//! │    ├── RootKey (MasterKeyPair)                                             │
//! │    ├── entity_keys: Map<EntityId, Ed25519PublicKey>                        │
//! │    └── associations: Set<(EntityId, EntityId)>                             │
//! │                                                                             │
//! │  EntityCredential                                                           │
//! │    ├── entity_id: EntityId                                                 │
//! │    ├── signing_key: Ed25519SigningKey                                      │
//! │    ├── verifying_key: Ed25519VerifyingKey                                  │
//! │    ├── gated_credential: UserCredential (for decapsulation)                │
//! │    └── attestations: Vec<AssociationAttestation>                           │
//! │                                                                             │
//! │  EntityHeader                                                               │
//! │    ├── entity_id: EntityId                                                 │
//! │    ├── ciphertext: gated_kem::Ciphertext (sealed shared secret)            │
//! │    ├── encrypted_metadata: Vec<u8>                                         │
//! │    └── signature: Ed25519Signature (signs metadata || shared_secret)       │
//! │                                                                             │
//! │  AssociationAttestation                                                     │
//! │    ├── attester_id: EntityId                                               │
//! │    ├── target_id: EntityId                                                 │
//! │    ├── target_signature: Ed25519Signature (from target's header)           │
//! │    ├── nonce: u64                                                          │
//! │    └── attester_signature: Ed25519Signature                                │
//! │                                                                             │
//! └─────────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Flow
//!
//! 1. **Domain Setup**: Create domain with public params and root key
//! 2. **Entity Registration**: Entity generates Ed25519 keypair, domain issues
//!    EntityCredential with self-key (can decrypt things targeted at self)
//! 3. **Header Creation**: Entity creates EntityHeader with association-policy
//!    specifying which entities can decrypt the sealed metadata
//! 4. **Header Decryption**: Target entity uses their credential to decrypt
//!    header, verifies signature, evaluates metadata
//! 5. **Attestation**: If target accepts, they create AssociationAttestation
//! 6. **Credential Refresh**: After domain acknowledges attestation, both
//!    entities can request updated credentials with new association-keys

mod domain;
mod entity;
mod error;
mod header;
mod types;

pub use domain::Domain;
pub use entity::{EntityCredential, EntitySecret};
pub use error::ErsError;
pub use header::{DecryptedPayload, EntityHeader, EntityMetadata, SealedPayload};
pub use types::{AssociationAttestation, AssociationPolicy, EntityId};
