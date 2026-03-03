//! Serialization support for Domain.
//!
//! Note: Full Domain serialization is complex due to the MasterKeyPair
//! containing ML-KEM keys which aren't easily serializable. For now,
//! we serialize the essential state and rely on the domain being
//! recreated with the same parameters.
//!
//! TODO: Full serialization requires adding serde support to grace-crypto types.

use serde::{Deserialize, Serialize};

use super::DomainError;
use grace_primitives::{Domain, EntityId, RevocationInfo};

/// Serializable format version.
const FORMAT_VERSION: u8 = 1;

/// Serializable wrapper for Domain.
///
/// Note: This is a simplified serialization that captures the essential
/// state. Full serialization of MasterKeyPair requires additional work.
#[derive(Serialize, Deserialize)]
pub struct SerializableDomain {
    version: u8,
    /// Protocol version (ErsVersion is a tuple struct with single u32)
    protocol_version: u32,
    entity_keys: Vec<(u64, [u8; 32])>,
    entity_nonces: Vec<(u64, u64)>,
    associations: Vec<(u64, u64)>,
    next_entity_id: u64,
    num_attrs: usize,
    revoked_entities: Vec<SerializableRevocationInfo>,
    revocation_epoch: u64,
    credential_epochs: Vec<(u64, u64)>,
    // Master key material - we need to serialize this for full persistence
    master_key_seed: [u8; 32],
    initial_capacity: usize,
}

#[derive(Serialize, Deserialize)]
struct SerializableRevocationInfo {
    entity_id: u64,
    revoked_at_epoch: u64,
    reason: Option<String>,
}

impl SerializableDomain {
    /// Convert a Domain to serializable format.
    ///
    /// Note: This captures state but requires domain reconstruction.
    pub fn from_domain(domain: &Domain) -> Result<Self, DomainError> {
        // Serialize entity keys
        let entity_keys: Vec<_> = domain
            .entity_keys_iter()
            .map(|(id, key)| (id.0, key.to_bytes()))
            .collect();

        // Serialize entity nonces
        let entity_nonces: Vec<_> = domain
            .entity_nonces_iter()
            .map(|(id, nonce)| (id.0, *nonce))
            .collect();

        // Serialize associations
        let associations: Vec<_> = domain
            .associations_iter()
            .map(|(from, to)| (from.0, to.0))
            .collect();

        // Serialize revoked entities
        let revoked_entities: Vec<_> = domain
            .revoked_entities_iter()
            .map(|(_, info)| SerializableRevocationInfo {
                entity_id: info.entity_id.0,
                revoked_at_epoch: info.revoked_at_epoch,
                reason: info.reason.clone(),
            })
            .collect();

        // Serialize credential epochs
        let credential_epochs: Vec<_> = domain
            .credential_epochs_iter()
            .map(|(id, epoch)| (id.0, *epoch))
            .collect();

        // For now, we use a placeholder seed - full serialization requires
        // serializing the actual MasterKeyPair
        let master_key_seed = domain.master_seed();

        Ok(Self {
            version: FORMAT_VERSION,
            protocol_version: domain.version().0,
            entity_keys,
            entity_nonces,
            associations,
            next_entity_id: domain.next_entity_id(),
            num_attrs: domain.num_attrs(),
            revoked_entities,
            revocation_epoch: domain.revocation_epoch(),
            credential_epochs,
            master_key_seed,
            initial_capacity: domain.capacity(),
        })
    }

    /// Convert from serializable format back to Domain.
    pub fn into_domain(self) -> Result<Domain, DomainError> {
        if self.version != FORMAT_VERSION {
            return Err(DomainError::Serialization(format!(
                "unsupported format version: {}",
                self.version
            )));
        }

        // Reconstruct domain from seed
        Domain::from_serialized(
            self.master_key_seed,
            self.num_attrs,
            self.initial_capacity,
            self.next_entity_id,
            self.entity_keys,
            self.entity_nonces,
            self.associations,
            self.revoked_entities
                .into_iter()
                .map(|r| RevocationInfo {
                    entity_id: EntityId::new(r.entity_id),
                    revoked_at_epoch: r.revoked_at_epoch,
                    reason: r.reason,
                })
                .collect(),
            self.revocation_epoch,
            self.credential_epochs,
        )
        .map_err(|e| DomainError::Serialization(e.to_string()))
    }
}
