//! High-level Domain API with integrated storage and KMS.
//!
//! This module provides a user-friendly API for managing Grace domains,
//! with optional persistence via the `Store` and `Kms` traits.
//!
//! # Architecture
//!
//! ```text
//! ┌──────────────────────────────────────────────────────────────┐
//! │                      DomainHandle<S>                          │
//! │  ┌────────────────────┐  ┌─────────────────────────────────┐ │
//! │  │      Domain        │  │      Storage Context            │ │
//! │  │  - MasterKeyPair   │  │  - Store (Arc)                  │ │
//! │  │  - PublicParams    │  │  - MasterKey                    │ │
//! │  │  - Entity Graph    │  │  - Domain ID                    │ │
//! │  └────────────────────┘  └─────────────────────────────────┘ │
//! └──────────────────────────────────────────────────────────────┘
//!                              │
//!               ┌──────────────┼──────────────┐
//!               ▼              ▼              ▼
//!         Entity<S>       Entity<S>       Entity<S>
//! ```
//!
//! # Usage
//!
//! ## Creating a new domain with persistence
//!
//! ```ignore
//! use grace::domain::{DomainHandle, DomainBuilder};
//! use grace::{RedbStore, FileKms, Kms};
//!
//! let store = Arc::new(RedbStore::open("data/grace.redb")?);
//! let kms = FileKms::new("keys/master.key", "password")?;
//! let (master_key, _) = kms.generate_master_key()?;
//!
//! let domain = DomainBuilder::new()
//!     .with_store(store)
//!     .with_master_key(master_key)
//!     .with_num_attrs(2)
//!     .with_capacity(100)
//!     .create(&mut rng)?;
//! ```
//!
//! ## Loading an existing domain
//!
//! ```ignore
//! let domain = DomainBuilder::new()
//!     .with_store(store)
//!     .with_master_key(master_key)
//!     .load("main")?;
//! ```
//!
//! ## Registering entities through the domain
//!
//! ```ignore
//! let entity = domain.register_entity(&mut rng, &attrs)?;
//! ```

mod serialization;

use std::sync::{Arc, RwLock};

use rand_core::{CryptoRng, RngCore};
use thiserror::Error;

use crate::kms::MasterKey;
use crate::store::{Store, StoreError, StoreKey};
use crate::{sealed, SealError};
use grace_common::Scalar;
use grace_primitives::{
    AssociationAttestation, AssociationPolicy, Domain, EntityCredential, EntityHeader, EntityId,
    EntityMetadata, ErsError, RevocationResult,
};

pub use serialization::SerializableDomain;

use super::entity::{Entity, EntityError};

/// Errors that can occur in Domain operations.
#[derive(Debug, Error)]
pub enum DomainError {
    #[error("domain not found: {0}")]
    NotFound(String),

    #[error("domain already exists: {0}")]
    AlreadyExists(String),

    #[error("storage error: {0}")]
    Storage(#[from] StoreError),

    #[error("seal/unseal error: {0}")]
    Seal(#[from] SealError),

    #[error("domain error: {0}")]
    Domain(#[from] ErsError),

    #[error("entity error: {0}")]
    Entity(#[from] EntityError),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("no storage configured")]
    NoStorage,

    #[error("lock poisoned")]
    LockPoisoned,

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
}

/// Storage context for domain persistence.
struct StorageContext<S: Store> {
    store: Arc<S>,
    master_key: MasterKey,
    domain_id: String,
}

/// A handle to a Grace domain with optional persistent storage.
///
/// The handle wraps a `Domain` and provides thread-safe access with
/// automatic persistence support.
///
/// # Type Parameters
///
/// - `S`: The store implementation (e.g., `RedbStore`, `MemoryStore`)
pub struct DomainHandle<S: Store = crate::store::MemoryStore> {
    /// The underlying domain (behind RwLock for interior mutability).
    pub(crate) domain: RwLock<Domain>,

    /// Optional storage context.
    storage: Option<StorageContext<S>>,

    /// Whether the domain has unsaved changes.
    dirty: RwLock<bool>,
}

impl<S: Store> DomainHandle<S> {
    /// Get the domain ID (if persistent).
    pub fn id(&self) -> Option<&str> {
        self.storage.as_ref().map(|s| s.domain_id.as_str())
    }

    /// Check if the domain has persistence configured.
    pub fn has_storage(&self) -> bool {
        self.storage.is_some()
    }

    /// Check if the domain has unsaved changes.
    pub fn is_dirty(&self) -> bool {
        *self.dirty.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Get the number of registered entities.
    pub fn num_entities(&self) -> Result<usize, DomainError> {
        let domain = self.domain.read().map_err(|_| DomainError::LockPoisoned)?;
        Ok(domain.num_entities())
    }

    /// Check if an entity is registered.
    pub fn has_entity(&self, entity_id: EntityId) -> Result<bool, DomainError> {
        let domain = self.domain.read().map_err(|_| DomainError::LockPoisoned)?;
        Ok(domain.has_entity(entity_id))
    }

    /// Check if an entity is revoked.
    pub fn is_revoked(&self, entity_id: EntityId) -> Result<bool, DomainError> {
        let domain = self.domain.read().map_err(|_| DomainError::LockPoisoned)?;
        Ok(domain.is_revoked(entity_id))
    }

    /// Get the current revocation epoch.
    pub fn revocation_epoch(&self) -> Result<u64, DomainError> {
        let domain = self.domain.read().map_err(|_| DomainError::LockPoisoned)?;
        Ok(domain.revocation_epoch())
    }

    /// Check if an association exists.
    pub fn has_association(&self, from: EntityId, to: EntityId) -> Result<bool, DomainError> {
        let domain = self.domain.read().map_err(|_| DomainError::LockPoisoned)?;
        Ok(domain.has_association(from, to))
    }

    /// Register a new entity and return an Entity handle.
    ///
    /// The entity will share the same storage context as the domain.
    pub fn register_entity<R: RngCore + CryptoRng>(
        self: &Arc<Self>,
        rng: &mut R,
        attrs: &[Scalar],
    ) -> Result<Entity<S>, DomainError> {
        let credential = {
            let mut domain = self.domain.write().map_err(|_| DomainError::LockPoisoned)?;
            let cred = domain.register_entity(rng, attrs)?;
            *self.dirty.write().map_err(|_| DomainError::LockPoisoned)? = true;
            cred
        };

        let credential_epoch = self.revocation_epoch()?;

        // Create entity with same storage as domain
        let entity = if let Some(storage) = &self.storage {
            Entity::new_with_storage(
                credential,
                attrs.to_vec(),
                credential_epoch,
                storage.store.clone(),
                storage.master_key.clone(),
                Arc::clone(self),
            )
        } else {
            Entity::new_ephemeral(
                credential,
                attrs.to_vec(),
                credential_epoch,
                Arc::clone(self),
            )
        };

        // Auto-save entity if storage configured
        let mut entity = entity;
        if entity.has_storage() {
            entity.save(rng)?;
        }

        Ok(entity)
    }

    /// Create a header for an entity.
    pub fn create_header<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        credential: &EntityCredential,
        policy: AssociationPolicy,
        metadata: &EntityMetadata,
    ) -> Result<EntityHeader, DomainError> {
        let domain = self.domain.read().map_err(|_| DomainError::LockPoisoned)?;
        domain
            .create_header(rng, credential, policy, metadata)
            .map_err(DomainError::Domain)
    }

    /// Decrypt a header.
    pub fn decrypt_header(
        &self,
        credential: &EntityCredential,
        header: &EntityHeader,
    ) -> Result<(EntityId, EntityMetadata, [u8; 32], [u8; 64]), DomainError> {
        let domain = self.domain.read().map_err(|_| DomainError::LockPoisoned)?;
        domain
            .decrypt_header(credential, header)
            .map_err(DomainError::Domain)
    }

    /// Process an attestation.
    pub fn process_attestation(
        &self,
        attestation: &AssociationAttestation,
    ) -> Result<(), DomainError> {
        let mut domain = self.domain.write().map_err(|_| DomainError::LockPoisoned)?;
        domain.process_attestation(attestation)?;
        *self.dirty.write().map_err(|_| DomainError::LockPoisoned)? = true;
        Ok(())
    }

    /// Refresh an entity's credential.
    pub fn refresh_credential<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        credential: &EntityCredential,
        attrs: &[Scalar],
    ) -> Result<EntityCredential, DomainError> {
        let mut domain = self.domain.write().map_err(|_| DomainError::LockPoisoned)?;
        domain
            .refresh_credential(rng, credential, attrs)
            .map_err(DomainError::Domain)
    }

    /// Revoke an entity.
    pub fn revoke_entity(
        &self,
        entity_id: EntityId,
        reason: Option<String>,
    ) -> Result<RevocationResult, DomainError> {
        let mut domain = self.domain.write().map_err(|_| DomainError::LockPoisoned)?;
        let result = domain.revoke_entity(entity_id, reason)?;
        *self.dirty.write().map_err(|_| DomainError::LockPoisoned)? = true;
        Ok(result)
    }

    /// Save the domain to persistent storage.
    pub fn save<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Result<(), DomainError> {
        let storage = self.storage.as_ref().ok_or(DomainError::NoStorage)?;
        let domain = self.domain.read().map_err(|_| DomainError::LockPoisoned)?;

        let serializable = SerializableDomain::from_domain(&domain)?;
        let blob = sealed::seal(&serializable, &storage.master_key, rng)?;
        storage
            .store
            .put(&StoreKey::domain(&storage.domain_id), &blob)?;

        *self.dirty.write().map_err(|_| DomainError::LockPoisoned)? = false;
        Ok(())
    }

    /// Save if there are unsaved changes.
    pub fn save_if_dirty<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Result<(), DomainError> {
        if self.is_dirty() {
            self.save(rng)?;
        }
        Ok(())
    }

    /// Get a reference to the store (if configured).
    pub fn store(&self) -> Option<&Arc<S>> {
        self.storage.as_ref().map(|s| &s.store)
    }

    /// Get the master key (if configured).
    pub(crate) fn master_key(&self) -> Option<&MasterKey> {
        self.storage.as_ref().map(|s| &s.master_key)
    }
}

/// Builder for creating or loading domains.
pub struct DomainBuilder<S: Store = crate::store::MemoryStore> {
    store: Option<Arc<S>>,
    master_key: Option<MasterKey>,
    domain_id: String,
    num_attrs: usize,
    capacity: usize,
    ephemeral: bool,
}

impl DomainBuilder<crate::store::MemoryStore> {
    /// Create a new domain builder.
    pub fn new() -> Self {
        Self {
            store: None,
            master_key: None,
            domain_id: "default".to_string(),
            num_attrs: 2,
            capacity: 100,
            ephemeral: false,
        }
    }
}

impl Default for DomainBuilder<crate::store::MemoryStore> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Store> DomainBuilder<S> {
    /// Configure the store for persistence.
    pub fn with_store<S2: Store>(self, store: Arc<S2>) -> DomainBuilder<S2> {
        DomainBuilder {
            store: Some(store),
            master_key: self.master_key,
            domain_id: self.domain_id,
            num_attrs: self.num_attrs,
            capacity: self.capacity,
            ephemeral: false,
        }
    }

    /// Configure the master key for encryption.
    pub fn with_master_key(mut self, key: MasterKey) -> Self {
        self.master_key = Some(key);
        self.ephemeral = false;
        self
    }

    /// Set the domain ID (for storage key).
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.domain_id = id.into();
        self
    }

    /// Set the number of attributes per credential.
    pub fn with_num_attrs(mut self, num: usize) -> Self {
        self.num_attrs = num;
        self
    }

    /// Set the initial capacity (expected number of entities).
    pub fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }

    /// Mark this domain as ephemeral (no persistence).
    pub fn ephemeral(mut self) -> Self {
        self.ephemeral = true;
        self.store = None;
        self.master_key = None;
        self
    }

    /// Create a new domain.
    pub fn create<R: RngCore + CryptoRng>(
        self,
        rng: &mut R,
    ) -> Result<Arc<DomainHandle<S>>, DomainError> {
        let domain = Domain::new(rng, self.num_attrs, self.capacity)?;

        let storage = if self.ephemeral {
            None
        } else {
            match (self.store, self.master_key) {
                (Some(store), Some(master_key)) => Some(StorageContext {
                    store,
                    master_key,
                    domain_id: self.domain_id,
                }),
                (None, None) => None,
                _ => {
                    return Err(DomainError::InvalidConfig(
                        "both store and master_key must be provided, or neither".to_string(),
                    ))
                }
            }
        };

        let handle = Arc::new(DomainHandle {
            domain: RwLock::new(domain),
            storage,
            dirty: RwLock::new(true),
        });

        // Auto-save if storage configured
        if handle.has_storage() {
            handle.save(rng)?;
        }

        Ok(handle)
    }

    /// Load an existing domain from storage.
    pub fn load(self, domain_id: &str) -> Result<Arc<DomainHandle<S>>, DomainError> {
        let store = self.store.ok_or(DomainError::NoStorage)?;
        let master_key = self.master_key.ok_or(DomainError::NoStorage)?;

        let blob = store
            .get(&StoreKey::domain(domain_id))
            .map_err(|e| match e {
                StoreError::NotFound(_) => DomainError::NotFound(domain_id.to_string()),
                other => DomainError::Storage(other),
            })?;

        let serializable: SerializableDomain = sealed::unseal(&blob, &master_key)?;
        let domain = serializable.into_domain()?;

        Ok(Arc::new(DomainHandle {
            domain: RwLock::new(domain),
            storage: Some(StorageContext {
                store,
                master_key,
                domain_id: domain_id.to_string(),
            }),
            dirty: RwLock::new(false),
        }))
    }

    /// Check if a domain exists in storage.
    pub fn exists(&self, domain_id: &str) -> Result<bool, DomainError> {
        let store = self.store.as_ref().ok_or(DomainError::NoStorage)?;
        store
            .exists(&StoreKey::domain(domain_id))
            .map_err(DomainError::Storage)
    }

    /// Load or create a domain.
    pub fn load_or_create<R: RngCore + CryptoRng>(
        self,
        rng: &mut R,
    ) -> Result<Arc<DomainHandle<S>>, DomainError> {
        let domain_id = self.domain_id.clone();

        if self.exists(&domain_id)? {
            self.load(&domain_id)
        } else {
            self.create(rng)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;
    use crate::InsecureMemoryKms;
    use crate::Kms;
    use grace_common::ScalarExt;
    use rand::SeedableRng;

    fn random_attrs(rng: &mut (impl RngCore + CryptoRng)) -> Vec<Scalar> {
        vec![Scalar::rand(rng), Scalar::rand(rng)]
    }

    #[test]
    fn test_ephemeral_domain() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);

        let domain = DomainBuilder::new()
            .ephemeral()
            .with_num_attrs(2)
            .create(&mut rng)
            .unwrap();

        assert!(!domain.has_storage());
        assert_eq!(domain.num_entities().unwrap(), 0);
    }

    #[test]
    fn test_domain_with_persistence() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        let domain = DomainBuilder::new()
            .with_store(store.clone())
            .with_master_key(master_key.clone())
            .with_id("test-domain")
            .with_num_attrs(2)
            .create(&mut rng)
            .unwrap();

        assert!(domain.has_storage());
        assert!(!domain.is_dirty()); // Should be saved

        // Verify it's in storage
        let exists = store.exists(&StoreKey::domain("test-domain")).unwrap();
        assert!(exists);
    }

    #[test]
    fn test_domain_load() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        // Create domain
        let domain = DomainBuilder::new()
            .with_store(store.clone())
            .with_master_key(master_key.clone())
            .with_id("load-test")
            .create(&mut rng)
            .unwrap();

        // Register an entity
        let attrs = random_attrs(&mut rng);
        let _entity = domain.register_entity(&mut rng, &attrs).unwrap();
        domain.save(&mut rng).unwrap();

        // Load domain
        let loaded = DomainBuilder::new()
            .with_store(store)
            .with_master_key(master_key)
            .load("load-test")
            .unwrap();

        assert_eq!(loaded.num_entities().unwrap(), 1);
        assert!(!loaded.is_dirty());
    }

    #[test]
    fn test_register_entity_through_domain() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        let domain = DomainBuilder::new()
            .with_store(store.clone())
            .with_master_key(master_key)
            .create(&mut rng)
            .unwrap();

        let attrs = random_attrs(&mut rng);
        let entity = domain.register_entity(&mut rng, &attrs).unwrap();

        // Entity should have storage
        assert!(entity.has_storage());
        assert!(!entity.is_dirty()); // Auto-saved

        // Entity should be in the domain
        assert!(domain.has_entity(entity.id()).unwrap());

        // Entity should be in storage
        let exists = store.exists(&StoreKey::entity(entity.id_raw())).unwrap();
        assert!(exists);
    }

    #[test]
    fn test_domain_not_found() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        let result = DomainBuilder::new()
            .with_store(store)
            .with_master_key(master_key)
            .load("nonexistent");

        assert!(matches!(result, Err(DomainError::NotFound(_))));
    }

    #[test]
    fn test_load_or_create() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        // First call creates
        let domain1 = DomainBuilder::new()
            .with_store(store.clone())
            .with_master_key(master_key.clone())
            .with_id("auto-domain")
            .load_or_create(&mut rng)
            .unwrap();

        let attrs = random_attrs(&mut rng);
        let _entity = domain1.register_entity(&mut rng, &attrs).unwrap();
        domain1.save(&mut rng).unwrap();

        // Second call loads
        let domain2 = DomainBuilder::new()
            .with_store(store)
            .with_master_key(master_key)
            .with_id("auto-domain")
            .load_or_create(&mut rng)
            .unwrap();

        assert_eq!(domain2.num_entities().unwrap(), 1);
    }
}
