//! High-level Entity API with integrated storage and KMS.
//!
//! This module provides a user-friendly API for managing Grace entities,
//! with optional persistence via the `Store` and `Kms` traits.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────┐
//! │                  Entity                      │
//! │  ┌─────────────────┐  ┌──────────────────┐  │
//! │  │ EntityCredential │  │  Storage Context │  │
//! │  │  - SigningKey    │  │  - Store (Arc)   │  │
//! │  │  - UserCredential│  │  - MasterKey     │  │
//! │  └─────────────────┘  └──────────────────┘  │
//! └─────────────────────────────────────────────┘
//! ```
//!
//! # Usage
//!
//! ## Creating a new entity with persistence
//!
//! ```ignore
//! use grace::entity::{Entity, EntityBuilder};
//! use grace::{RedbStore, FileKms, Domain};
//!
//! let store = Arc::new(RedbStore::open("data/grace.redb")?);
//! let kms = FileKms::new("keys/master.key", "password")?;
//! let (master_key, _) = kms.generate_master_key()?;
//!
//! let entity = EntityBuilder::new()
//!     .with_store(store)
//!     .with_master_key(master_key)
//!     .register(&mut domain, &mut rng)?;
//!
//! // Entity is automatically saved
//! ```
//!
//! ## Loading an existing entity
//!
//! ```ignore
//! let entity = EntityBuilder::new()
//!     .with_store(store)
//!     .with_master_key(master_key)
//!     .load(entity_id)?;
//! ```
//!
//! ## Ephemeral entity (no persistence)
//!
//! ```ignore
//! let entity = EntityBuilder::new()
//!     .ephemeral()
//!     .register(&mut domain, &mut rng)?;
//! ```

mod serialization;

use std::sync::Arc;

use rand_core::{CryptoRng, RngCore};
use thiserror::Error;

use crate::domain::DomainHandle;
use crate::kms::MasterKey;
use crate::store::{Store, StoreError, StoreKey};
use crate::{sealed, SealError};
use grace_primitives::{
    AssociationAttestation, AssociationPolicy, Domain, EntityCredential, EntityHeader, EntityId,
    EntityMetadata, ErsError,
};

pub use serialization::SerializableCredential;

/// Errors that can occur in Entity operations.
#[derive(Debug, Error)]
pub enum EntityError {
    #[error("entity not found: {0}")]
    NotFound(u64),

    #[error("entity already exists: {0}")]
    AlreadyExists(u64),

    #[error("storage error: {0}")]
    Storage(#[from] StoreError),

    #[error("seal/unseal error: {0}")]
    Seal(#[from] SealError),

    #[error("domain error: {0}")]
    Domain(#[from] ErsError),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("no storage configured - call with_store() and with_master_key()")]
    NoStorage,

    #[error("invalid state: {0}")]
    InvalidState(String),
}

/// Storage context for entity persistence.
struct StorageContext<S: Store> {
    store: Arc<S>,
    master_key: MasterKey,
}

/// A Grace entity with optional persistent storage.
///
/// The entity wraps an `EntityCredential` and optionally a storage context
/// for automatic persistence. When created through a `DomainHandle`, the
/// entity maintains a reference to the domain for convenience methods.
///
/// # Type Parameters
///
/// - `S`: The store implementation (e.g., `RedbStore`, `MemoryStore`)
pub struct Entity<S: Store = crate::store::MemoryStore> {
    /// The underlying credential.
    credential: EntityCredential,

    /// Credential epoch when loaded/saved (for staleness detection).
    credential_epoch: u64,

    /// User attributes used during registration.
    attributes: Vec<grace_common::Scalar>,

    /// Optional storage context.
    storage: Option<StorageContext<S>>,

    /// Reference to the domain (if created through DomainHandle).
    domain: Option<Arc<DomainHandle<S>>>,

    /// Whether the entity has unsaved changes.
    dirty: bool,
}

impl<S: Store> Entity<S> {
    /// Create a new entity with storage (called by DomainHandle).
    pub(crate) fn new_with_storage(
        credential: EntityCredential,
        attributes: Vec<grace_common::Scalar>,
        credential_epoch: u64,
        store: Arc<S>,
        master_key: MasterKey,
        domain: Arc<DomainHandle<S>>,
    ) -> Self {
        Self {
            credential,
            credential_epoch,
            attributes,
            storage: Some(StorageContext { store, master_key }),
            domain: Some(domain),
            dirty: true,
        }
    }

    /// Create a new ephemeral entity (called by DomainHandle).
    pub(crate) fn new_ephemeral(
        credential: EntityCredential,
        attributes: Vec<grace_common::Scalar>,
        credential_epoch: u64,
        domain: Arc<DomainHandle<S>>,
    ) -> Self {
        Self {
            credential,
            credential_epoch,
            attributes,
            storage: None,
            domain: Some(domain),
            dirty: true,
        }
    }

    /// Get the entity's unique identifier.
    pub fn id(&self) -> EntityId {
        self.credential.entity_id()
    }

    /// Get the raw entity ID as u64.
    pub fn id_raw(&self) -> u64 {
        self.credential.entity_id().0
    }

    /// Get a reference to the underlying credential.
    pub fn credential(&self) -> &EntityCredential {
        &self.credential
    }

    /// Get the credential epoch.
    pub fn credential_epoch(&self) -> u64 {
        self.credential_epoch
    }

    /// Check if the entity has unsaved changes.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Check if the entity has persistence configured.
    pub fn has_storage(&self) -> bool {
        self.storage.is_some()
    }

    /// Check if the entity has a domain reference.
    pub fn has_domain(&self) -> bool {
        self.domain.is_some()
    }

    /// Get a reference to the domain handle (if available).
    pub fn domain(&self) -> Option<&Arc<DomainHandle<S>>> {
        self.domain.as_ref()
    }

    /// Create a header advertising this entity.
    pub fn create_header<R: RngCore + CryptoRng>(
        &self,
        domain: &Domain,
        rng: &mut R,
        policy: AssociationPolicy,
        metadata: &EntityMetadata,
    ) -> Result<EntityHeader, EntityError> {
        domain
            .create_header(rng, &self.credential, policy, metadata)
            .map_err(EntityError::Domain)
    }

    /// Decrypt a header and return the sender's info.
    ///
    /// Returns (sender_id, metadata, shared_secret, signature).
    pub fn decrypt_header(
        &self,
        domain: &Domain,
        header: &EntityHeader,
    ) -> Result<(EntityId, EntityMetadata, [u8; 32], [u8; 64]), EntityError> {
        domain
            .decrypt_header(&self.credential, header)
            .map_err(EntityError::Domain)
    }

    /// Create an attestation for another entity.
    pub fn create_attestation(
        &mut self,
        target_id: EntityId,
        target_header_signature: [u8; 64],
    ) -> AssociationAttestation {
        self.dirty = true;
        self.credential
            .secret
            .create_attestation(target_id, target_header_signature)
    }

    /// Refresh the credential after attestations or revocations.
    pub fn refresh<R: RngCore + CryptoRng>(
        &mut self,
        domain: &mut Domain,
        rng: &mut R,
    ) -> Result<(), EntityError> {
        let new_cred = domain.refresh_credential(rng, &self.credential, &self.attributes)?;
        self.credential = new_cred;
        self.credential_epoch = domain.revocation_epoch();
        self.dirty = true;
        Ok(())
    }

    /// Save the entity to persistent storage.
    ///
    /// Returns an error if no storage is configured.
    pub fn save<R: RngCore + CryptoRng>(&mut self, rng: &mut R) -> Result<(), EntityError> {
        let storage = self.storage.as_ref().ok_or(EntityError::NoStorage)?;

        let serializable = SerializableCredential::from_credential(
            &self.credential,
            &self.attributes,
            self.credential_epoch,
        )?;

        let blob = sealed::seal(&serializable, &storage.master_key, rng)?;
        storage.store.put(&StoreKey::entity(self.id_raw()), &blob)?;

        self.dirty = false;
        Ok(())
    }

    /// Save the entity if it has unsaved changes.
    pub fn save_if_dirty<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
    ) -> Result<(), EntityError> {
        if self.dirty {
            self.save(rng)?;
        }
        Ok(())
    }

    /// Get a reference to the store (if configured).
    pub fn store(&self) -> Option<&Arc<S>> {
        self.storage.as_ref().map(|s| &s.store)
    }
}

/// Builder for creating or loading entities.
///
/// # Examples
///
/// ## Register a new entity through a DomainHandle (recommended)
///
/// ```ignore
/// let entity = EntityBuilder::new()
///     .with_domain(domain.clone())
///     .with_attributes(&[attr1, attr2])
///     .register(&mut rng)?;
/// ```
///
/// ## Register with explicit storage (without DomainHandle)
///
/// ```ignore
/// let entity = EntityBuilder::new()
///     .with_store(store)
///     .with_master_key(master_key)
///     .with_attributes(&[attr1, attr2])
///     .register_with_raw_domain(&mut domain, &mut rng)?;
/// ```
///
/// ## Load an existing entity with domain reference
///
/// ```ignore
/// let entity = EntityBuilder::new()
///     .with_domain(domain.clone())
///     .load(entity_id)?;
/// ```
///
/// ## Create an ephemeral entity
///
/// ```ignore
/// let entity = EntityBuilder::new()
///     .with_domain(domain.clone())
///     .ephemeral()
///     .register(&mut rng)?;
/// ```
pub struct EntityBuilder<S: Store = crate::store::MemoryStore> {
    store: Option<Arc<S>>,
    master_key: Option<MasterKey>,
    domain: Option<Arc<DomainHandle<S>>>,
    attributes: Vec<grace_common::Scalar>,
    ephemeral: bool,
}

impl EntityBuilder<crate::store::MemoryStore> {
    /// Create a new entity builder.
    pub fn new() -> Self {
        Self {
            store: None,
            master_key: None,
            domain: None,
            attributes: Vec::new(),
            ephemeral: false,
        }
    }
}

impl Default for EntityBuilder<crate::store::MemoryStore> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Store> EntityBuilder<S> {
    /// Configure a DomainHandle for the entity.
    ///
    /// This is the recommended way to create entities. The entity will
    /// inherit the storage configuration from the domain and maintain
    /// a reference to it for convenience methods.
    pub fn with_domain(mut self, domain: Arc<DomainHandle<S>>) -> Self {
        self.domain = Some(domain);
        self
    }

    /// Configure the store for persistence (explicit storage, without DomainHandle).
    pub fn with_store<S2: Store>(self, store: Arc<S2>) -> EntityBuilder<S2> {
        EntityBuilder {
            store: Some(store),
            master_key: self.master_key,
            domain: None,
            attributes: self.attributes,
            ephemeral: false,
        }
    }

    /// Configure the master key for encryption.
    pub fn with_master_key(mut self, key: MasterKey) -> Self {
        self.master_key = Some(key);
        self.ephemeral = false;
        self
    }

    /// Set the entity attributes.
    pub fn with_attributes(mut self, attrs: &[grace_common::Scalar]) -> Self {
        self.attributes = attrs.to_vec();
        self
    }

    /// Mark this entity as ephemeral (no persistence).
    ///
    /// When used with a DomainHandle, the entity will still have
    /// a domain reference but won't be persisted.
    pub fn ephemeral(mut self) -> Self {
        self.ephemeral = true;
        self.store = None;
        self.master_key = None;
        self
    }

    /// Register a new entity through the DomainHandle.
    ///
    /// This is the recommended way to create entities. The entity will:
    /// - Be registered with the domain
    /// - Inherit storage configuration from the domain (unless ephemeral)
    /// - Maintain a reference to the DomainHandle
    /// - Be automatically saved if storage is configured
    ///
    /// Requires `with_domain()` to be called first.
    pub fn register<R: RngCore + CryptoRng>(self, rng: &mut R) -> Result<Entity<S>, EntityError> {
        let domain = self
            .domain
            .ok_or_else(|| EntityError::InvalidState("no domain configured - call with_domain() first, or use register_with_raw_domain()".to_string()))?;

        // Register with the domain handle
        let credential = {
            let mut dom = domain
                .domain
                .write()
                .map_err(|_| EntityError::InvalidState("domain lock poisoned".to_string()))?;
            dom.register_entity(rng, &self.attributes)?
        };

        let credential_epoch = domain
            .revocation_epoch()
            .map_err(|e| EntityError::InvalidState(e.to_string()))?;

        // Determine storage context
        let storage = if self.ephemeral {
            None
        } else if domain.has_storage() {
            // Inherit storage from domain
            let store = domain.store().unwrap().clone();
            let master_key = domain
                .master_key()
                .ok_or_else(|| {
                    EntityError::InvalidState("domain has store but no master key".to_string())
                })?
                .clone();
            Some(StorageContext { store, master_key })
        } else {
            // No storage configured on domain, check explicit storage
            match (self.store, self.master_key) {
                (Some(store), Some(master_key)) => Some(StorageContext { store, master_key }),
                (None, None) => None,
                _ => {
                    return Err(EntityError::InvalidState(
                        "both store and master_key must be provided, or neither".to_string(),
                    ))
                }
            }
        };

        let mut entity = Entity {
            credential,
            credential_epoch,
            attributes: self.attributes,
            storage,
            domain: Some(domain),
            dirty: true,
        };

        // Auto-save if storage is configured
        if entity.has_storage() {
            entity.save(rng)?;
        }

        Ok(entity)
    }

    /// Register a new entity with a raw Domain (without DomainHandle).
    ///
    /// This is provided for backwards compatibility and cases where
    /// you don't want to use DomainHandle. The entity will NOT have
    /// a domain reference.
    ///
    /// If storage is configured, the entity is automatically saved.
    pub fn register_with_raw_domain<R: RngCore + CryptoRng>(
        self,
        domain: &mut Domain,
        rng: &mut R,
    ) -> Result<Entity<S>, EntityError> {
        let credential = domain.register_entity(rng, &self.attributes)?;
        let credential_epoch = domain.revocation_epoch();

        let storage = if self.ephemeral {
            None
        } else {
            match (self.store, self.master_key) {
                (Some(store), Some(master_key)) => Some(StorageContext { store, master_key }),
                (None, None) => None,
                _ => {
                    return Err(EntityError::InvalidState(
                        "both store and master_key must be provided, or neither".to_string(),
                    ))
                }
            }
        };

        let mut entity = Entity {
            credential,
            credential_epoch,
            attributes: self.attributes,
            storage,
            domain: None, // No DomainHandle reference when using raw domain
            dirty: true,
        };

        // Auto-save if storage is configured
        if entity.has_storage() {
            entity.save(rng)?;
        }

        Ok(entity)
    }

    /// Load an existing entity from storage.
    ///
    /// If a DomainHandle was configured via `with_domain()`, the loaded
    /// entity will maintain a reference to it. Otherwise, storage must
    /// be explicitly configured via `with_store()` and `with_master_key()`.
    pub fn load(self, entity_id: u64) -> Result<Entity<S>, EntityError> {
        // Determine storage context - prefer domain's storage if available
        let (store, master_key, domain) = if let Some(domain) = self.domain {
            if domain.has_storage() {
                let store = domain.store().unwrap().clone();
                let master_key = domain
                    .master_key()
                    .ok_or_else(|| {
                        EntityError::InvalidState("domain has store but no master key".to_string())
                    })?
                    .clone();
                (store, master_key, Some(domain))
            } else {
                return Err(EntityError::NoStorage);
            }
        } else {
            let store = self.store.ok_or(EntityError::NoStorage)?;
            let master_key = self.master_key.ok_or(EntityError::NoStorage)?;
            (store, master_key, None)
        };

        let blob = store
            .get(&StoreKey::entity(entity_id))
            .map_err(|e| match e {
                StoreError::NotFound(_) => EntityError::NotFound(entity_id),
                other => EntityError::Storage(other),
            })?;

        let serializable: SerializableCredential = sealed::unseal(&blob, &master_key)?;
        let (credential, attributes, credential_epoch) = serializable.into_credential()?;

        Ok(Entity {
            credential,
            credential_epoch,
            attributes,
            storage: Some(StorageContext { store, master_key }),
            domain,
            dirty: false,
        })
    }

    /// Check if an entity exists in storage.
    ///
    /// Uses the domain's storage if configured, otherwise explicit storage.
    pub fn exists(&self, entity_id: u64) -> Result<bool, EntityError> {
        let store = if let Some(domain) = &self.domain {
            domain.store().ok_or(EntityError::NoStorage)?
        } else {
            self.store.as_ref().ok_or(EntityError::NoStorage)?
        };
        store
            .exists(&StoreKey::entity(entity_id))
            .map_err(EntityError::Storage)
    }

    /// List all entity IDs in storage.
    ///
    /// Uses the domain's storage if configured, otherwise explicit storage.
    pub fn list_entities(&self) -> Result<Vec<u64>, EntityError> {
        let store = if let Some(domain) = &self.domain {
            domain.store().ok_or(EntityError::NoStorage)?
        } else {
            self.store.as_ref().ok_or(EntityError::NoStorage)?
        };
        let keys = store.list("entity:")?;

        let mut ids = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(id_str) = key.as_str().strip_prefix("entity:") {
                if let Ok(id) = id_str.parse::<u64>() {
                    ids.push(id);
                }
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }
}

/// Create an entity builder with a specific store type.
pub fn entity_builder<S: Store>() -> EntityBuilder<S> {
    EntityBuilder {
        store: None,
        master_key: None,
        domain: None,
        attributes: Vec::new(),
        ephemeral: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::DomainBuilder;
    use crate::store::MemoryStore;
    use crate::InsecureMemoryKms;
    use crate::Kms;
    use grace_common::ScalarExt;
    use rand::SeedableRng;

    fn setup_domain() -> Domain {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        Domain::new(&mut rng, 2, 10).unwrap()
    }

    fn random_attrs(
        rng: &mut (impl rand_core::RngCore + rand_core::CryptoRng),
    ) -> Vec<grace_common::Scalar> {
        vec![
            grace_common::Scalar::rand(rng),
            grace_common::Scalar::rand(rng),
        ]
    }

    // ==================== Tests using raw Domain (backwards compatibility) ====================

    #[test]
    fn test_ephemeral_entity_raw_domain() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let mut domain = setup_domain();
        let attrs = random_attrs(&mut rng);

        let entity = EntityBuilder::new()
            .ephemeral()
            .with_attributes(&attrs)
            .register_with_raw_domain(&mut domain, &mut rng)
            .unwrap();

        assert!(!entity.has_storage());
        assert!(!entity.has_domain());
        assert!(entity.id_raw() > 0);
    }

    #[test]
    fn test_entity_with_persistence_raw_domain() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let mut domain = setup_domain();
        let attrs = random_attrs(&mut rng);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        let entity = EntityBuilder::new()
            .with_store(store.clone())
            .with_master_key(master_key.clone())
            .with_attributes(&attrs)
            .register_with_raw_domain(&mut domain, &mut rng)
            .unwrap();

        assert!(entity.has_storage());
        assert!(!entity.has_domain());
        assert!(!entity.is_dirty()); // Should be saved

        // Verify it's in storage
        let exists = store.exists(&StoreKey::entity(entity.id_raw())).unwrap();
        assert!(exists);
    }

    #[test]
    fn test_entity_load_without_domain() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let mut domain = setup_domain();
        let attrs = random_attrs(&mut rng);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        // Register entity
        let entity = EntityBuilder::new()
            .with_store(store.clone())
            .with_master_key(master_key.clone())
            .with_attributes(&attrs)
            .register_with_raw_domain(&mut domain, &mut rng)
            .unwrap();

        let entity_id = entity.id_raw();

        // Load entity
        let loaded = EntityBuilder::new()
            .with_store(store)
            .with_master_key(master_key)
            .load(entity_id)
            .unwrap();

        assert_eq!(loaded.id_raw(), entity_id);
        assert!(!loaded.has_domain());
        assert!(!loaded.is_dirty());
    }

    #[test]
    fn test_entity_list_raw_domain() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let mut domain = setup_domain();

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        // Register multiple entities
        let builder = || {
            EntityBuilder::new()
                .with_store(store.clone())
                .with_master_key(master_key.clone())
                .with_attributes(&random_attrs(&mut rand::rngs::StdRng::seed_from_u64(99)))
        };

        let e1 = builder()
            .register_with_raw_domain(&mut domain, &mut rng)
            .unwrap();
        let e2 = builder()
            .register_with_raw_domain(&mut domain, &mut rng)
            .unwrap();
        let e3 = builder()
            .register_with_raw_domain(&mut domain, &mut rng)
            .unwrap();

        // List entities
        let ids = builder().list_entities().unwrap();
        assert_eq!(ids.len(), 3);
        assert!(ids.contains(&e1.id_raw()));
        assert!(ids.contains(&e2.id_raw()));
        assert!(ids.contains(&e3.id_raw()));
    }

    #[test]
    fn test_entity_not_found() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        let result = EntityBuilder::new()
            .with_store(store)
            .with_master_key(master_key)
            .load(999);

        assert!(matches!(result, Err(EntityError::NotFound(999))));
    }

    #[test]
    fn test_entity_attestation_marks_dirty() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let mut domain = setup_domain();
        let attrs = random_attrs(&mut rng);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        let mut entity = EntityBuilder::new()
            .with_store(store)
            .with_master_key(master_key)
            .with_attributes(&attrs)
            .register_with_raw_domain(&mut domain, &mut rng)
            .unwrap();

        assert!(!entity.is_dirty());

        // Create attestation marks entity as dirty
        let _ = entity.create_attestation(EntityId::new(999), [0u8; 64]);
        assert!(entity.is_dirty());

        // Save clears dirty flag
        entity.save(&mut rng).unwrap();
        assert!(!entity.is_dirty());
    }

    // ==================== Tests using DomainHandle (recommended API) ====================

    #[test]
    fn test_entity_with_domain_handle() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        // Create domain with storage
        let domain = DomainBuilder::new()
            .with_store(store.clone())
            .with_master_key(master_key)
            .with_id("test-domain")
            .create(&mut rng)
            .unwrap();

        let attrs = random_attrs(&mut rng);

        // Register entity through EntityBuilder with domain handle
        let entity = EntityBuilder::new()
            .with_domain(domain.clone())
            .with_attributes(&attrs)
            .register(&mut rng)
            .unwrap();

        assert!(entity.has_storage());
        assert!(entity.has_domain());
        assert!(!entity.is_dirty()); // Auto-saved

        // Verify entity is in storage
        let exists = store.exists(&StoreKey::entity(entity.id_raw())).unwrap();
        assert!(exists);

        // Verify domain reference
        assert!(Arc::ptr_eq(entity.domain().unwrap(), &domain));
    }

    #[test]
    fn test_ephemeral_entity_with_domain_handle() {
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

        // Create ephemeral entity (has domain but no storage)
        let entity = EntityBuilder::new()
            .with_domain(domain.clone())
            .ephemeral()
            .with_attributes(&attrs)
            .register(&mut rng)
            .unwrap();

        assert!(!entity.has_storage());
        assert!(entity.has_domain());

        // Entity should NOT be in storage
        let exists = store.exists(&StoreKey::entity(entity.id_raw())).unwrap();
        assert!(!exists);
    }

    #[test]
    fn test_entity_load_with_domain_handle() {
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

        // Register entity
        let entity = EntityBuilder::new()
            .with_domain(domain.clone())
            .with_attributes(&attrs)
            .register(&mut rng)
            .unwrap();

        let entity_id = entity.id_raw();

        // Load entity with domain handle
        let loaded = EntityBuilder::new()
            .with_domain(domain.clone())
            .load(entity_id)
            .unwrap();

        assert_eq!(loaded.id_raw(), entity_id);
        assert!(loaded.has_domain());
        assert!(!loaded.is_dirty());
        assert!(Arc::ptr_eq(loaded.domain().unwrap(), &domain));
    }

    #[test]
    fn test_entity_list_with_domain_handle() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        let domain = DomainBuilder::new()
            .with_store(store)
            .with_master_key(master_key)
            .create(&mut rng)
            .unwrap();

        // Register multiple entities
        let e1 = EntityBuilder::new()
            .with_domain(domain.clone())
            .with_attributes(&random_attrs(&mut rng))
            .register(&mut rng)
            .unwrap();
        let e2 = EntityBuilder::new()
            .with_domain(domain.clone())
            .with_attributes(&random_attrs(&mut rng))
            .register(&mut rng)
            .unwrap();
        let e3 = EntityBuilder::new()
            .with_domain(domain.clone())
            .with_attributes(&random_attrs(&mut rng))
            .register(&mut rng)
            .unwrap();

        // List entities using domain handle
        let ids = EntityBuilder::new()
            .with_domain(domain)
            .list_entities()
            .unwrap();

        assert_eq!(ids.len(), 3);
        assert!(ids.contains(&e1.id_raw()));
        assert!(ids.contains(&e2.id_raw()));
        assert!(ids.contains(&e3.id_raw()));
    }

    #[test]
    fn test_register_without_domain_fails() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let attrs = random_attrs(&mut rng);

        // Trying to register without domain should fail
        let result = EntityBuilder::new()
            .with_attributes(&attrs)
            .register(&mut rng);

        assert!(matches!(result, Err(EntityError::InvalidState(_))));
    }

    #[test]
    fn test_entity_exists_with_domain_handle() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);

        let store = Arc::new(MemoryStore::new());
        let kms = InsecureMemoryKms::new(&mut rng);
        let (master_key, _) = kms.generate_master_key().unwrap();

        let domain = DomainBuilder::new()
            .with_store(store)
            .with_master_key(master_key)
            .create(&mut rng)
            .unwrap();

        // Register an entity
        let entity = EntityBuilder::new()
            .with_domain(domain.clone())
            .with_attributes(&random_attrs(&mut rng))
            .register(&mut rng)
            .unwrap();

        // Check existence using domain handle
        let builder = EntityBuilder::new().with_domain(domain);
        assert!(builder.exists(entity.id_raw()).unwrap());
        assert!(!builder.exists(999).unwrap());
    }
}
