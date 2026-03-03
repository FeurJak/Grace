//! Storage trait for persisting encrypted cryptographic materials.
//!
//! The store is responsible for persisting and retrieving encrypted blobs.
//! All encryption/decryption happens outside the store using the master key
//! from the KMS.
//!
//! # Storage Model
//!
//! Materials are organized by type and identifier:
//! - `domain:{id}` - Domain state (master keys, associations, etc.)
//! - `entity:{id}` - Entity credentials and secrets
//! - `wrapped_key` - The KMS-wrapped master key
//!
//! # Implementation Notes
//!
//! Implementors should ensure:
//! - Atomic writes (no partial updates)
//! - Consistent reads (no torn reads)
//! - Durability appropriate for the use case
//!
//! # Implementations
//!
//! - [`MemoryStore`]: In-memory store for testing (NOT persistent)
//! - [`MerkleStore`]: Merkle tree-backed store with audit proofs (requires `merkle-store` feature)
//! - [`RedbStore`]: Persistent embedded database (requires `redb-store` feature)

#[cfg(feature = "merkle-store")]
pub mod merkle;

#[cfg(feature = "redb-store")]
pub mod redb;

#[cfg(feature = "merkle-store")]
pub use merkle::{Hash, MerkleProof, MerkleStore};

#[cfg(feature = "redb-store")]
pub use self::redb::RedbStore;

use thiserror::Error;

/// Errors that can occur during store operations.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("item not found: {0}")]
    NotFound(String),

    #[error("item already exists: {0}")]
    AlreadyExists(String),

    #[error("write failed: {0}")]
    WriteFailed(String),

    #[error("read failed: {0}")]
    ReadFailed(String),

    #[error("serialization failed: {0}")]
    SerializationFailed(String),

    #[error("deserialization failed: {0}")]
    DeserializationFailed(String),

    #[error("store unavailable: {0}")]
    Unavailable(String),

    #[error("internal error: {0}")]
    Internal(String),
}

/// A unique key for storing items.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct StoreKey(String);

impl StoreKey {
    /// Create a new store key.
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    /// Key for the wrapped master key.
    pub fn wrapped_key() -> Self {
        Self::new("wrapped_key")
    }

    /// Key for a domain's encrypted state.
    pub fn domain(id: impl std::fmt::Display) -> Self {
        Self::new(format!("domain:{}", id))
    }

    /// Key for an entity's encrypted credentials.
    pub fn entity(id: u64) -> Self {
        Self::new(format!("entity:{}", id))
    }

    /// Get the raw key string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// An encrypted blob stored in the store.
///
/// Contains the ciphertext and the nonce used for encryption.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct EncryptedBlob {
    /// The encrypted data.
    pub ciphertext: Vec<u8>,
    /// The nonce/IV used for encryption (12 bytes for ChaCha20-Poly1305).
    pub nonce: [u8; 12],
}

/// Storage trait for persisting encrypted materials.
///
/// # Sync vs Async
///
/// This trait provides synchronous methods. For async implementations,
/// enable the `async` feature and implement [`AsyncStore`] instead.
pub trait Store {
    /// Store an encrypted blob.
    ///
    /// Overwrites any existing value at the key.
    fn put(&self, key: &StoreKey, blob: &EncryptedBlob) -> Result<(), StoreError>;

    /// Retrieve an encrypted blob.
    ///
    /// Returns `StoreError::NotFound` if the key doesn't exist.
    fn get(&self, key: &StoreKey) -> Result<EncryptedBlob, StoreError>;

    /// Delete an item.
    ///
    /// Returns `Ok(())` even if the key didn't exist.
    fn delete(&self, key: &StoreKey) -> Result<(), StoreError>;

    /// Check if a key exists.
    fn exists(&self, key: &StoreKey) -> Result<bool, StoreError>;

    /// List all keys matching a prefix.
    fn list(&self, prefix: &str) -> Result<Vec<StoreKey>, StoreError>;
}

/// Async storage trait (requires `async` feature).
#[cfg(feature = "async")]
#[async_trait::async_trait]
pub trait AsyncStore: Send + Sync {
    /// Store an encrypted blob.
    async fn put(&self, key: &StoreKey, blob: &EncryptedBlob) -> Result<(), StoreError>;

    /// Retrieve an encrypted blob.
    async fn get(&self, key: &StoreKey) -> Result<EncryptedBlob, StoreError>;

    /// Delete an item.
    async fn delete(&self, key: &StoreKey) -> Result<(), StoreError>;

    /// Check if a key exists.
    async fn exists(&self, key: &StoreKey) -> Result<bool, StoreError>;

    /// List all keys matching a prefix.
    async fn list(&self, prefix: &str) -> Result<Vec<StoreKey>, StoreError>;
}

/// A simple in-memory store for testing purposes.
///
/// **WARNING**: This store is not persistent. Data is lost when dropped.
#[derive(Default)]
pub struct MemoryStore {
    data: std::sync::RwLock<std::collections::HashMap<String, EncryptedBlob>>,
}

impl MemoryStore {
    /// Create a new empty memory store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Store for MemoryStore {
    fn put(&self, key: &StoreKey, blob: &EncryptedBlob) -> Result<(), StoreError> {
        let mut data = self
            .data
            .write()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        data.insert(key.0.clone(), blob.clone());
        Ok(())
    }

    fn get(&self, key: &StoreKey) -> Result<EncryptedBlob, StoreError> {
        let data = self
            .data
            .read()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        data.get(&key.0)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(key.0.clone()))
    }

    fn delete(&self, key: &StoreKey) -> Result<(), StoreError> {
        let mut data = self
            .data
            .write()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        data.remove(&key.0);
        Ok(())
    }

    fn exists(&self, key: &StoreKey) -> Result<bool, StoreError> {
        let data = self
            .data
            .read()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(data.contains_key(&key.0))
    }

    fn list(&self, prefix: &str) -> Result<Vec<StoreKey>, StoreError> {
        let data = self
            .data
            .read()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(data
            .keys()
            .filter(|k| k.starts_with(prefix))
            .map(|k| StoreKey::new(k.clone()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_store_crud() {
        let store = MemoryStore::new();
        let key = StoreKey::new("test");
        let blob = EncryptedBlob {
            ciphertext: vec![1, 2, 3],
            nonce: [0u8; 12],
        };

        // Put
        store.put(&key, &blob).unwrap();
        assert!(store.exists(&key).unwrap());

        // Get
        let retrieved = store.get(&key).unwrap();
        assert_eq!(retrieved.ciphertext, blob.ciphertext);

        // Delete
        store.delete(&key).unwrap();
        assert!(!store.exists(&key).unwrap());
    }

    #[test]
    fn test_memory_store_list() {
        let store = MemoryStore::new();
        let blob = EncryptedBlob {
            ciphertext: vec![],
            nonce: [0u8; 12],
        };

        store.put(&StoreKey::entity(1), &blob).unwrap();
        store.put(&StoreKey::entity(2), &blob).unwrap();
        store.put(&StoreKey::domain("main"), &blob).unwrap();

        let entities = store.list("entity:").unwrap();
        assert_eq!(entities.len(), 2);

        let domains = store.list("domain:").unwrap();
        assert_eq!(domains.len(), 1);
    }

    #[test]
    fn test_store_key_formats() {
        assert_eq!(StoreKey::wrapped_key().as_str(), "wrapped_key");
        assert_eq!(StoreKey::domain("main").as_str(), "domain:main");
        assert_eq!(StoreKey::entity(42).as_str(), "entity:42");
    }
}
