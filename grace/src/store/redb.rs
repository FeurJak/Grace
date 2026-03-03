//! Redb-backed persistent store implementation.
//!
//! This module provides a persistent store implementation using [redb](https://docs.rs/redb),
//! a pure-Rust embedded database with ACID transactions.
//!
//! # Features
//!
//! - **Persistent**: Data survives process restarts
//! - **ACID transactions**: Atomic, consistent, isolated, durable operations
//! - **Pure Rust**: No external C dependencies
//! - **Thread-safe**: Safe for concurrent access
//!
//! # Usage
//!
//! ```ignore
//! use grace::store::{RedbStore, Store, StoreKey};
//!
//! let store = RedbStore::open("/path/to/grace.redb")?;
//!
//! // Store encrypted blobs
//! store.put(&StoreKey::entity(1), &encrypted_blob)?;
//!
//! // Retrieve later
//! let blob = store.get(&StoreKey::entity(1))?;
//! ```

use std::path::Path;
use std::sync::Arc;

use redb::{Database, ReadableTable, TableDefinition};

use super::{EncryptedBlob, Store, StoreError, StoreKey};

/// Table definition for storing encrypted blobs.
/// Key: string (StoreKey), Value: bytes (serialized EncryptedBlob)
const BLOBS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("blobs");

/// A persistent store backed by redb.
///
/// This store provides durable, ACID-compliant storage for encrypted blobs.
/// It's suitable for production use where data persistence is required.
#[derive(Clone)]
pub struct RedbStore {
    db: Arc<Database>,
}

impl RedbStore {
    /// Open or create a redb database at the given path.
    ///
    /// If the database doesn't exist, it will be created.
    /// If it exists, it will be opened and validated.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let db = Database::create(path.as_ref())
            .map_err(|e| StoreError::Unavailable(format!("failed to open database: {}", e)))?;

        // Ensure the table exists
        let write_txn = db
            .begin_write()
            .map_err(|e| StoreError::Unavailable(format!("failed to begin transaction: {}", e)))?;
        {
            // Opening the table creates it if it doesn't exist
            let _ = write_txn.open_table(BLOBS_TABLE).map_err(|e| {
                StoreError::Unavailable(format!("failed to open/create table: {}", e))
            })?;
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Unavailable(format!("failed to commit: {}", e)))?;

        Ok(Self { db: Arc::new(db) })
    }

    /// Open a redb database in memory (for testing).
    ///
    /// Data will be lost when the database is dropped.
    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let db = Database::builder()
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(|e| {
                StoreError::Unavailable(format!("failed to create in-memory db: {}", e))
            })?;

        let write_txn = db
            .begin_write()
            .map_err(|e| StoreError::Unavailable(format!("failed to begin transaction: {}", e)))?;
        {
            let _ = write_txn.open_table(BLOBS_TABLE).map_err(|e| {
                StoreError::Unavailable(format!("failed to open/create table: {}", e))
            })?;
        }
        write_txn
            .commit()
            .map_err(|e| StoreError::Unavailable(format!("failed to commit: {}", e)))?;

        Ok(Self { db: Arc::new(db) })
    }

    /// Serialize an EncryptedBlob to bytes.
    fn serialize_blob(blob: &EncryptedBlob) -> Result<Vec<u8>, StoreError> {
        // Simple format: nonce(12) || ciphertext_len(4) || ciphertext
        let mut data = Vec::with_capacity(12 + 4 + blob.ciphertext.len());
        data.extend_from_slice(&blob.nonce);
        data.extend_from_slice(&(blob.ciphertext.len() as u32).to_le_bytes());
        data.extend_from_slice(&blob.ciphertext);
        Ok(data)
    }

    /// Deserialize bytes to an EncryptedBlob.
    fn deserialize_blob(data: &[u8]) -> Result<EncryptedBlob, StoreError> {
        if data.len() < 16 {
            return Err(StoreError::DeserializationFailed(
                "blob too short".to_string(),
            ));
        }

        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&data[0..12]);

        let ciphertext_len = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;

        if data.len() != 16 + ciphertext_len {
            return Err(StoreError::DeserializationFailed(
                "blob length mismatch".to_string(),
            ));
        }

        let ciphertext = data[16..].to_vec();

        Ok(EncryptedBlob { ciphertext, nonce })
    }
}

impl Store for RedbStore {
    fn put(&self, key: &StoreKey, blob: &EncryptedBlob) -> Result<(), StoreError> {
        let data = Self::serialize_blob(blob)?;

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StoreError::WriteFailed(format!("failed to begin transaction: {}", e)))?;

        {
            let mut table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| StoreError::WriteFailed(format!("failed to open table: {}", e)))?;

            table
                .insert(key.as_str(), data.as_slice())
                .map_err(|e| StoreError::WriteFailed(format!("failed to insert: {}", e)))?;
        }

        write_txn
            .commit()
            .map_err(|e| StoreError::WriteFailed(format!("failed to commit: {}", e)))?;

        Ok(())
    }

    fn get(&self, key: &StoreKey) -> Result<EncryptedBlob, StoreError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StoreError::ReadFailed(format!("failed to begin transaction: {}", e)))?;

        let table = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| StoreError::ReadFailed(format!("failed to open table: {}", e)))?;

        let value = table
            .get(key.as_str())
            .map_err(|e| StoreError::ReadFailed(format!("failed to get: {}", e)))?
            .ok_or_else(|| StoreError::NotFound(key.to_string()))?;

        Self::deserialize_blob(value.value())
    }

    fn delete(&self, key: &StoreKey) -> Result<(), StoreError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| StoreError::WriteFailed(format!("failed to begin transaction: {}", e)))?;

        {
            let mut table = write_txn
                .open_table(BLOBS_TABLE)
                .map_err(|e| StoreError::WriteFailed(format!("failed to open table: {}", e)))?;

            // Remove returns Option, we don't care if it existed
            let _ = table.remove(key.as_str());
        }

        write_txn
            .commit()
            .map_err(|e| StoreError::WriteFailed(format!("failed to commit: {}", e)))?;

        Ok(())
    }

    fn exists(&self, key: &StoreKey) -> Result<bool, StoreError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StoreError::ReadFailed(format!("failed to begin transaction: {}", e)))?;

        let table = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| StoreError::ReadFailed(format!("failed to open table: {}", e)))?;

        let value = table
            .get(key.as_str())
            .map_err(|e| StoreError::ReadFailed(format!("failed to get: {}", e)))?;

        Ok(value.is_some())
    }

    fn list(&self, prefix: &str) -> Result<Vec<StoreKey>, StoreError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| StoreError::ReadFailed(format!("failed to begin transaction: {}", e)))?;

        let table = read_txn
            .open_table(BLOBS_TABLE)
            .map_err(|e| StoreError::ReadFailed(format!("failed to open table: {}", e)))?;

        let mut keys = Vec::new();

        // Iterate through all entries and filter by prefix
        let iter = table
            .iter()
            .map_err(|e| StoreError::ReadFailed(format!("failed to iterate: {}", e)))?;

        for entry in iter {
            let entry = entry
                .map_err(|e| StoreError::ReadFailed(format!("failed to read entry: {}", e)))?;
            let key = entry.0.value();
            if key.starts_with(prefix) {
                keys.push(StoreKey::new(key.to_string()));
            }
        }

        Ok(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn make_blob(data: &[u8]) -> EncryptedBlob {
        EncryptedBlob {
            ciphertext: data.to_vec(),
            nonce: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        }
    }

    #[test]
    fn test_redb_store_crud() {
        let store = RedbStore::open_in_memory().unwrap();

        let key = StoreKey::new("test-key");
        let blob = make_blob(b"hello world");

        // Put
        store.put(&key, &blob).unwrap();
        assert!(store.exists(&key).unwrap());

        // Get
        let retrieved = store.get(&key).unwrap();
        assert_eq!(retrieved.ciphertext, blob.ciphertext);
        assert_eq!(retrieved.nonce, blob.nonce);

        // Delete
        store.delete(&key).unwrap();
        assert!(!store.exists(&key).unwrap());

        // Get after delete
        let result = store.get(&key);
        assert!(matches!(result, Err(StoreError::NotFound(_))));
    }

    #[test]
    fn test_redb_store_list() {
        let store = RedbStore::open_in_memory().unwrap();

        let blob = make_blob(b"data");

        store.put(&StoreKey::entity(1), &blob).unwrap();
        store.put(&StoreKey::entity(2), &blob).unwrap();
        store.put(&StoreKey::entity(3), &blob).unwrap();
        store.put(&StoreKey::domain("main"), &blob).unwrap();
        store.put(&StoreKey::wrapped_key(), &blob).unwrap();

        // List entities
        let entities = store.list("entity:").unwrap();
        assert_eq!(entities.len(), 3);

        // List domains
        let domains = store.list("domain:").unwrap();
        assert_eq!(domains.len(), 1);

        // List all
        let all = store.list("").unwrap();
        assert_eq!(all.len(), 5);
    }

    #[test]
    fn test_redb_store_persistence() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("test.redb");

        let key = StoreKey::new("persistent-key");
        let blob = make_blob(b"persistent data");

        // Write and close
        {
            let store = RedbStore::open(&db_path).unwrap();
            store.put(&key, &blob).unwrap();
        }

        // Reopen and verify
        {
            let store = RedbStore::open(&db_path).unwrap();
            let retrieved = store.get(&key).unwrap();
            assert_eq!(retrieved.ciphertext, blob.ciphertext);
        }
    }

    #[test]
    fn test_redb_store_overwrite() {
        let store = RedbStore::open_in_memory().unwrap();

        let key = StoreKey::new("key");
        let blob1 = make_blob(b"first");
        let blob2 = make_blob(b"second");

        store.put(&key, &blob1).unwrap();
        store.put(&key, &blob2).unwrap();

        let retrieved = store.get(&key).unwrap();
        assert_eq!(retrieved.ciphertext, b"second");
    }

    #[test]
    fn test_redb_store_delete_nonexistent() {
        let store = RedbStore::open_in_memory().unwrap();

        // Delete non-existent key should not error
        let result = store.delete(&StoreKey::new("nonexistent"));
        assert!(result.is_ok());
    }

    #[test]
    fn test_redb_store_large_blob() {
        let store = RedbStore::open_in_memory().unwrap();

        let key = StoreKey::new("large");
        let large_data = vec![42u8; 1024 * 1024]; // 1 MiB
        let blob = make_blob(&large_data);

        store.put(&key, &blob).unwrap();
        let retrieved = store.get(&key).unwrap();
        assert_eq!(retrieved.ciphertext.len(), 1024 * 1024);
    }

    #[test]
    fn test_redb_store_clone_shares_db() {
        let store1 = RedbStore::open_in_memory().unwrap();
        let store2 = store1.clone();

        let key = StoreKey::new("shared");
        let blob = make_blob(b"shared data");

        // Write via store1
        store1.put(&key, &blob).unwrap();

        // Read via store2
        let retrieved = store2.get(&key).unwrap();
        assert_eq!(retrieved.ciphertext, blob.ciphertext);
    }
}
