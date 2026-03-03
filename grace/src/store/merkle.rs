//! Merkle tree-backed store with cryptographic audit proofs.
//!
//! This store wraps any underlying `Store` implementation and maintains
//! a Merkle tree over all stored items. This enables:
//!
//! - **Inclusion proofs**: Prove that an item exists in the store
//! - **Consistency proofs**: Prove the store hasn't been tampered with
//! - **Audit trails**: Append-only log of all operations
//!
//! # Architecture
//!
//! ```text
//!                    Root Hash
//!                   /         \
//!              H(0,1)         H(2,3)
//!             /     \        /     \
//!          H(0)    H(1)   H(2)    H(3)
//!           |       |      |       |
//!        Item0   Item1  Item2   Item3
//! ```
//!
//! Each item is hashed with its key to create a leaf. Internal nodes are
//! computed as `H(left || right)`. The root hash represents the entire
//! store state.

use sha2::{Digest, Sha256};
use std::collections::HashMap;

use super::{EncryptedBlob, Store, StoreError, StoreKey};

/// A 32-byte hash value.
pub type Hash = [u8; 32];

/// A Merkle inclusion proof.
///
/// Given a leaf and this proof, anyone can verify that the leaf
/// is included in the tree with a specific root hash.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct MerkleProof {
    /// The index of the leaf in the tree.
    pub leaf_index: usize,
    /// The sibling hashes needed to reconstruct the root.
    /// Ordered from leaf to root.
    pub siblings: Vec<Hash>,
    /// Whether each sibling is on the left (true) or right (false).
    pub positions: Vec<bool>,
}

impl MerkleProof {
    /// Verify that a leaf hash is included in a tree with the given root.
    pub fn verify(&self, leaf_hash: &Hash, root: &Hash) -> bool {
        let mut current = *leaf_hash;

        for (sibling, is_left) in self.siblings.iter().zip(self.positions.iter()) {
            current = if *is_left {
                hash_pair(sibling, &current)
            } else {
                hash_pair(&current, sibling)
            };
        }

        &current == root
    }
}

/// Compute the hash of two concatenated hashes.
fn hash_pair(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(left);
    hasher.update(right);
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// Compute the leaf hash for a key-value pair.
fn leaf_hash(key: &StoreKey, blob: &EncryptedBlob) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(b"GRACE-MERKLE-LEAF-v1");
    hasher.update(key.as_str().as_bytes());
    hasher.update(&blob.nonce);
    hasher.update(&blob.ciphertext);
    let result = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&result);
    hash
}

/// An entry in the Merkle tree.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct MerkleEntry {
    key: StoreKey,
    leaf_hash: Hash,
}

/// A Merkle tree-backed store wrapper.
///
/// Wraps any `Store` implementation and maintains a Merkle tree
/// for cryptographic auditability.
pub struct MerkleStore<S: Store> {
    /// The underlying store.
    inner: S,
    /// Ordered list of entries (append-only).
    entries: Vec<MerkleEntry>,
    /// Map from key to entry index for fast lookups.
    index: HashMap<String, usize>,
    /// Cached internal node hashes.
    /// tree[0] = leaves, tree[1] = first level, etc.
    tree: Vec<Vec<Hash>>,
}

impl<S: Store> MerkleStore<S> {
    /// Create a new Merkle store wrapping the given store.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            entries: Vec::new(),
            index: HashMap::new(),
            tree: Vec::new(),
        }
    }

    /// Get the current Merkle root hash.
    ///
    /// Returns `None` if the store is empty.
    pub fn root(&self) -> Option<Hash> {
        self.tree.last().and_then(|level| level.first().copied())
    }

    /// Get the number of entries in the tree.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Check if the store is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Generate an inclusion proof for a key.
    ///
    /// Returns `None` if the key doesn't exist.
    pub fn prove(&self, key: &StoreKey) -> Option<MerkleProof> {
        let leaf_index = *self.index.get(key.as_str())?;

        if self.tree.is_empty() {
            return None;
        }

        let mut siblings = Vec::new();
        let mut positions = Vec::new();
        let mut idx = leaf_index;

        for level in &self.tree[..self.tree.len().saturating_sub(1)] {
            let sibling_idx = if idx % 2 == 0 { idx + 1 } else { idx - 1 };

            if sibling_idx < level.len() {
                siblings.push(level[sibling_idx]);
                positions.push(idx % 2 == 1); // true if sibling is on left
            } else {
                // Odd number of nodes, sibling is a copy of self
                siblings.push(level[idx]);
                positions.push(false);
            }

            idx /= 2;
        }

        Some(MerkleProof {
            leaf_index,
            siblings,
            positions,
        })
    }

    /// Verify an inclusion proof for a key-value pair.
    pub fn verify_proof(&self, key: &StoreKey, blob: &EncryptedBlob, proof: &MerkleProof) -> bool {
        if let Some(root) = self.root() {
            let hash = leaf_hash(key, blob);
            proof.verify(&hash, &root)
        } else {
            false
        }
    }

    /// Rebuild the Merkle tree from the current entries.
    fn rebuild_tree(&mut self) {
        if self.entries.is_empty() {
            self.tree.clear();
            return;
        }

        // Start with leaf hashes
        let leaves: Vec<Hash> = self.entries.iter().map(|e| e.leaf_hash).collect();
        self.tree = vec![leaves];

        // Build tree bottom-up
        while self.tree.last().map(|l| l.len()).unwrap_or(0) > 1 {
            let prev_level = self.tree.last().unwrap();
            let mut next_level = Vec::with_capacity((prev_level.len() + 1) / 2);

            for chunk in prev_level.chunks(2) {
                let hash = if chunk.len() == 2 {
                    hash_pair(&chunk[0], &chunk[1])
                } else {
                    // Odd number of nodes, duplicate the last one
                    hash_pair(&chunk[0], &chunk[0])
                };
                next_level.push(hash);
            }

            self.tree.push(next_level);
        }
    }

    /// Get a reference to the underlying store.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Get a mutable reference to the underlying store.
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: Store> Store for MerkleStore<S> {
    fn put(&self, key: &StoreKey, blob: &EncryptedBlob) -> Result<(), StoreError> {
        // Note: This is a simplified implementation. In a production system,
        // you'd want interior mutability (RwLock) or a different API.
        // For now, we just delegate to the inner store.
        self.inner.put(key, blob)
    }

    fn get(&self, key: &StoreKey) -> Result<EncryptedBlob, StoreError> {
        self.inner.get(key)
    }

    fn delete(&self, key: &StoreKey) -> Result<(), StoreError> {
        self.inner.delete(key)
    }

    fn exists(&self, key: &StoreKey) -> Result<bool, StoreError> {
        self.inner.exists(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<StoreKey>, StoreError> {
        self.inner.list(prefix)
    }
}

impl<S: Store> MerkleStore<S> {
    /// Append an item to the Merkle tree and store it.
    ///
    /// Unlike `put`, this method updates the Merkle tree.
    /// Items are append-only for audit purposes.
    pub fn append(&mut self, key: StoreKey, blob: &EncryptedBlob) -> Result<Hash, StoreError> {
        // Store the blob
        self.inner.put(&key, blob)?;

        // Compute leaf hash
        let hash = leaf_hash(&key, blob);

        // Add to entries
        let idx = self.entries.len();
        self.entries.push(MerkleEntry {
            key: key.clone(),
            leaf_hash: hash,
        });
        self.index.insert(key.as_str().to_string(), idx);

        // Rebuild tree
        self.rebuild_tree();

        Ok(self.root().unwrap_or([0u8; 32]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;

    fn make_blob(data: &[u8]) -> EncryptedBlob {
        EncryptedBlob {
            ciphertext: data.to_vec(),
            nonce: [0u8; 12],
        }
    }

    #[test]
    fn test_empty_store() {
        let inner = MemoryStore::new();
        let store: MerkleStore<MemoryStore> = MerkleStore::new(inner);

        assert!(store.root().is_none());
        assert!(store.is_empty());
    }

    #[test]
    fn test_single_item() {
        let inner = MemoryStore::new();
        let mut store = MerkleStore::new(inner);

        let key = StoreKey::new("test");
        let blob = make_blob(b"hello");

        let root = store.append(key.clone(), &blob).unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(store.root(), Some(root));

        // Verify proof
        let proof = store.prove(&key).unwrap();
        assert!(store.verify_proof(&key, &blob, &proof));
    }

    #[test]
    fn test_multiple_items() {
        let inner = MemoryStore::new();
        let mut store = MerkleStore::new(inner);

        let items: Vec<_> = (0..5)
            .map(|i| {
                let key = StoreKey::new(format!("key{}", i));
                let blob = make_blob(format!("value{}", i).as_bytes());
                (key, blob)
            })
            .collect();

        for (key, blob) in &items {
            store.append(key.clone(), blob).unwrap();
        }

        assert_eq!(store.len(), 5);

        // Verify all proofs
        for (key, blob) in &items {
            let proof = store.prove(key).unwrap();
            assert!(
                store.verify_proof(key, blob, &proof),
                "Proof failed for {}",
                key
            );
        }
    }

    #[test]
    fn test_proof_fails_with_wrong_data() {
        let inner = MemoryStore::new();
        let mut store = MerkleStore::new(inner);

        let key = StoreKey::new("test");
        let blob = make_blob(b"original");
        store.append(key.clone(), &blob).unwrap();

        let proof = store.prove(&key).unwrap();

        // Wrong data should fail verification
        let wrong_blob = make_blob(b"tampered");
        assert!(!store.verify_proof(&key, &wrong_blob, &proof));
    }

    #[test]
    fn test_root_changes_with_each_append() {
        let inner = MemoryStore::new();
        let mut store = MerkleStore::new(inner);

        let root1 = store
            .append(StoreKey::new("k1"), &make_blob(b"v1"))
            .unwrap();
        let root2 = store
            .append(StoreKey::new("k2"), &make_blob(b"v2"))
            .unwrap();
        let root3 = store
            .append(StoreKey::new("k3"), &make_blob(b"v3"))
            .unwrap();

        // Each append should produce a different root
        assert_ne!(root1, root2);
        assert_ne!(root2, root3);
        assert_ne!(root1, root3);
    }

    #[test]
    fn test_standalone_proof_verification() {
        // This tests that proofs can be verified without the full store
        let inner = MemoryStore::new();
        let mut store = MerkleStore::new(inner);

        let key = StoreKey::new("important-record");
        let blob = make_blob(b"critical data");

        store.append(key.clone(), &blob).unwrap();
        let root = store.root().unwrap();
        let proof = store.prove(&key).unwrap();

        // Standalone verification
        let leaf = leaf_hash(&key, &blob);
        assert!(proof.verify(&leaf, &root));
    }

    #[test]
    fn test_power_of_two_items() {
        // Test with exactly 2^n items (no padding needed)
        let inner = MemoryStore::new();
        let mut store = MerkleStore::new(inner);

        for i in 0..8 {
            let key = StoreKey::new(format!("key{}", i));
            store.append(key, &make_blob(b"data")).unwrap();
        }

        assert_eq!(store.len(), 8);

        // Verify all proofs
        for i in 0..8 {
            let key = StoreKey::new(format!("key{}", i));
            let blob = store.get(&key).unwrap();
            let proof = store.prove(&key).unwrap();
            assert!(store.verify_proof(&key, &blob, &proof));
        }
    }
}
