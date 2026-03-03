//! Key Management Service (KMS) trait for secure key wrapping.
//!
//! The KMS is responsible for protecting a single master key that is used
//! to encrypt all cryptographic materials at rest. This provides:
//!
//! - Single point of key protection (easier to secure)
//! - Hardware security module (HSM) integration capability
//! - Key rotation without re-encrypting all materials
//!
//! # Implementation Notes
//!
//! Implementors should ensure:
//! - The master key never leaves the KMS in plaintext
//! - Wrap/unwrap operations are authenticated
//! - Key identifiers are stable across restarts
//!
//! # Implementations
//!
//! - [`InsecureMemoryKms`]: In-memory KMS for testing (NOT for production)
//! - [`FileKms`]: Password-derived key stored in a local file (requires `file-kms` feature)

#[cfg(feature = "file-kms")]
pub mod file;

#[cfg(feature = "file-kms")]
pub use file::FileKms;

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors that can occur during KMS operations.
#[derive(Debug, Error)]
pub enum KmsError {
    #[error("key not found: {0}")]
    KeyNotFound(String),

    #[error("wrap operation failed: {0}")]
    WrapFailed(String),

    #[error("unwrap operation failed: {0}")]
    UnwrapFailed(String),

    #[error("authentication failed")]
    AuthenticationFailed,

    #[error("kms unavailable: {0}")]
    Unavailable(String),

    #[error("internal error: {0}")]
    Internal(String),
}

/// A 256-bit master key used for encrypting materials at rest.
///
/// This key is wrapped/unwrapped by the KMS and used locally for
/// envelope encryption of all cryptographic materials.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    /// Create a new master key from bytes.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the key bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKey")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// A wrapped (encrypted) master key that can be safely stored.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct WrappedKey {
    /// The key identifier in the KMS.
    pub key_id: String,
    /// The wrapped key ciphertext.
    pub ciphertext: Vec<u8>,
}

/// Key Management Service trait for wrapping/unwrapping the master key.
///
/// # Sync vs Async
///
/// This trait provides synchronous methods. For async implementations,
/// enable the `async` feature and implement [`AsyncKms`] instead.
pub trait Kms {
    /// Generate a new master key and return it wrapped.
    ///
    /// The plaintext key is returned for immediate use, along with
    /// the wrapped form for storage.
    fn generate_master_key(&self) -> Result<(MasterKey, WrappedKey), KmsError>;

    /// Wrap an existing master key for storage.
    fn wrap(&self, key: &MasterKey) -> Result<WrappedKey, KmsError>;

    /// Unwrap a stored key to recover the master key.
    fn unwrap(&self, wrapped: &WrappedKey) -> Result<MasterKey, KmsError>;
}

/// Async KMS trait (requires `async` feature).
#[cfg(feature = "async")]
#[async_trait::async_trait]
pub trait AsyncKms: Send + Sync {
    /// Generate a new master key and return it wrapped.
    async fn generate_master_key(&self) -> Result<(MasterKey, WrappedKey), KmsError>;

    /// Wrap an existing master key for storage.
    async fn wrap(&self, key: &MasterKey) -> Result<WrappedKey, KmsError>;

    /// Unwrap a stored key to recover the master key.
    async fn unwrap(&self, wrapped: &WrappedKey) -> Result<MasterKey, KmsError>;
}

/// A simple in-memory KMS for testing purposes.
///
/// **WARNING**: This is NOT secure for production use. The wrapping key
/// is stored in memory and provides no real protection.
#[derive(Clone)]
pub struct InsecureMemoryKms {
    wrapping_key: [u8; 32],
}

impl InsecureMemoryKms {
    /// Create a new in-memory KMS with a random wrapping key.
    pub fn new<R: rand_core::RngCore + rand_core::CryptoRng>(rng: &mut R) -> Self {
        let mut wrapping_key = [0u8; 32];
        rng.fill_bytes(&mut wrapping_key);
        Self { wrapping_key }
    }

    /// Create from a fixed wrapping key (for testing determinism).
    pub fn from_key(wrapping_key: [u8; 32]) -> Self {
        Self { wrapping_key }
    }
}

impl Kms for InsecureMemoryKms {
    fn generate_master_key(&self) -> Result<(MasterKey, WrappedKey), KmsError> {
        use rand_core::{OsRng, RngCore};

        let mut key_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut key_bytes);
        let master_key = MasterKey::new(key_bytes);
        let wrapped = self.wrap(&master_key)?;
        Ok((master_key, wrapped))
    }

    fn wrap(&self, key: &MasterKey) -> Result<WrappedKey, KmsError> {
        use chacha20poly1305::{
            aead::{Aead, KeyInit},
            ChaCha20Poly1305, Nonce,
        };

        let cipher = ChaCha20Poly1305::new_from_slice(&self.wrapping_key)
            .map_err(|e| KmsError::Internal(e.to_string()))?;

        // Use a fixed nonce since the key is random and single-use
        let nonce = Nonce::from_slice(&[0u8; 12]);
        let ciphertext = cipher
            .encrypt(nonce, key.as_bytes().as_ref())
            .map_err(|e| KmsError::WrapFailed(e.to_string()))?;

        Ok(WrappedKey {
            key_id: "memory-key".to_string(),
            ciphertext,
        })
    }

    fn unwrap(&self, wrapped: &WrappedKey) -> Result<MasterKey, KmsError> {
        use chacha20poly1305::{
            aead::{Aead, KeyInit},
            ChaCha20Poly1305, Nonce,
        };

        let cipher = ChaCha20Poly1305::new_from_slice(&self.wrapping_key)
            .map_err(|e| KmsError::Internal(e.to_string()))?;

        let nonce = Nonce::from_slice(&[0u8; 12]);
        let plaintext = cipher
            .decrypt(nonce, wrapped.ciphertext.as_ref())
            .map_err(|_| KmsError::AuthenticationFailed)?;

        let mut key_bytes = [0u8; 32];
        if plaintext.len() != 32 {
            return Err(KmsError::UnwrapFailed("invalid key length".to_string()));
        }
        key_bytes.copy_from_slice(&plaintext);
        Ok(MasterKey::new(key_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn test_memory_kms_roundtrip() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let kms = InsecureMemoryKms::new(&mut rng);

        let (master_key, wrapped) = kms.generate_master_key().unwrap();
        let recovered = kms.unwrap(&wrapped).unwrap();

        assert_eq!(master_key.as_bytes(), recovered.as_bytes());
    }

    #[test]
    fn test_wrap_existing_key() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let kms = InsecureMemoryKms::new(&mut rng);

        let original = MasterKey::new([42u8; 32]);
        let wrapped = kms.wrap(&original).unwrap();
        let recovered = kms.unwrap(&wrapped).unwrap();

        assert_eq!(original.as_bytes(), recovered.as_bytes());
    }

    #[test]
    fn test_tampered_ciphertext_fails() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let kms = InsecureMemoryKms::new(&mut rng);

        let (_, mut wrapped) = kms.generate_master_key().unwrap();
        wrapped.ciphertext[0] ^= 0xFF;

        let result = kms.unwrap(&wrapped);
        assert!(matches!(result, Err(KmsError::AuthenticationFailed)));
    }
}
