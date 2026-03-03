//! Sealed (encrypted) wrappers for cryptographic materials.
//!
//! This module provides utilities for encrypting sensitive data before storage
//! and decrypting it when needed. All encryption uses ChaCha20-Poly1305 with
//! the master key from the KMS.

use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand_core::{CryptoRng, RngCore};
use thiserror::Error;

use crate::kms::MasterKey;
use crate::store::EncryptedBlob;

/// Errors that can occur during seal/unseal operations.
#[derive(Debug, Error)]
pub enum SealError {
    #[error("encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("decryption failed: authentication error")]
    DecryptionFailed,

    #[error("serialization failed: {0}")]
    SerializationFailed(String),

    #[error("deserialization failed: {0}")]
    DeserializationFailed(String),
}

/// Seal (encrypt) arbitrary bytes with the master key.
pub fn seal_bytes<R: RngCore + CryptoRng>(
    plaintext: &[u8],
    master_key: &MasterKey,
    rng: &mut R,
) -> Result<EncryptedBlob, SealError> {
    let cipher = ChaCha20Poly1305::new_from_slice(master_key.as_bytes())
        .map_err(|e| SealError::EncryptionFailed(e.to_string()))?;

    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| SealError::EncryptionFailed(e.to_string()))?;

    Ok(EncryptedBlob {
        ciphertext,
        nonce: nonce_bytes,
    })
}

/// Unseal (decrypt) bytes with the master key.
pub fn unseal_bytes(blob: &EncryptedBlob, master_key: &MasterKey) -> Result<Vec<u8>, SealError> {
    let cipher = ChaCha20Poly1305::new_from_slice(master_key.as_bytes())
        .map_err(|e| SealError::DeserializationFailed(e.to_string()))?;

    let nonce = Nonce::from_slice(&blob.nonce);

    cipher
        .decrypt(nonce, blob.ciphertext.as_ref())
        .map_err(|_| SealError::DecryptionFailed)
}

/// Seal a serializable value.
pub fn seal<T, R>(
    value: &T,
    master_key: &MasterKey,
    rng: &mut R,
) -> Result<EncryptedBlob, SealError>
where
    T: serde::Serialize,
    R: RngCore + CryptoRng,
{
    let plaintext =
        serde_json::to_vec(value).map_err(|e| SealError::SerializationFailed(e.to_string()))?;
    seal_bytes(&plaintext, master_key, rng)
}

/// Unseal a serializable value.
pub fn unseal<T>(blob: &EncryptedBlob, master_key: &MasterKey) -> Result<T, SealError>
where
    T: serde::de::DeserializeOwned,
{
    let plaintext = unseal_bytes(blob, master_key)?;
    serde_json::from_slice(&plaintext).map_err(|e| SealError::DeserializationFailed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn test_seal_unseal_bytes() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let master_key = MasterKey::new([42u8; 32]);
        let plaintext = b"hello, world!";

        let blob = seal_bytes(plaintext, &master_key, &mut rng).unwrap();
        let recovered = unseal_bytes(&blob, &master_key).unwrap();

        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn test_seal_unseal_struct() {
        #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
        struct TestData {
            name: String,
            value: u64,
        }

        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let master_key = MasterKey::new([42u8; 32]);
        let data = TestData {
            name: "test".to_string(),
            value: 123,
        };

        let blob = seal(&data, &master_key, &mut rng).unwrap();
        let recovered: TestData = unseal(&blob, &master_key).unwrap();

        assert_eq!(recovered, data);
    }

    #[test]
    fn test_wrong_key_fails() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let master_key = MasterKey::new([42u8; 32]);
        let wrong_key = MasterKey::new([0u8; 32]);
        let plaintext = b"secret data";

        let blob = seal_bytes(plaintext, &master_key, &mut rng).unwrap();
        let result = unseal_bytes(&blob, &wrong_key);

        assert!(matches!(result, Err(SealError::DecryptionFailed)));
    }

    #[test]
    fn test_tampered_ciphertext_fails() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let master_key = MasterKey::new([42u8; 32]);
        let plaintext = b"secret data";

        let mut blob = seal_bytes(plaintext, &master_key, &mut rng).unwrap();
        blob.ciphertext[0] ^= 0xFF;

        let result = unseal_bytes(&blob, &master_key);
        assert!(matches!(result, Err(SealError::DecryptionFailed)));
    }

    #[test]
    fn test_different_nonces_produce_different_ciphertexts() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let master_key = MasterKey::new([42u8; 32]);
        let plaintext = b"same plaintext";

        let blob1 = seal_bytes(plaintext, &master_key, &mut rng).unwrap();
        let blob2 = seal_bytes(plaintext, &master_key, &mut rng).unwrap();

        // Same plaintext should produce different ciphertexts due to random nonces
        assert_ne!(blob1.ciphertext, blob2.ciphertext);
        assert_ne!(blob1.nonce, blob2.nonce);

        // But both should decrypt correctly
        assert_eq!(unseal_bytes(&blob1, &master_key).unwrap(), plaintext);
        assert_eq!(unseal_bytes(&blob2, &master_key).unwrap(), plaintext);
    }
}
