//! Entity header types for the ERS module.
//!
//! An EntityHeader is created by an entity to advertise itself to potential
//! associates. It contains:
//! - A sealed shared secret (gated_kem ciphertext)
//! - A sealed payload containing encrypted metadata AND signature
//!
//! The signature is only revealed to entities that can decrypt the header,
//! providing an additional layer of privacy for the header creator.

use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use sha2::{Digest, Sha256};

use grace_crypto::gated_kem::Ciphertext;

use crate::entity::{Signature, VerifyingKey};
use crate::error::ErsError;
use crate::types::{AssociationPolicy, EntityId};

/// Metadata that an entity discloses in their header.
///
/// The receiver can use this to decide whether to form an association.
#[derive(Clone, Debug)]
pub struct EntityMetadata {
    /// Human-readable name.
    pub name: Option<String>,

    /// Key-value attributes.
    pub attributes: Vec<(String, String)>,

    /// Optional additional data.
    pub data: Vec<u8>,
}

impl EntityMetadata {
    /// Create empty metadata.
    pub fn empty() -> Self {
        Self {
            name: None,
            attributes: vec![],
            data: vec![],
        }
    }

    /// Create metadata with a name.
    pub fn with_name(name: impl Into<String>) -> Self {
        Self {
            name: Some(name.into()),
            attributes: vec![],
            data: vec![],
        }
    }

    /// Add an attribute.
    pub fn with_attribute(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attributes.push((key.into(), value.into()));
        self
    }

    /// Serialize for signing/encryption.
    pub fn serialize(&self) -> Vec<u8> {
        let mut data = Vec::new();

        // Name
        match &self.name {
            Some(name) => {
                data.push(1); // has name
                let name_bytes = name.as_bytes();
                data.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
                data.extend_from_slice(name_bytes);
            }
            None => {
                data.push(0); // no name
            }
        }

        // Attributes
        data.extend_from_slice(&(self.attributes.len() as u32).to_le_bytes());
        for (key, value) in &self.attributes {
            let key_bytes = key.as_bytes();
            let value_bytes = value.as_bytes();
            data.extend_from_slice(&(key_bytes.len() as u32).to_le_bytes());
            data.extend_from_slice(key_bytes);
            data.extend_from_slice(&(value_bytes.len() as u32).to_le_bytes());
            data.extend_from_slice(value_bytes);
        }

        // Data
        data.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        data.extend_from_slice(&self.data);

        data
    }

    /// Deserialize from bytes.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, ErsError> {
        let mut cursor = 0;

        // Name
        if cursor >= bytes.len() {
            return Err(ErsError::InternalError(
                "invalid metadata: truncated".into(),
            ));
        }
        let has_name = bytes[cursor];
        cursor += 1;

        let name = if has_name == 1 {
            if cursor + 4 > bytes.len() {
                return Err(ErsError::InternalError(
                    "invalid metadata: truncated name length".into(),
                ));
            }
            let name_len =
                u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
            cursor += 4;
            if cursor + name_len > bytes.len() {
                return Err(ErsError::InternalError(
                    "invalid metadata: truncated name".into(),
                ));
            }
            let name =
                String::from_utf8(bytes[cursor..cursor + name_len].to_vec()).map_err(|_| {
                    ErsError::InternalError("invalid metadata: invalid utf8 in name".into())
                })?;
            cursor += name_len;
            Some(name)
        } else {
            None
        };

        // Attributes
        if cursor + 4 > bytes.len() {
            return Err(ErsError::InternalError(
                "invalid metadata: truncated attr count".into(),
            ));
        }
        let attr_count = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;

        let mut attributes = Vec::with_capacity(attr_count);
        for _ in 0..attr_count {
            // Key
            if cursor + 4 > bytes.len() {
                return Err(ErsError::InternalError(
                    "invalid metadata: truncated key length".into(),
                ));
            }
            let key_len =
                u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
            cursor += 4;
            if cursor + key_len > bytes.len() {
                return Err(ErsError::InternalError(
                    "invalid metadata: truncated key".into(),
                ));
            }
            let key =
                String::from_utf8(bytes[cursor..cursor + key_len].to_vec()).map_err(|_| {
                    ErsError::InternalError("invalid metadata: invalid utf8 in key".into())
                })?;
            cursor += key_len;

            // Value
            if cursor + 4 > bytes.len() {
                return Err(ErsError::InternalError(
                    "invalid metadata: truncated value length".into(),
                ));
            }
            let value_len =
                u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
            cursor += 4;
            if cursor + value_len > bytes.len() {
                return Err(ErsError::InternalError(
                    "invalid metadata: truncated value".into(),
                ));
            }
            let value =
                String::from_utf8(bytes[cursor..cursor + value_len].to_vec()).map_err(|_| {
                    ErsError::InternalError("invalid metadata: invalid utf8 in value".into())
                })?;
            cursor += value_len;

            attributes.push((key, value));
        }

        // Data
        if cursor + 4 > bytes.len() {
            return Err(ErsError::InternalError(
                "invalid metadata: truncated data length".into(),
            ));
        }
        let data_len = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        if cursor + data_len > bytes.len() {
            return Err(ErsError::InternalError(
                "invalid metadata: truncated data".into(),
            ));
        }
        let data = bytes[cursor..cursor + data_len].to_vec();

        Ok(Self {
            name,
            attributes,
            data,
        })
    }
}

/// The decrypted contents of a sealed payload.
///
/// Contains the creator's entity ID, metadata, and signature, which are only
/// revealed to entities that can decrypt the header.
#[derive(Clone, Debug)]
pub struct DecryptedPayload {
    /// The entity that created this header (sealed for privacy).
    pub entity_id: EntityId,
    /// The entity metadata.
    pub metadata: EntityMetadata,
    /// The signature over the header (64 bytes for Ed25519).
    pub signature: [u8; 64],
}

/// Sealed payload containing encrypted entity_id, metadata, AND signature.
///
/// Uses ChaCha20-Poly1305 authenticated encryption. The entity_id, metadata,
/// and signature are all encrypted together, so only entities that can
/// decrypt the sealed secret can learn who created the header.
#[derive(Clone, Debug)]
pub struct SealedPayload {
    /// The encrypted data (entity_id + metadata + signature + auth tag).
    pub ciphertext: Vec<u8>,
    /// Nonce/IV used for encryption (12 bytes for ChaCha20-Poly1305).
    pub nonce: [u8; 12],
}

impl SealedPayload {
    /// Encrypt entity_id, metadata, and signature together.
    ///
    /// This provides:
    /// - Confidentiality for entity_id, metadata, AND signature
    /// - Integrity (authentication tag)
    /// - Protection against tampering
    /// - Privacy for the header creator's identity
    pub fn seal(
        entity_id: EntityId,
        metadata: &EntityMetadata,
        signature: &[u8; 64],
        shared_secret: &[u8; 32],
    ) -> Self {
        // Serialize: entity_id(8) || metadata_len(4) || metadata_bytes || signature(64)
        let metadata_bytes = metadata.serialize();
        let mut plaintext = Vec::with_capacity(8 + 4 + metadata_bytes.len() + 64);

        // Entity ID (8 bytes)
        plaintext.extend_from_slice(&entity_id.0.to_le_bytes());

        // Length-prefixed metadata for unambiguous parsing
        plaintext.extend_from_slice(&(metadata_bytes.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(&metadata_bytes);
        plaintext.extend_from_slice(signature);

        // Derive encryption key from shared secret
        let key = Self::derive_key(shared_secret);

        // Derive nonce deterministically from shared secret
        let nonce = Self::derive_nonce(shared_secret);

        // Create cipher instance
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .expect("ChaCha20Poly1305 key should be 32 bytes");

        // Encrypt with authentication
        let nonce_obj = Nonce::from_slice(&nonce);
        let ciphertext = cipher
            .encrypt(nonce_obj, plaintext.as_ref())
            .expect("ChaCha20Poly1305 encryption should not fail");

        Self { ciphertext, nonce }
    }

    /// Decrypt and extract entity_id, metadata, and signature.
    ///
    /// Returns an error if:
    /// - The authentication tag is invalid (tampering detected)
    /// - The wrong shared secret is used
    /// - The ciphertext is corrupted
    pub fn unseal(&self, shared_secret: &[u8; 32]) -> Result<DecryptedPayload, ErsError> {
        // Derive encryption key from shared secret
        let key = Self::derive_key(shared_secret);

        // Create cipher instance
        let cipher = ChaCha20Poly1305::new_from_slice(&key)
            .expect("ChaCha20Poly1305 key should be 32 bytes");

        // Decrypt and verify authentication tag
        let nonce = Nonce::from_slice(&self.nonce);
        let plaintext = cipher
            .decrypt(nonce, self.ciphertext.as_ref())
            .map_err(|_| ErsError::HeaderVerificationFailed {
                reason: "decryption failed: authentication tag mismatch or corrupted data".into(),
            })?;

        // Parse: entity_id(8) || metadata_len(4) || metadata_bytes || signature(64)
        if plaintext.len() < 8 + 4 + 64 {
            return Err(ErsError::InternalError(
                "invalid sealed payload: too short".into(),
            ));
        }

        let entity_id = EntityId::new(u64::from_le_bytes(plaintext[0..8].try_into().unwrap()));

        let metadata_len = u32::from_le_bytes(plaintext[8..12].try_into().unwrap()) as usize;

        if plaintext.len() != 8 + 4 + metadata_len + 64 {
            return Err(ErsError::InternalError(
                "invalid sealed payload: length mismatch".into(),
            ));
        }

        let metadata_bytes = &plaintext[12..12 + metadata_len];
        let signature_bytes = &plaintext[12 + metadata_len..];

        let metadata = EntityMetadata::deserialize(metadata_bytes)?;

        let mut signature = [0u8; 64];
        signature.copy_from_slice(signature_bytes);

        Ok(DecryptedPayload {
            entity_id,
            metadata,
            signature,
        })
    }

    /// Derive the encryption key from the shared secret.
    fn derive_key(shared_secret: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"ERS-SEALED-PAYLOAD-KEY-v1");
        hasher.update(shared_secret);
        let hash = hasher.finalize();
        let mut key = [0u8; 32];
        key.copy_from_slice(&hash);
        key
    }

    /// Derive the nonce from the shared secret.
    fn derive_nonce(shared_secret: &[u8; 32]) -> [u8; 12] {
        let mut hasher = Sha256::new();
        hasher.update(b"ERS-SEALED-PAYLOAD-NONCE-v1");
        hasher.update(shared_secret);
        let hash = hasher.finalize();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&hash[..12]);
        nonce
    }
}

/// An entity's public header, used for association discovery.
///
/// The header contains:
/// - The association policy (public - needed for access control)
/// - A sealed shared secret (only target entities can decrypt)
/// - A sealed payload (entity_id + metadata + signature, all encrypted)
///
/// The entity_id is hidden inside the sealed payload, so only entities
/// that can decrypt the header can learn who created it. This provides
/// full privacy for the header creator's identity.
#[derive(Clone, Debug)]
pub struct EntityHeader {
    /// The association policy (who can decrypt).
    pub policy: AssociationPolicy,

    /// The sealed shared secret (gated_kem ciphertext).
    pub sealed_secret: Ciphertext,

    /// The sealed payload (encrypted entity_id + metadata + signature).
    pub sealed_payload: SealedPayload,
}

impl EntityHeader {
    /// Get the data that is signed by the header creator.
    ///
    /// The signature covers:
    /// - entity_id
    /// - policy
    /// - shared_secret (binds signature to this specific header)
    /// - metadata (binds signature to the disclosed information)
    pub fn signing_data(
        entity_id: EntityId,
        policy: &AssociationPolicy,
        shared_secret: &[u8; 32],
        metadata: &EntityMetadata,
    ) -> Vec<u8> {
        let mut data = Vec::new();

        // Entity ID
        data.extend_from_slice(&entity_id.0.to_le_bytes());

        // Policy (serialize the DNF for deterministic representation)
        let dnf = policy.to_dnf();
        data.extend_from_slice(&(dnf.len() as u32).to_le_bytes());
        for conjunction in &dnf {
            data.extend_from_slice(&(conjunction.len() as u32).to_le_bytes());
            for entity in conjunction {
                data.extend_from_slice(&entity.0.to_le_bytes());
            }
        }

        // Shared secret (binds to this specific KEM encapsulation)
        data.extend_from_slice(shared_secret);

        // Metadata
        data.extend_from_slice(&metadata.serialize());

        data
    }

    /// Verify the header's signature after decryption.
    ///
    /// This should be called after unsealing the payload to verify
    /// that the header was created by the claimed entity.
    /// The entity_id is taken from the decrypted payload (not from the header).
    pub fn verify_signature(
        &self,
        verifying_key: &VerifyingKey,
        shared_secret: &[u8; 32],
        payload: &DecryptedPayload,
    ) -> bool {
        let data = Self::signing_data(
            payload.entity_id,
            &self.policy,
            shared_secret,
            &payload.metadata,
        );
        let signature = Signature::from_bytes(payload.signature);
        verifying_key.verify(&data, &signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entity::SigningKey;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn test_sealed_payload_seal_unseal() {
        let entity_id = EntityId::new(42);
        let metadata = EntityMetadata::with_name("Alice")
            .with_attribute("role", "developer")
            .with_attribute("department", "engineering");

        let signature = [42u8; 64];
        let shared_secret = [1u8; 32];

        let sealed = SealedPayload::seal(entity_id, &metadata, &signature, &shared_secret);
        let payload = sealed.unseal(&shared_secret).unwrap();

        assert_eq!(payload.entity_id, entity_id);
        assert_eq!(payload.metadata.name, Some("Alice".to_string()));
        assert_eq!(payload.metadata.attributes.len(), 2);
        assert_eq!(payload.signature, signature);
    }

    #[test]
    fn test_sealed_payload_wrong_key_fails() {
        let entity_id = EntityId::new(1);
        let metadata = EntityMetadata::with_name("Alice");
        let signature = [42u8; 64];

        let shared_secret = [1u8; 32];
        let wrong_secret = [2u8; 32];

        let sealed = SealedPayload::seal(entity_id, &metadata, &signature, &shared_secret);
        let result = sealed.unseal(&wrong_secret);

        assert!(result.is_err());
        if let Err(ErsError::HeaderVerificationFailed { reason }) = result {
            assert!(reason.contains("authentication tag"));
        } else {
            panic!("Expected HeaderVerificationFailed error");
        }
    }

    #[test]
    fn test_sealed_payload_tampered_fails() {
        let entity_id = EntityId::new(1);
        let metadata = EntityMetadata::with_name("Alice");
        let signature = [42u8; 64];
        let shared_secret = [1u8; 32];

        let mut sealed = SealedPayload::seal(entity_id, &metadata, &signature, &shared_secret);

        // Tamper with the ciphertext
        if !sealed.ciphertext.is_empty() {
            sealed.ciphertext[0] ^= 0xFF;
        }

        let result = sealed.unseal(&shared_secret);
        assert!(result.is_err());
    }

    #[test]
    fn test_signature_verification_flow() {
        let mut rng = StdRng::seed_from_u64(42);

        // Create signing key for Alice
        let signing_key = SigningKey::generate(&mut rng);
        let verifying_key = signing_key.verifying_key();

        let entity_id = EntityId::new(1);
        let policy = AssociationPolicy::broadcast();
        let metadata = EntityMetadata::with_name("Alice");
        let shared_secret = [42u8; 32];

        // Sign the header data
        let signing_data =
            EntityHeader::signing_data(entity_id, &policy, &shared_secret, &metadata);
        let signature = signing_key.sign(&signing_data);

        // Seal the payload (now includes entity_id)
        let sealed_payload =
            SealedPayload::seal(entity_id, &metadata, &signature.0, &shared_secret);

        // Create a minimal header (without actual KEM ciphertext for this test)
        // Note: entity_id is now inside sealed_payload, not in the header
        let header = EntityHeader {
            policy: policy.clone(),
            sealed_secret: Ciphertext {
                tag: [0u8; 16],
                target_rights: vec![0],
                encapsulations: vec![],
                challenge: [0u8; 32],
            },
            sealed_payload,
        };

        // Unseal and verify
        let payload = header.sealed_payload.unseal(&shared_secret).unwrap();
        assert_eq!(payload.entity_id, entity_id);
        assert!(header.verify_signature(&verifying_key, &shared_secret, &payload));
    }

    #[test]
    fn test_signature_verification_fails_with_wrong_key() {
        let mut rng = StdRng::seed_from_u64(42);

        // Create two different signing keys
        let alice_signing_key = SigningKey::generate(&mut rng);
        let bob_signing_key = SigningKey::generate(&mut rng);
        let bob_verifying_key = bob_signing_key.verifying_key();

        let entity_id = EntityId::new(1);
        let policy = AssociationPolicy::broadcast();
        let metadata = EntityMetadata::with_name("Alice");
        let shared_secret = [42u8; 32];

        // Sign with Alice's key
        let signing_data =
            EntityHeader::signing_data(entity_id, &policy, &shared_secret, &metadata);
        let signature = alice_signing_key.sign(&signing_data);

        // Seal the payload (now includes entity_id)
        let sealed_payload =
            SealedPayload::seal(entity_id, &metadata, &signature.0, &shared_secret);

        let header = EntityHeader {
            policy: policy.clone(),
            sealed_secret: Ciphertext {
                tag: [0u8; 16],
                target_rights: vec![0],
                encapsulations: vec![],
                challenge: [0u8; 32],
            },
            sealed_payload,
        };

        // Try to verify with Bob's key - should fail
        let payload = header.sealed_payload.unseal(&shared_secret).unwrap();
        assert!(!header.verify_signature(&bob_verifying_key, &shared_secret, &payload));
    }

    #[test]
    fn test_metadata_empty() {
        let entity_id = EntityId::new(99);
        let metadata = EntityMetadata::empty();
        let signature = [0u8; 64];
        let shared_secret = [42u8; 32];

        let sealed = SealedPayload::seal(entity_id, &metadata, &signature, &shared_secret);
        let payload = sealed.unseal(&shared_secret).unwrap();

        assert_eq!(payload.entity_id, entity_id);
        assert!(payload.metadata.name.is_none());
        assert!(payload.metadata.attributes.is_empty());
        assert!(payload.metadata.data.is_empty());
    }

    #[test]
    fn test_metadata_with_data() {
        let entity_id = EntityId::new(123);
        let mut metadata = EntityMetadata::empty();
        metadata.data = vec![1, 2, 3, 4, 5];
        let signature = [99u8; 64];
        let shared_secret = [42u8; 32];

        let sealed = SealedPayload::seal(entity_id, &metadata, &signature, &shared_secret);
        let payload = sealed.unseal(&shared_secret).unwrap();

        assert_eq!(payload.entity_id, entity_id);
        assert_eq!(payload.metadata.data, vec![1, 2, 3, 4, 5]);
        assert_eq!(payload.signature, [99u8; 64]);
    }
}
