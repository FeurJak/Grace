//! Local file-based KMS using password-derived keys.
//!
//! This KMS derives a wrapping key from a password using Argon2id,
//! then uses that to encrypt/decrypt the master key stored in a local file.
//!
//! # Security Considerations
//!
//! - The password is the root of trust - use a strong password
//! - The salt is stored alongside the wrapped key (this is safe)
//! - Argon2id parameters are tuned for security vs. usability trade-off
//! - The master key file should have restricted permissions (0600)
//!
//! # Usage
//!
//! ```ignore
//! use grace::kms::{FileKms, Kms};
//!
//! let kms = FileKms::new("/path/to/keyfile", "strong-password")?;
//! let (master_key, wrapped) = kms.generate_master_key()?;
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use super::{Kms, KmsError, MasterKey, WrappedKey};

/// Argon2 parameters for key derivation.
/// These are tuned for a reasonable balance of security and performance.
const ARGON2_M_COST: u32 = 65536; // 64 MiB memory
const ARGON2_T_COST: u32 = 3; // 3 iterations
const ARGON2_P_COST: u32 = 4; // 4 parallel lanes

/// File format version for forward compatibility.
const FILE_VERSION: u8 = 1;

/// A file-based KMS that derives the wrapping key from a password.
pub struct FileKms {
    /// Path to the key file.
    path: PathBuf,
    /// The salt used for key derivation.
    salt: SaltString,
    /// The derived wrapping key (from password + salt).
    wrapping_key: Zeroizing<[u8; 32]>,
}

impl FileKms {
    /// Create a new FileKms instance.
    ///
    /// If the key file exists, the salt is read from it and used to derive
    /// the wrapping key. If the file doesn't exist, a new salt will be
    /// generated and used for future operations.
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the key file
    /// * `password` - The password used to derive the wrapping key
    pub fn new(path: impl AsRef<Path>, password: &str) -> Result<Self, KmsError> {
        let path = path.as_ref().to_path_buf();

        // Check if file exists and read salt, or generate a new one
        let salt = if path.exists() {
            let data = fs::read(&path).map_err(|e| KmsError::Unavailable(e.to_string()))?;
            Self::parse_salt_from_file(&data)?
        } else {
            // Generate a new salt for new key files
            SaltString::generate(&mut OsRng)
        };

        let wrapping_key = Self::derive_key(password, &salt)?;

        Ok(Self {
            path,
            salt,
            wrapping_key: Zeroizing::new(wrapping_key),
        })
    }

    /// Create a new FileKms with a fresh salt.
    ///
    /// This always generates a new salt, useful for re-keying.
    pub fn new_with_fresh_salt(path: impl AsRef<Path>, password: &str) -> Result<Self, KmsError> {
        let path = path.as_ref().to_path_buf();
        let salt = SaltString::generate(&mut OsRng);
        let wrapping_key = Self::derive_key(password, &salt)?;

        Ok(Self {
            path,
            salt,
            wrapping_key: Zeroizing::new(wrapping_key),
        })
    }

    /// Derive the wrapping key from password and salt using Argon2id.
    fn derive_key(password: &str, salt: &SaltString) -> Result<[u8; 32], KmsError> {
        let argon2 = Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(32))
                .map_err(|e| KmsError::Internal(format!("argon2 params: {}", e)))?,
        );

        let hash = argon2
            .hash_password(password.as_bytes(), salt)
            .map_err(|e| KmsError::Internal(format!("key derivation failed: {}", e)))?;

        let hash_bytes = hash
            .hash
            .ok_or_else(|| KmsError::Internal("argon2 produced no hash".to_string()))?;

        let mut key = [0u8; 32];
        key.copy_from_slice(hash_bytes.as_bytes());
        Ok(key)
    }

    /// Parse the salt from the file contents.
    fn parse_salt_from_file(data: &[u8]) -> Result<SaltString, KmsError> {
        // File format: version(1) || salt_len(1) || salt || nonce(12) || ciphertext
        if data.is_empty() {
            return Err(KmsError::Unavailable("key file is empty".to_string()));
        }

        let version = data[0];
        if version != FILE_VERSION {
            return Err(KmsError::Unavailable(format!(
                "unsupported key file version: {}",
                version
            )));
        }

        if data.len() < 2 {
            return Err(KmsError::Unavailable("key file truncated".to_string()));
        }

        let salt_len = data[1] as usize;
        if data.len() < 2 + salt_len {
            return Err(KmsError::Unavailable(
                "key file truncated (salt)".to_string(),
            ));
        }

        let salt_bytes = &data[2..2 + salt_len];
        let salt_str = std::str::from_utf8(salt_bytes)
            .map_err(|_| KmsError::Unavailable("invalid salt encoding".to_string()))?;

        SaltString::from_b64(salt_str)
            .map_err(|_| KmsError::Unavailable("invalid salt".to_string()))
    }

    /// Encrypt the master key and save to file.
    fn save_to_file(&self, master_key: &MasterKey) -> Result<(), KmsError> {
        let cipher = ChaCha20Poly1305::new_from_slice(&*self.wrapping_key)
            .map_err(|e| KmsError::Internal(e.to_string()))?;

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, master_key.as_bytes().as_ref())
            .map_err(|e| KmsError::WrapFailed(e.to_string()))?;

        // File format: version(1) || salt_len(1) || salt || nonce(12) || ciphertext
        let salt_bytes = self.salt.as_str().as_bytes();
        let mut file_data = Vec::with_capacity(2 + salt_bytes.len() + 12 + ciphertext.len());
        file_data.push(FILE_VERSION);
        file_data.push(salt_bytes.len() as u8);
        file_data.extend_from_slice(salt_bytes);
        file_data.extend_from_slice(&nonce_bytes);
        file_data.extend_from_slice(&ciphertext);

        fs::write(&self.path, &file_data).map_err(|e| KmsError::WrapFailed(e.to_string()))?;

        // Try to set restrictive permissions (Unix only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            let _ = fs::set_permissions(&self.path, perms);
        }

        Ok(())
    }

    /// Load and decrypt the master key from file.
    fn load_from_file(&self) -> Result<MasterKey, KmsError> {
        let data = fs::read(&self.path).map_err(|e| KmsError::Unavailable(e.to_string()))?;

        // Parse file format
        if data.len() < 2 {
            return Err(KmsError::Unavailable("key file truncated".to_string()));
        }

        let version = data[0];
        if version != FILE_VERSION {
            return Err(KmsError::Unavailable(format!(
                "unsupported key file version: {}",
                version
            )));
        }

        let salt_len = data[1] as usize;
        let header_len = 2 + salt_len;

        if data.len() < header_len + 12 {
            return Err(KmsError::Unavailable(
                "key file truncated (nonce)".to_string(),
            ));
        }

        let nonce_bytes: [u8; 12] = data[header_len..header_len + 12]
            .try_into()
            .map_err(|_| KmsError::Unavailable("invalid nonce".to_string()))?;

        let ciphertext = &data[header_len + 12..];

        let cipher = ChaCha20Poly1305::new_from_slice(&*self.wrapping_key)
            .map_err(|e| KmsError::Internal(e.to_string()))?;

        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| KmsError::AuthenticationFailed)?;

        if plaintext.len() != 32 {
            return Err(KmsError::UnwrapFailed("invalid key length".to_string()));
        }

        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&plaintext);
        Ok(MasterKey::new(key_bytes))
    }
}

impl Kms for FileKms {
    fn generate_master_key(&self) -> Result<(MasterKey, WrappedKey), KmsError> {
        // Generate fresh master key
        let mut key_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut key_bytes);
        let master_key = MasterKey::new(key_bytes);

        // Save using the salt stored in this instance
        self.save_to_file(&master_key)?;

        let wrapped = WrappedKey {
            key_id: self.path.to_string_lossy().to_string(),
            ciphertext: vec![], // The ciphertext is in the file
        };

        Ok((master_key, wrapped))
    }

    fn wrap(&self, key: &MasterKey) -> Result<WrappedKey, KmsError> {
        self.save_to_file(key)?;

        Ok(WrappedKey {
            key_id: self.path.to_string_lossy().to_string(),
            ciphertext: vec![],
        })
    }

    fn unwrap(&self, _wrapped: &WrappedKey) -> Result<MasterKey, KmsError> {
        self.load_from_file()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_file_kms_roundtrip() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("master.key");

        let kms = FileKms::new(&key_path, "test-password-123").unwrap();
        let (master_key, wrapped) = kms.generate_master_key().unwrap();

        // Create new instance (simulates restart)
        let kms2 = FileKms::new(&key_path, "test-password-123").unwrap();
        let recovered = kms2.unwrap(&wrapped).unwrap();

        assert_eq!(master_key.as_bytes(), recovered.as_bytes());
    }

    #[test]
    fn test_wrong_password_fails() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("master.key");

        let kms = FileKms::new(&key_path, "correct-password").unwrap();
        let (_, wrapped) = kms.generate_master_key().unwrap();

        // Try with wrong password
        let kms2 = FileKms::new(&key_path, "wrong-password").unwrap();
        let result = kms2.unwrap(&wrapped);

        assert!(matches!(result, Err(KmsError::AuthenticationFailed)));
    }

    #[test]
    fn test_wrap_existing_key() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("master.key");

        let kms = FileKms::new(&key_path, "password").unwrap();
        let original = MasterKey::new([42u8; 32]);

        kms.wrap(&original).unwrap();

        // Create new instance to load the file
        let kms2 = FileKms::new(&key_path, "password").unwrap();
        let recovered = kms2.load_from_file().unwrap();
        assert_eq!(original.as_bytes(), recovered.as_bytes());
    }

    #[test]
    fn test_file_not_found() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("nonexistent.key");

        let kms = FileKms::new(&key_path, "password").unwrap();
        let wrapped = WrappedKey {
            key_id: key_path.to_string_lossy().to_string(),
            ciphertext: vec![],
        };

        let result = kms.unwrap(&wrapped);
        assert!(matches!(result, Err(KmsError::Unavailable(_))));
    }

    #[test]
    fn test_rekey_with_fresh_salt() {
        let dir = tempdir().unwrap();
        let key_path = dir.path().join("master.key");

        // Create initial key
        let kms1 = FileKms::new(&key_path, "password").unwrap();
        let (key1, _) = kms1.generate_master_key().unwrap();

        // Re-key with fresh salt (same password, different salt)
        let kms2 = FileKms::new_with_fresh_salt(&key_path, "password").unwrap();
        let (key2, _) = kms2.generate_master_key().unwrap();

        // Keys should be different (random)
        assert_ne!(key1.as_bytes(), key2.as_bytes());

        // New instance should be able to recover key2
        let kms3 = FileKms::new(&key_path, "password").unwrap();
        let recovered = kms3.load_from_file().unwrap();
        assert_eq!(key2.as_bytes(), recovered.as_bytes());
    }
}
