//! Entity types for the ERS module.
//!
//! An entity is a participant in the ERS that can form associations with
//! other entities. Each entity has:
//! - A unique EntityId
//! - An Ed25519 signing keypair (for signatures)
//! - A gated_kem credential (for decryption)

use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};

use grace_common::{smul, Point, PointExt, Scalar};
use grace_crypto::gated_kem::UserCredential;

use super::types::{AssociationAttestation, EntityId};

/// Ed25519 signing key (private).
#[derive(Clone)]
pub struct SigningKey {
    /// The secret scalar.
    scalar: Scalar,
    /// The public key point.
    public: Point,
}

impl SigningKey {
    /// Create a signing key from a scalar.
    pub fn from_scalar(scalar: Scalar) -> Self {
        let public = smul(&Point::generator(), &scalar);
        Self { scalar, public }
    }

    /// Get the secret scalar as bytes (for serialization).
    pub fn scalar_bytes(&self) -> [u8; 32] {
        *self.scalar.as_bytes()
    }

    /// Generate a new random signing key.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        // Generate 32 random bytes and clamp for Ed25519
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);

        // Hash and clamp like Ed25519
        let mut hasher = Sha512::new();
        hasher.update(&seed);
        let hash = hasher.finalize();

        let mut scalar_bytes = [0u8; 32];
        scalar_bytes.copy_from_slice(&hash[..32]);
        scalar_bytes[0] &= 248;
        scalar_bytes[31] &= 127;
        scalar_bytes[31] |= 64;

        let scalar = Scalar::from_bytes_mod_order(scalar_bytes);
        let public = smul(&Point::generator(), &scalar);

        Self { scalar, public }
    }

    /// Get the verifying (public) key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey { point: self.public }
    }

    /// Sign a message.
    pub fn sign(&self, message: &[u8]) -> Signature {
        // Simplified Schnorr signature (not full Ed25519, but compatible structure)
        // In production, use a proper Ed25519 implementation

        // Generate nonce: k = H(scalar || message)
        let mut hasher = Sha512::new();
        hasher.update(self.scalar.as_bytes());
        hasher.update(message);
        let hash = hasher.finalize();

        let mut k_bytes = [0u8; 32];
        k_bytes.copy_from_slice(&hash[..32]);
        let k = Scalar::from_bytes_mod_order(k_bytes);

        // R = k * G
        let r_point = smul(&Point::generator(), &k);
        let r_bytes = r_point.compress().to_bytes();

        // Challenge: c = H(R || public || message)
        let mut hasher = Sha512::new();
        hasher.update(&r_bytes);
        hasher.update(self.public.compress().as_bytes());
        hasher.update(message);
        let hash = hasher.finalize();

        let mut c_bytes = [0u8; 32];
        c_bytes.copy_from_slice(&hash[..32]);
        let c = Scalar::from_bytes_mod_order(c_bytes);

        // s = k + c * scalar
        let s = k + c * self.scalar;

        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&r_bytes);
        sig_bytes[32..].copy_from_slice(s.as_bytes());

        Signature(sig_bytes)
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("public", &self.public)
            .field("scalar", &"[REDACTED]")
            .finish()
    }
}

/// Ed25519 verifying key (public).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyingKey {
    point: Point,
}

impl VerifyingKey {
    /// Create from compressed bytes.
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        use curve25519_dalek::edwards::CompressedEdwardsY;
        let compressed = CompressedEdwardsY::from_slice(bytes).ok()?;
        compressed.decompress().map(|point| Self { point })
    }

    /// Get compressed bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.point.compress().to_bytes()
    }

    /// Verify a signature.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        // Extract R and s from signature
        let r_bytes: [u8; 32] = signature.0[..32].try_into().unwrap();
        let s_bytes: [u8; 32] = signature.0[32..].try_into().unwrap();

        // Decompress R
        use curve25519_dalek::edwards::CompressedEdwardsY;
        let r_compressed = match CompressedEdwardsY::from_slice(&r_bytes) {
            Ok(c) => c,
            Err(_) => return false,
        };
        let r_point = match r_compressed.decompress() {
            Some(p) => p,
            None => return false,
        };

        // Parse s
        let s = Scalar::from_bytes_mod_order(s_bytes);

        // Recompute challenge: c = H(R || public || message)
        let mut hasher = Sha512::new();
        hasher.update(&r_bytes);
        hasher.update(self.point.compress().as_bytes());
        hasher.update(message);
        let hash = hasher.finalize();

        let mut c_bytes = [0u8; 32];
        c_bytes.copy_from_slice(&hash[..32]);
        let c = Scalar::from_bytes_mod_order(c_bytes);

        // Verify: s * G == R + c * public
        let lhs = smul(&Point::generator(), &s);
        let rhs = r_point + smul(&self.point, &c);

        lhs == rhs
    }
}

/// A signature (64 bytes: R || s).
#[derive(Clone, Debug)]
pub struct Signature(pub [u8; 64]);

impl Signature {
    /// Create from bytes.
    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Get the bytes.
    pub fn to_bytes(&self) -> [u8; 64] {
        self.0
    }
}

/// Secret material for an entity (kept by the entity, never shared).
#[derive(Clone)]
pub struct EntitySecret {
    /// Entity's unique ID.
    pub entity_id: EntityId,

    /// Ed25519 signing key.
    signing_key: SigningKey,

    /// Current attestation nonce (increments with each attestation).
    nonce: u64,
}

impl EntitySecret {
    /// Create a new entity secret.
    pub(crate) fn new<R: RngCore + CryptoRng>(rng: &mut R, entity_id: EntityId) -> Self {
        Self {
            entity_id,
            signing_key: SigningKey::generate(rng),
            nonce: 0,
        }
    }

    /// Create from parts (for deserialization).
    pub fn from_parts(entity_id: EntityId, signing_key: SigningKey, nonce: u64) -> Self {
        Self {
            entity_id,
            signing_key,
            nonce,
        }
    }

    /// Get a reference to the signing key.
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Get the verifying (public) key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Sign a message.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    /// Get and increment the nonce.
    pub fn next_nonce(&mut self) -> u64 {
        let n = self.nonce;
        self.nonce += 1;
        n
    }

    /// Get the current nonce (without incrementing).
    pub fn current_nonce(&self) -> u64 {
        self.nonce
    }

    /// Create an attestation for another entity.
    pub fn create_attestation(
        &mut self,
        target_id: EntityId,
        target_header_signature: [u8; 64],
    ) -> AssociationAttestation {
        let nonce = self.next_nonce();

        // Create the attestation data to sign
        let mut data = Vec::new();
        data.extend_from_slice(&target_id.0.to_le_bytes());
        data.extend_from_slice(&target_header_signature);
        data.extend_from_slice(&nonce.to_le_bytes());

        let attester_signature = self.sign(&data);

        AssociationAttestation {
            attester_id: self.entity_id,
            target_id,
            target_header_signature,
            nonce,
            attester_signature: attester_signature.0,
        }
    }
}

impl std::fmt::Debug for EntitySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntitySecret")
            .field("entity_id", &self.entity_id)
            .field("nonce", &self.nonce)
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

/// Full entity credential (combines EntitySecret with gated_kem credential).
#[derive(Clone)]
pub struct EntityCredential {
    /// The entity's secret material.
    pub secret: EntitySecret,

    /// The gated_kem credential for decryption.
    pub gated_credential: UserCredential,
}

impl EntityCredential {
    /// Create a new entity credential.
    pub(crate) fn new(secret: EntitySecret, gated_credential: UserCredential) -> Self {
        Self {
            secret,
            gated_credential,
        }
    }

    /// Create from parts (for deserialization).
    pub fn from_parts(secret: EntitySecret, gated_credential: UserCredential) -> Self {
        Self {
            secret,
            gated_credential,
        }
    }

    /// Get the entity ID.
    pub fn entity_id(&self) -> EntityId {
        self.secret.entity_id
    }

    /// Get the verifying key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.secret.verifying_key()
    }

    /// Sign a message.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.secret.sign(message)
    }

    /// Check if this credential can decrypt for a given target.
    pub fn can_decrypt_for(&self, target_id: EntityId) -> bool {
        // Can decrypt if we have this entity as a right, or if it's broadcast
        self.gated_credential.has_right(target_id.0)
            || self.gated_credential.has_right(EntityId::BROADCAST.0)
    }

    /// Get the right IDs this credential covers.
    pub fn right_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.gated_credential.right_ids().copied()
    }
}

impl std::fmt::Debug for EntityCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntityCredential")
            .field("entity_id", &self.secret.entity_id)
            .field("gated_credential", &self.gated_credential)
            .finish()
    }
}
