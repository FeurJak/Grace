//! Core types for the Credential-Gated KEM.

use crate::mkvac::Presentation;
use grace_common::Point;

/// Length of the shared secret in bytes.
pub const SHARED_SECRET_LENGTH: usize = 32;

/// Length of the early-abort tag in bytes.
pub const TAG_LENGTH: usize = 16;

/// A right/attribute identifier for the gated KEM.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GatedRight {
    /// Unique identifier for this right.
    pub id: u64,
    /// Human-readable name (optional).
    pub name: Option<String>,
}

impl GatedRight {
    /// Create a new right with just an ID.
    pub fn new(id: u64) -> Self {
        Self { id, name: None }
    }

    /// Create a new right with an ID and name.
    pub fn with_name(id: u64, name: impl Into<String>) -> Self {
        Self {
            id,
            name: Some(name.into()),
        }
    }
}

impl std::fmt::Display for GatedRight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.name {
            Some(name) => write!(f, "Right({}, \"{}\")", self.id, name),
            None => write!(f, "Right({})", self.id),
        }
    }
}

/// Shared secret produced by encapsulation/decapsulation.
#[derive(Clone)]
pub struct SharedSecret([u8; SHARED_SECRET_LENGTH]);

impl SharedSecret {
    /// Create a new shared secret from bytes.
    pub fn new(bytes: [u8; SHARED_SECRET_LENGTH]) -> Self {
        Self(bytes)
    }

    /// Get the secret bytes.
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LENGTH] {
        &self.0
    }
}

impl AsRef<[u8]> for SharedSecret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        // Zero out on drop
        for byte in &mut self.0 {
            *byte = 0;
        }
    }
}

impl std::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedSecret")
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// Ciphertext for the gated KEM.
///
/// This contains:
/// - Per-right encapsulations (ElGamal + ML-KEM)
/// - A challenge that must be included in credential presentations
/// - An early-abort tag for quick rejection
#[derive(Clone, Debug)]
pub struct Ciphertext {
    /// Early-abort tag for quick rejection of invalid decapsulations.
    pub tag: [u8; TAG_LENGTH],

    /// The rights this ciphertext is encrypted to.
    pub target_rights: Vec<u64>,

    /// Per-right encapsulation data.
    pub encapsulations: Vec<RightEncapsulation>,

    /// Challenge scalar derived from the ciphertext.
    /// Must be included in presentation context for binding.
    pub challenge: [u8; 32],
}

/// Encapsulation data for a single right.
#[derive(Clone, Debug)]
pub struct RightEncapsulation {
    /// The right this encapsulation is for.
    pub right_id: u64,
    /// Ephemeral ElGamal point: r * G
    pub ephemeral: Point,
    /// ML-KEM ciphertext (serialized).
    pub ml_kem_ciphertext: Vec<u8>,
    /// Encrypted secret: S XOR H(ElGamal_shared || ML-KEM_ss)
    pub encrypted_secret: [u8; SHARED_SECRET_LENGTH],
}

/// Proof of valid decapsulation.
///
/// This contains an optional MKVAC presentation bound to the ciphertext.
/// The presentation can be used to prove to a third party that a valid
/// credential was used for decapsulation, but is not required for the
/// decapsulation itself.
#[derive(Clone, Debug)]
pub struct DecapsulationProof {
    /// The right that was used for decapsulation.
    pub right_id: u64,
    /// Optional MKVAC presentation proving credential validity.
    /// This is only present if `decaps_with_proof` was called.
    pub presentation: Option<Presentation>,
}
