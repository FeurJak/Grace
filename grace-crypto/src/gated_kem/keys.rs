//! Key types for the Credential-Gated KEM.
//!
//! The key hierarchy:
//! - MasterKeyPair: Holds MKVAC issuer keys + all right keys
//! - RightKeyPair: MKVAC verifier keys + derived encryption keys per right
//! - UserCredential: MKVAC credential for a specific right (no raw secrets!)

use std::collections::HashMap;

use ml_kem::kem::{DecapsulationKey, EncapsulationKey};
use ml_kem::MlKem768Params;

use grace_common::{Point, Scalar};

use crate::mkvac::{
    Credential, IssuerPublic, IssuerSecret, PublicParams as MkvacParams, VerifierPublic,
    VerifierSecret,
};

use super::types::GatedRight;

// ML-KEM type aliases
type MlKemEncapsulationKey = EncapsulationKey<MlKem768Params>;
type MlKemDecapsulationKey = DecapsulationKey<MlKem768Params>;

/// Keypair for a single right.
///
/// Contains MKVAC verifier keys and derived encryption keys (ElGamal + ML-KEM).
#[derive(Clone)]
pub struct RightKeyPair {
    /// The right this keypair is for.
    pub right: GatedRight,

    /// MKVAC verifier secret key (for credential verification).
    pub vsk: VerifierSecret,

    /// MKVAC verifier public key (for credential presentation).
    pub vpk: VerifierPublic,

    /// ElGamal decryption key scalar (derived from verifier secret).
    dk: Scalar,

    /// ElGamal encryption key point (public).
    pub ek: Point,

    /// ML-KEM decapsulation key.
    ml_kem_dk: MlKemDecapsulationKey,

    /// ML-KEM encapsulation key (public).
    pub ml_kem_ek: MlKemEncapsulationKey,
}

impl RightKeyPair {
    /// Create a new right keypair.
    pub(crate) fn new(
        right: GatedRight,
        vsk: VerifierSecret,
        vpk: VerifierPublic,
        dk: Scalar,
        ek: Point,
        ml_kem_dk: MlKemDecapsulationKey,
        ml_kem_ek: MlKemEncapsulationKey,
    ) -> Self {
        Self {
            right,
            vsk,
            vpk,
            dk,
            ek,
            ml_kem_dk,
            ml_kem_ek,
        }
    }

    /// Get the ElGamal decryption key.
    pub(crate) fn decryption_key(&self) -> &Scalar {
        &self.dk
    }

    /// Get the ML-KEM decapsulation key.
    pub(crate) fn ml_kem_decryption_key(&self) -> &MlKemDecapsulationKey {
        &self.ml_kem_dk
    }
}

impl std::fmt::Debug for RightKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RightKeyPair")
            .field("right", &self.right)
            .field("ek", &self.ek)
            .field("dk", &"[REDACTED]")
            .field("ml_kem_dk", &"[REDACTED]")
            .finish()
    }
}

/// Master keypair for the gated KEM system.
///
/// The master:
/// - Holds MKVAC issuer keys for credential issuance
/// - Holds all right keypairs (verifier secrets + derived keys)
/// - Can issue credentials for any right
/// - Can perform "master decapsulation" (for recovery)
#[derive(Clone)]
pub struct MasterKeyPair {
    /// MKVAC public parameters.
    pub mkvac_params: MkvacParams,

    /// MKVAC issuer secret key.
    pub isk: IssuerSecret,

    /// MKVAC issuer public key.
    pub ipk: IssuerPublic,

    /// Base point G (for encryption).
    pub g: Point,

    /// Keypairs for all rights.
    rights: HashMap<u64, RightKeyPair>,
}

impl MasterKeyPair {
    /// Create a new master keypair.
    pub(crate) fn new(
        mkvac_params: MkvacParams,
        isk: IssuerSecret,
        ipk: IssuerPublic,
        g: Point,
    ) -> Self {
        Self {
            mkvac_params,
            isk,
            ipk,
            g,
            rights: HashMap::new(),
        }
    }

    /// Get the keypair for a specific right.
    pub fn get_right(&self, right_id: u64) -> Option<&RightKeyPair> {
        self.rights.get(&right_id)
    }

    /// Get all right IDs.
    pub fn right_ids(&self) -> impl Iterator<Item = &u64> {
        self.rights.keys()
    }

    /// Get the encryption key for a right.
    pub fn get_encryption_key(&self, right_id: u64) -> Option<Point> {
        self.rights.get(&right_id).map(|r| r.ek)
    }

    /// Add a new right to the system.
    pub(crate) fn add_right(&mut self, right: RightKeyPair) {
        self.rights.insert(right.right.id, right);
    }

    /// Get the number of attributes per credential.
    pub fn num_attrs(&self) -> usize {
        self.mkvac_params.saga_params.g_vec.len() - 2
    }
}

impl std::fmt::Debug for MasterKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKeyPair")
            .field("num_rights", &self.rights.len())
            .field("isk", &"[REDACTED]")
            .finish()
    }
}

/// Public parameters for the gated KEM system.
///
/// This is the public view of the system, containing:
/// - MKVAC public params and issuer public key
/// - Encryption keys for all rights (ElGamal + ML-KEM)
#[derive(Clone, Debug)]
pub struct PublicParams {
    /// MKVAC public parameters.
    pub mkvac_params: MkvacParams,

    /// MKVAC issuer public key.
    pub ipk: IssuerPublic,

    /// Base point G.
    pub g: Point,

    /// ElGamal encryption keys indexed by right ID.
    pub encryption_keys: HashMap<u64, Point>,

    /// Verifier public keys indexed by right ID.
    pub verifier_keys: HashMap<u64, VerifierPublic>,

    /// ML-KEM encapsulation keys indexed by right ID.
    pub ml_kem_keys: HashMap<u64, MlKemEncapsulationKey>,
}

impl PublicParams {
    /// Get the ElGamal encryption key for a right.
    pub fn get_ek(&self, right_id: u64) -> Option<&Point> {
        self.encryption_keys.get(&right_id)
    }

    /// Get the verifier public key for a right.
    pub fn get_vpk(&self, right_id: u64) -> Option<&VerifierPublic> {
        self.verifier_keys.get(&right_id)
    }

    /// Get the ML-KEM encapsulation key for a right.
    pub fn get_ml_kem_ek(&self, right_id: u64) -> Option<&MlKemEncapsulationKey> {
        self.ml_kem_keys.get(&right_id)
    }
}

/// Wrapped keys for a single right.
///
/// Contains the MKVAC credential and wrapped decryption keys for one right.
#[derive(Clone)]
pub struct RightCredential {
    /// The right this credential is for.
    pub right: GatedRight,

    /// MKVAC credential for this right's verifier.
    pub credential: Credential,

    /// Wrapped ElGamal decryption key.
    /// Can only be unwrapped with user_secret + credential.
    pub(crate) wrapped_dk: [u8; 32],

    /// Wrapped ML-KEM decapsulation key.
    /// Can only be unwrapped with dk + user_secret.
    pub(crate) wrapped_ml_kem: Vec<u8>,
}

impl RightCredential {
    /// Create from parts (for deserialization).
    pub fn from_parts(
        right: GatedRight,
        credential: Credential,
        wrapped_dk: [u8; 32],
        wrapped_ml_kem: Vec<u8>,
    ) -> Self {
        Self {
            right,
            credential,
            wrapped_dk,
            wrapped_ml_kem,
        }
    }

    /// Get the wrapped ElGamal decryption key (for serialization).
    pub fn wrapped_dk(&self) -> [u8; 32] {
        self.wrapped_dk
    }

    /// Get the wrapped ML-KEM decapsulation key (for serialization).
    pub fn wrapped_ml_kem(&self) -> &[u8] {
        &self.wrapped_ml_kem
    }
}

impl std::fmt::Debug for RightCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RightCredential")
            .field("right", &self.right)
            .field("credential", &self.credential)
            .field("wrapped_keys", &"[REDACTED]")
            .finish()
    }
}

/// User credential bundle for multiple rights.
///
/// This is what users receive instead of raw secret keys.
/// It contains:
/// - A user secret (shared across all rights)
/// - Per-right MKVAC credentials with wrapped decryption keys
///
/// The user can decrypt any encapsulation that targets at least one
/// of their rights.
#[derive(Clone)]
pub struct UserCredential {
    /// User's secret scalar (random, chosen during issuance).
    /// Shared across all rights for this user.
    user_secret: Scalar,

    /// Per-right credentials and wrapped keys.
    rights: HashMap<u64, RightCredential>,
}

impl UserCredential {
    /// Create a new empty user credential with the given user secret.
    pub(crate) fn new(user_secret: Scalar) -> Self {
        Self {
            user_secret,
            rights: HashMap::new(),
        }
    }

    /// Create from parts (for deserialization).
    pub fn from_parts(user_secret: Scalar, rights: HashMap<u64, RightCredential>) -> Self {
        Self {
            user_secret,
            rights,
        }
    }

    /// Add a right credential to this user credential.
    pub(crate) fn add_right(&mut self, right_cred: RightCredential) {
        self.rights.insert(right_cred.right.id, right_cred);
    }

    /// Get the user's secret scalar.
    pub(crate) fn user_secret(&self) -> &Scalar {
        &self.user_secret
    }

    /// Get the user's secret scalar as bytes (for serialization).
    pub fn user_secret_bytes(&self) -> [u8; 32] {
        *self.user_secret.as_bytes()
    }

    /// Get the credential for a specific right.
    pub fn get_right(&self, right_id: u64) -> Option<&RightCredential> {
        self.rights.get(&right_id)
    }

    /// Iterate over all rights (for serialization).
    pub fn rights_iter(&self) -> impl Iterator<Item = (&u64, &RightCredential)> {
        self.rights.iter()
    }

    /// Get all right IDs this credential covers.
    pub fn right_ids(&self) -> impl Iterator<Item = &u64> {
        self.rights.keys()
    }

    /// Get the number of rights in this credential.
    pub fn num_rights(&self) -> usize {
        self.rights.len()
    }

    /// Check if this credential covers a specific right.
    pub fn has_right(&self, right_id: u64) -> bool {
        self.rights.contains_key(&right_id)
    }

    /// Find the first right that matches any of the target rights.
    pub fn find_matching_right(&self, target_rights: &[u64]) -> Option<&RightCredential> {
        for right_id in target_rights {
            if let Some(rc) = self.rights.get(right_id) {
                return Some(rc);
            }
        }
        None
    }

    /// Check if this credential has ALL of the given rights (for AND policies).
    pub fn has_all_rights(&self, right_ids: &[u64]) -> bool {
        right_ids.iter().all(|id| self.rights.contains_key(id))
    }

    /// Find the first conjunction (set of rights) that this credential satisfies.
    ///
    /// Each inner Vec represents an AND of rights (a conjunction).
    /// The outer Vec represents an OR of these conjunctions (DNF).
    /// Returns the first conjunction that the user can satisfy.
    pub fn find_satisfying_conjunction(&self, dnf: &[Vec<u64>]) -> Option<Vec<u64>> {
        for conjunction in dnf {
            if self.has_all_rights(conjunction) {
                return Some(conjunction.clone());
            }
        }
        None
    }

    /// Get all rights for a given set of right IDs (for compound decryption).
    pub fn get_rights_for_ids(&self, right_ids: &[u64]) -> Option<Vec<&RightCredential>> {
        let mut result = Vec::with_capacity(right_ids.len());
        for id in right_ids {
            match self.rights.get(id) {
                Some(rc) => result.push(rc),
                None => return None,
            }
        }
        Some(result)
    }
}

impl std::fmt::Debug for UserCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserCredential")
            .field("num_rights", &self.rights.len())
            .field("right_ids", &self.rights.keys().collect::<Vec<_>>())
            .field("user_secret", &"[REDACTED]")
            .finish()
    }
}

/// Derive a decryption key scalar from MKVAC verifier secrets.
///
/// dk = H("GATED-KEM-DK" || x_0 || x_1 || ... || x_n || right_id)
pub(crate) fn derive_decryption_key(vsk: &VerifierSecret, right_id: u64) -> Scalar {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"GATED-KEM-DK-v1");
    hasher.update(&right_id.to_le_bytes());

    for x in &vsk.x_0_to_x_n {
        hasher.update(x.as_bytes());
    }

    let hash = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&hash);
    Scalar::from_bytes_mod_order(arr)
}
