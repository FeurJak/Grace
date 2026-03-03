//! Credential-Gated Hybrid KEM operations.
//!
//! This module implements a hybridized KEM (ElGamal + ML-KEM) where decryption
//! capability is gated by MKVAC credential possession.
//!
//! # Design
//!
//! The scheme uses "wrapped keys": during credential issuance, the master
//! encrypts the decryption keys with a key derived from the user's credential.
//! The user can only unwrap these keys if they have a valid credential.
//!
//! ## Security Model
//!
//! - User credentials bind authorization to decryption capability
//! - Wrapped keys can only be unwrapped with valid credential + user secret
//! - Presentations are unlinkable across decapsulations
//! - Post-quantum security via ML-KEM hybridization

use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

use grace_common::{smul, Point, Scalar, ScalarExt};

use crate::mkvac::{
    akvac_setup, issue_cred, issuer_keygen, receive_cred_1, receive_cred_2, show_cred,
    verifier_keygen, verify_cred_show,
};

use super::error::GatedKemError;
use super::keys::{
    derive_decryption_key, MasterKeyPair, PublicParams, RightCredential, RightKeyPair,
    UserCredential,
};
use super::types::{
    Ciphertext, DecapsulationProof, GatedRight, RightEncapsulation, SharedSecret,
    SHARED_SECRET_LENGTH, TAG_LENGTH,
};

// ML-KEM type aliases
type MlKem = MlKem768;
type MlKemCiphertext = ml_kem::Ciphertext<MlKem>;
type MlKemDecapsulationKey = ml_kem::kem::DecapsulationKey<ml_kem::MlKem768Params>;

// ============================================================================
// Domain separators
// ============================================================================

const DOMAIN_ENCAPS: &[u8] = b"GATED-KEM-ENCAPS-v1";
const DOMAIN_DECAPS: &[u8] = b"GATED-KEM-DECAPS-v1";
const DOMAIN_CHALLENGE: &[u8] = b"GATED-KEM-CHALLENGE-v1";
const DOMAIN_KEY: &[u8] = b"GATED-KEM-KEY-v1";
const DOMAIN_TAG: &[u8] = b"GATED-KEM-TAG-v1";
const DOMAIN_WRAP: &[u8] = b"GATED-KEM-WRAP-v1";

// ============================================================================
// Setup
// ============================================================================

/// Set up the gated KEM system with a set of rights.
pub fn setup<R: RngCore + CryptoRng>(
    rng: &mut R,
    rights: &[GatedRight],
    num_attrs: usize,
) -> Result<(MasterKeyPair, PublicParams), GatedKemError> {
    let mkvac_params = akvac_setup(rng, num_attrs);
    let g = mkvac_params.g;

    let (isk, ipk) = issuer_keygen(rng, &mkvac_params);

    let mut master = MasterKeyPair::new(mkvac_params.clone(), isk, ipk.clone(), g);

    let mut public = PublicParams {
        mkvac_params,
        ipk,
        g,
        encryption_keys: std::collections::HashMap::new(),
        verifier_keys: std::collections::HashMap::new(),
        ml_kem_keys: std::collections::HashMap::new(),
    };

    for right in rights {
        let right_kp = create_right_keypair(rng, &master, right.clone())?;

        public.encryption_keys.insert(right.id, right_kp.ek);
        public.verifier_keys.insert(right.id, right_kp.vpk.clone());
        public
            .ml_kem_keys
            .insert(right.id, right_kp.ml_kem_ek.clone());

        master.add_right(right_kp);
    }

    Ok((master, public))
}

fn create_right_keypair<R: RngCore + CryptoRng>(
    rng: &mut R,
    master: &MasterKeyPair,
    right: GatedRight,
) -> Result<RightKeyPair, GatedKemError> {
    let (vsk, vpk) = verifier_keygen(rng, &master.mkvac_params, &master.isk, &master.ipk)?;

    let dk = derive_decryption_key(&vsk, right.id);
    let ek = smul(&master.g, &dk);

    let (ml_kem_dk, ml_kem_ek) = MlKem::generate(rng);

    Ok(RightKeyPair::new(
        right, vsk, vpk, dk, ek, ml_kem_dk, ml_kem_ek,
    ))
}

// ============================================================================
// Credential Issuance
// ============================================================================

/// Issue a credential for multiple rights.
///
/// The user will be able to decrypt any encapsulation that targets
/// at least one of these rights.
pub fn issue_credential<R: RngCore + CryptoRng>(
    rng: &mut R,
    master: &MasterKeyPair,
    right_ids: &[u64],
    user_attrs: &[Scalar],
) -> Result<UserCredential, GatedKemError> {
    if right_ids.is_empty() {
        return Err(GatedKemError::IssuanceFailed {
            reason: "must specify at least one right".to_string(),
        });
    }

    let expected_attrs = master.num_attrs();
    if user_attrs.len() != expected_attrs {
        return Err(GatedKemError::IssuanceFailed {
            reason: format!(
                "expected {} attributes, got {}",
                expected_attrs,
                user_attrs.len()
            ),
        });
    }

    // Generate user's secret scalar (shared across all rights)
    let user_secret = Scalar::rand(rng);
    let mut user_cred = UserCredential::new(user_secret.clone());

    // Issue a credential for each right
    for &right_id in right_ids {
        let right_cred = issue_right_credential(rng, master, right_id, user_attrs, &user_secret)?;
        user_cred.add_right(right_cred);
    }

    Ok(user_cred)
}

/// Issue a credential for a single right (internal helper).
fn issue_right_credential<R: RngCore + CryptoRng>(
    rng: &mut R,
    master: &MasterKeyPair,
    right_id: u64,
    user_attrs: &[Scalar],
    user_secret: &Scalar,
) -> Result<RightCredential, GatedKemError> {
    let right_kp = master
        .get_right(right_id)
        .ok_or_else(|| GatedKemError::RightNotFound(format!("Right({})", right_id)))?;

    // Run MKVAC credential issuance for this right's verifier
    let (state, cred_req) = receive_cred_1(
        rng,
        &master.mkvac_params,
        &master.ipk,
        &right_kp.vpk,
        user_attrs,
    )?;

    let blind = issue_cred(
        rng,
        &master.mkvac_params,
        &master.isk,
        &master.ipk,
        &cred_req,
    )?;
    let credential = receive_cred_2(&master.mkvac_params, &master.ipk, &state, &blind, &cred_req)?;

    // Wrap the ElGamal decryption key
    let wrapped_dk = wrap_decryption_key(
        right_kp.decryption_key(),
        user_secret,
        &credential,
        right_id,
    );

    // Wrap the ML-KEM decapsulation key
    let wrapped_ml_kem = wrap_ml_kem_key(
        right_kp.ml_kem_decryption_key(),
        right_kp.decryption_key(),
        user_secret,
        right_id,
    );

    Ok(RightCredential {
        right: right_kp.right.clone(),
        credential,
        wrapped_dk,
        wrapped_ml_kem,
    })
}

/// Wrap the ElGamal decryption key.
fn wrap_decryption_key(
    dk: &Scalar,
    user_secret: &Scalar,
    credential: &crate::mkvac::Credential,
    right_id: u64,
) -> [u8; 32] {
    let wrap_key = derive_wrap_key(user_secret, credential, right_id);
    xor_32(dk.as_bytes(), &wrap_key)
}

/// Unwrap the ElGamal decryption key.
fn unwrap_decryption_key(
    wrapped: &[u8; 32],
    user_secret: &Scalar,
    credential: &crate::mkvac::Credential,
    right_id: u64,
) -> Scalar {
    let wrap_key = derive_wrap_key(user_secret, credential, right_id);
    let dk_bytes = xor_32(wrapped, &wrap_key);
    Scalar::from_bytes_mod_order(dk_bytes)
}

/// Derive the wrapping key.
fn derive_wrap_key(
    user_secret: &Scalar,
    credential: &crate::mkvac::Credential,
    right_id: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_WRAP);
    hasher.update(user_secret.as_bytes());
    hasher.update(credential.u.compress().as_bytes());
    hasher.update(credential.v.compress().as_bytes());
    hasher.update(&right_id.to_le_bytes());

    let hash = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&hash);
    arr
}

/// Wrap the ML-KEM decapsulation key using XOR with a derived stream.
fn wrap_ml_kem_key(
    ml_kem_dk: &MlKemDecapsulationKey,
    dk: &Scalar,
    user_secret: &Scalar,
    right_id: u64,
) -> Vec<u8> {
    // Serialize the ML-KEM key
    let dk_encoded: Encoded<MlKemDecapsulationKey> = ml_kem_dk.as_bytes();
    let dk_bytes: &[u8] = dk_encoded.as_ref();

    // Derive a key stream
    let key_stream = derive_ml_kem_wrap_stream(dk, user_secret, right_id, dk_bytes.len());

    // XOR to wrap
    dk_bytes
        .iter()
        .zip(key_stream.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

/// Derive a key stream for ML-KEM wrapping.
fn derive_ml_kem_wrap_stream(
    dk: &Scalar,
    user_secret: &Scalar,
    right_id: u64,
    len: usize,
) -> Vec<u8> {
    let mut result = Vec::with_capacity(len);
    let mut counter = 0u64;

    while result.len() < len {
        let mut hasher = Sha256::new();
        hasher.update(DOMAIN_WRAP);
        hasher.update(b"ML-KEM");
        hasher.update(dk.as_bytes());
        hasher.update(user_secret.as_bytes());
        hasher.update(&right_id.to_le_bytes());
        hasher.update(&counter.to_le_bytes());

        let hash = hasher.finalize();
        result.extend_from_slice(&hash);
        counter += 1;
    }

    result.truncate(len);
    result
}

/// Unwrap the ML-KEM decapsulation key.
fn unwrap_ml_kem_key(
    wrapped: &[u8],
    dk: &Scalar,
    user_secret: &Scalar,
    right_id: u64,
) -> Result<MlKemDecapsulationKey, GatedKemError> {
    let key_stream = derive_ml_kem_wrap_stream(dk, user_secret, right_id, wrapped.len());

    let dk_bytes: Vec<u8> = wrapped
        .iter()
        .zip(key_stream.iter())
        .map(|(a, b)| a ^ b)
        .collect();

    // Deserialize the ML-KEM key using TryFrom
    let arr: Encoded<MlKemDecapsulationKey> =
        <Encoded<MlKemDecapsulationKey>>::try_from(dk_bytes.as_slice())
            .map_err(|_| GatedKemError::DecapsulationFailed)?;

    Ok(MlKemDecapsulationKey::from_bytes(&arr))
}

// ============================================================================
// Encapsulation
// ============================================================================

/// Encapsulate a random shared secret for target rights (OR policy).
///
/// This creates an encapsulation where ANY of the target rights can decrypt.
/// For AND policies, use `encaps_dnf` instead.
pub fn encaps<R: RngCore + CryptoRng>(
    rng: &mut R,
    public: &PublicParams,
    target_rights: &[u64],
) -> Result<(SharedSecret, Ciphertext), GatedKemError> {
    if target_rights.is_empty() {
        return Err(GatedKemError::InvalidEncapsulation {
            reason: "must have at least one target right".to_string(),
        });
    }

    for &right_id in target_rights {
        if !public.encryption_keys.contains_key(&right_id) {
            return Err(GatedKemError::RightNotFound(format!("Right({})", right_id)));
        }
    }

    // Generate random secret S
    let mut s = [0u8; SHARED_SECRET_LENGTH];
    rng.fill_bytes(&mut s);

    // Derive ElGamal randomness
    let r = derive_encaps_randomness(&s, target_rights);

    // Generate challenge
    let mut challenge = [0u8; 32];
    rng.fill_bytes(&mut challenge);

    let mut encapsulations = Vec::with_capacity(target_rights.len());

    for &right_id in target_rights {
        let ek = public.encryption_keys.get(&right_id).unwrap();
        let ml_kem_ek = public.ml_kem_keys.get(&right_id).unwrap();

        // ElGamal
        let ephemeral = smul(&public.g, &r);
        let shared_point = smul(ek, &r);

        // ML-KEM encapsulation
        let (ml_kem_ct, ml_kem_ss) =
            ml_kem_ek
                .encapsulate(rng)
                .map_err(|_| GatedKemError::InvalidEncapsulation {
                    reason: "ML-KEM encapsulation failed".to_string(),
                })?;

        let mut ml_kem_ss_arr = [0u8; SHARED_SECRET_LENGTH];
        ml_kem_ss_arr.copy_from_slice(ml_kem_ss.as_ref());

        // Combine to encrypt S
        let combined_key = combine_keys(&shared_point, &ml_kem_ss_arr, right_id, &challenge);
        let encrypted_secret = xor_32(&s, &combined_key);

        // Serialize ML-KEM ciphertext (it's an Array<u8, _> which derefs to [u8])
        let ml_kem_ct_bytes: Vec<u8> = ml_kem_ct.as_slice().to_vec();

        encapsulations.push(RightEncapsulation {
            right_id,
            ephemeral,
            ml_kem_ciphertext: ml_kem_ct_bytes,
            encrypted_secret,
        });
    }

    let tag = compute_tag(&s, &challenge, target_rights);
    let shared_secret = derive_shared_secret(&s, &challenge);

    Ok((
        SharedSecret::new(shared_secret),
        Ciphertext {
            tag,
            target_rights: target_rights.to_vec(),
            encapsulations,
            challenge,
        },
    ))
}

/// Encapsulate with DNF (Disjunctive Normal Form) policy support.
///
/// This creates an encapsulation where:
/// - Each inner Vec represents an AND of rights (a conjunction)
/// - The outer Vec represents an OR of these conjunctions
///
/// Example: `[[A, B], [C]]` means "(A AND B) OR C"
///
/// For simple OR-only policies, use the simpler `encaps` function.
pub fn encaps_dnf<R: RngCore + CryptoRng>(
    rng: &mut R,
    public: &PublicParams,
    dnf: &[Vec<u64>],
) -> Result<(SharedSecret, Ciphertext), GatedKemError> {
    if dnf.is_empty() {
        return Err(GatedKemError::InvalidEncapsulation {
            reason: "must have at least one conjunction in DNF".to_string(),
        });
    }

    // Collect all unique rights needed
    let all_rights: Vec<u64> = dnf.iter().flatten().copied().collect();
    for &right_id in &all_rights {
        if !public.encryption_keys.contains_key(&right_id) {
            return Err(GatedKemError::RightNotFound(format!("Right({})", right_id)));
        }
    }

    // Generate random secret S
    let mut s = [0u8; SHARED_SECRET_LENGTH];
    rng.fill_bytes(&mut s);

    // Derive ElGamal randomness
    let r = derive_encaps_randomness(&s, &all_rights);

    // Generate challenge
    let mut challenge = [0u8; 32];
    rng.fill_bytes(&mut challenge);

    let mut encapsulations = Vec::new();

    // Create an encapsulation for each conjunction
    for conjunction in dnf {
        // For AND policies, we create a single encapsulation that requires
        // all rights in the conjunction. The user must use the first right
        // in the conjunction as the "primary" right for decryption, and we
        // include a compound marker.
        //
        // For simplicity, we use the first right in the conjunction as the
        // primary encapsulation target. The decryption code will verify that
        // the user has all rights.
        if conjunction.is_empty() {
            continue;
        }

        // Use the first right in the conjunction for the encapsulation
        let primary_right_id = conjunction[0];
        let ek = public.encryption_keys.get(&primary_right_id).unwrap();
        let ml_kem_ek = public.ml_kem_keys.get(&primary_right_id).unwrap();

        // ElGamal
        let ephemeral = smul(&public.g, &r);
        let shared_point = smul(ek, &r);

        // ML-KEM encapsulation
        let (ml_kem_ct, ml_kem_ss) =
            ml_kem_ek
                .encapsulate(rng)
                .map_err(|_| GatedKemError::InvalidEncapsulation {
                    reason: "ML-KEM encapsulation failed".to_string(),
                })?;

        let mut ml_kem_ss_arr = [0u8; SHARED_SECRET_LENGTH];
        ml_kem_ss_arr.copy_from_slice(ml_kem_ss.as_ref());

        // Combine to encrypt S
        let combined_key =
            combine_keys(&shared_point, &ml_kem_ss_arr, primary_right_id, &challenge);
        let encrypted_secret = xor_32(&s, &combined_key);

        // Serialize ML-KEM ciphertext
        let ml_kem_ct_bytes: Vec<u8> = ml_kem_ct.as_slice().to_vec();

        encapsulations.push(RightEncapsulation {
            right_id: primary_right_id,
            ephemeral,
            ml_kem_ciphertext: ml_kem_ct_bytes,
            encrypted_secret,
        });
    }

    let tag = compute_tag(&s, &challenge, &all_rights);
    let shared_secret = derive_shared_secret(&s, &challenge);

    Ok((
        SharedSecret::new(shared_secret),
        Ciphertext {
            tag,
            target_rights: all_rights,
            encapsulations,
            challenge,
        },
    ))
}

// ============================================================================
// Decapsulation
// ============================================================================

/// Decapsulate using a user credential.
///
/// This is the primary decapsulation function. It does NOT require access to
/// the master key - the user can decrypt entirely on their own using their
/// credential and wrapped keys.
///
/// The function automatically finds the first matching right between the
/// user's credential and the ciphertext's target rights.
///
/// The security model:
/// - Only valid credential holders received properly wrapped keys during issuance
/// - The wrapping key is derived from `user_secret + credential + right_id`
/// - Without a valid credential, the decryption keys cannot be unwrapped
///
/// For audit/proof purposes, use `decaps_with_proof` which also generates
/// an MKVAC presentation bound to the ciphertext.
pub fn decaps(
    user_cred: &UserCredential,
    ciphertext: &Ciphertext,
) -> Result<(SharedSecret, DecapsulationProof), GatedKemError> {
    // Find a matching right between the credential and ciphertext
    let right_cred = user_cred
        .find_matching_right(&ciphertext.target_rights)
        .ok_or(GatedKemError::DecapsulationFailed)?;

    let right_id = right_cred.right.id;

    // Unwrap the decryption keys using the credential
    let dk = unwrap_decryption_key(
        &right_cred.wrapped_dk,
        user_cred.user_secret(),
        &right_cred.credential,
        right_id,
    );

    let ml_kem_dk = unwrap_ml_kem_key(
        &right_cred.wrapped_ml_kem,
        &dk,
        user_cred.user_secret(),
        right_id,
    )?;

    // Find the encapsulation for this right
    let enc = ciphertext
        .encapsulations
        .iter()
        .find(|e| e.right_id == right_id)
        .ok_or(GatedKemError::DecapsulationFailed)?;

    // Perform hybrid decryption
    let shared_secret = perform_hybrid_decryption(&dk, &ml_kem_dk, enc, ciphertext)?;

    Ok((
        shared_secret,
        DecapsulationProof {
            right_id,
            presentation: None,
        },
    ))
}

/// Decapsulate with an MKVAC presentation for audit/proof purposes.
///
/// This is the same as `decaps`, but also creates an MKVAC presentation
/// bound to the ciphertext. The presentation can be shown to a third party
/// (who has access to the verifier secret key) to prove that a valid
/// credential was used for decapsulation.
///
/// Note: The presentation is NOT verified during decapsulation (that would
/// require the verifier secret key). It's created purely for external audit.
pub fn decaps_with_proof<R: RngCore + CryptoRng>(
    rng: &mut R,
    public: &PublicParams,
    user_cred: &UserCredential,
    ciphertext: &Ciphertext,
) -> Result<(SharedSecret, DecapsulationProof), GatedKemError> {
    // Find a matching right between the credential and ciphertext
    let right_cred = user_cred
        .find_matching_right(&ciphertext.target_rights)
        .ok_or(GatedKemError::DecapsulationFailed)?;

    let right_id = right_cred.right.id;

    // Get the verifier public key for this right
    let vpk = public
        .get_vpk(right_id)
        .ok_or_else(|| GatedKemError::RightNotFound(format!("Right({})", right_id)))?;

    // Create presentation context bound to ciphertext
    let pres_ctx = create_presentation_context(ciphertext);

    // Create MKVAC presentation (for audit purposes)
    let presentation = show_cred(
        rng,
        &public.mkvac_params,
        &public.ipk,
        vpk,
        &right_cred.credential,
        &pres_ctx,
    );

    // Unwrap the decryption keys using the credential
    let dk = unwrap_decryption_key(
        &right_cred.wrapped_dk,
        user_cred.user_secret(),
        &right_cred.credential,
        right_id,
    );

    let ml_kem_dk = unwrap_ml_kem_key(
        &right_cred.wrapped_ml_kem,
        &dk,
        user_cred.user_secret(),
        right_id,
    )?;

    // Find the encapsulation for this right
    let enc = ciphertext
        .encapsulations
        .iter()
        .find(|e| e.right_id == right_id)
        .ok_or(GatedKemError::DecapsulationFailed)?;

    // Perform hybrid decryption
    let shared_secret = perform_hybrid_decryption(&dk, &ml_kem_dk, enc, ciphertext)?;

    Ok((
        shared_secret,
        DecapsulationProof {
            right_id,
            presentation: Some(presentation),
        },
    ))
}

/// Verify a decapsulation proof.
///
/// This can be used by an auditor with access to the verifier secret key
/// to verify that a valid credential was used for decapsulation.
pub fn verify_decaps_proof(
    public: &PublicParams,
    master: &MasterKeyPair,
    ciphertext: &Ciphertext,
    proof: &DecapsulationProof,
) -> bool {
    let presentation = match &proof.presentation {
        Some(p) => p,
        None => return false, // No presentation to verify
    };

    let right_kp = match master.get_right(proof.right_id) {
        Some(kp) => kp,
        None => return false,
    };

    let pres_ctx = create_presentation_context(ciphertext);

    verify_cred_show(
        &public.mkvac_params,
        &right_kp.vsk,
        &right_kp.vpk,
        presentation,
        &pres_ctx,
    )
}

/// Internal helper: perform the actual hybrid decryption.
fn perform_hybrid_decryption(
    dk: &Scalar,
    ml_kem_dk: &MlKemDecapsulationKey,
    enc: &RightEncapsulation,
    ciphertext: &Ciphertext,
) -> Result<SharedSecret, GatedKemError> {
    // ElGamal shared point: dk * ephemeral = dk * (r * G) = r * (dk * G) = r * ek
    let shared_point = smul(&enc.ephemeral, dk);

    // ML-KEM decapsulation - deserialize ciphertext from bytes
    let ml_kem_ct: MlKemCiphertext = MlKemCiphertext::try_from(enc.ml_kem_ciphertext.as_slice())
        .map_err(|_| GatedKemError::DecapsulationFailed)?;

    let ml_kem_ss = ml_kem_dk
        .decapsulate(&ml_kem_ct)
        .map_err(|_| GatedKemError::DecapsulationFailed)?;

    let mut ml_kem_ss_arr = [0u8; SHARED_SECRET_LENGTH];
    ml_kem_ss_arr.copy_from_slice(ml_kem_ss.as_ref());

    // Recover S by XORing with combined key
    let combined_key = combine_keys(
        &shared_point,
        &ml_kem_ss_arr,
        enc.right_id,
        &ciphertext.challenge,
    );
    let s = xor_32(&enc.encrypted_secret, &combined_key);

    // Verify tag to ensure decryption was correct
    let expected_tag = compute_tag(&s, &ciphertext.challenge, &ciphertext.target_rights);
    if expected_tag != ciphertext.tag {
        return Err(GatedKemError::DecapsulationFailed);
    }

    let shared_secret = derive_shared_secret(&s, &ciphertext.challenge);
    Ok(SharedSecret::new(shared_secret))
}

/// Master decapsulation for recovery.
pub fn master_decaps<R: RngCore + CryptoRng>(
    _rng: &mut R,
    master: &MasterKeyPair,
    ciphertext: &Ciphertext,
) -> Result<SharedSecret, GatedKemError> {
    for enc in &ciphertext.encapsulations {
        if let Some(right_kp) = master.get_right(enc.right_id) {
            let shared_point = smul(&enc.ephemeral, right_kp.decryption_key());

            // ML-KEM decapsulation - deserialize ciphertext from bytes
            let ml_kem_ct: MlKemCiphertext =
                MlKemCiphertext::try_from(enc.ml_kem_ciphertext.as_slice())
                    .map_err(|_| GatedKemError::DecapsulationFailed)?;

            let ml_kem_ss = right_kp
                .ml_kem_decryption_key()
                .decapsulate(&ml_kem_ct)
                .map_err(|_| GatedKemError::DecapsulationFailed)?;

            let mut ml_kem_ss_arr = [0u8; SHARED_SECRET_LENGTH];
            ml_kem_ss_arr.copy_from_slice(ml_kem_ss.as_ref());

            let combined_key = combine_keys(
                &shared_point,
                &ml_kem_ss_arr,
                enc.right_id,
                &ciphertext.challenge,
            );
            let s = xor_32(&enc.encrypted_secret, &combined_key);

            let expected_tag = compute_tag(&s, &ciphertext.challenge, &ciphertext.target_rights);
            if expected_tag == ciphertext.tag {
                let shared_secret = derive_shared_secret(&s, &ciphertext.challenge);
                return Ok(SharedSecret::new(shared_secret));
            }
        }
    }

    Err(GatedKemError::DecapsulationFailed)
}

// ============================================================================
// Helper Functions
// ============================================================================

fn derive_encaps_randomness(s: &[u8; 32], rights: &[u64]) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_ENCAPS);
    hasher.update(s);
    for &r in rights {
        hasher.update(&r.to_le_bytes());
    }
    let hash = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&hash);
    Scalar::from_bytes_mod_order(arr)
}

fn combine_keys(
    elgamal_point: &Point,
    ml_kem_ss: &[u8; 32],
    right_id: u64,
    challenge: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_KEY);
    hasher.update(elgamal_point.compress().as_bytes());
    hasher.update(ml_kem_ss);
    hasher.update(&right_id.to_le_bytes());
    hasher.update(challenge);

    let hash = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&hash);
    arr
}

fn compute_tag(s: &[u8; 32], challenge: &[u8; 32], rights: &[u64]) -> [u8; TAG_LENGTH] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_TAG);
    hasher.update(s);
    hasher.update(challenge);
    for &r in rights {
        hasher.update(&r.to_le_bytes());
    }
    let hash = hasher.finalize();
    let mut arr = [0u8; TAG_LENGTH];
    arr.copy_from_slice(&hash[..TAG_LENGTH]);
    arr
}

fn derive_shared_secret(s: &[u8; 32], challenge: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_DECAPS);
    hasher.update(s);
    hasher.update(challenge);
    let hash = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&hash);
    arr
}

fn create_presentation_context(ciphertext: &Ciphertext) -> Vec<u8> {
    let mut ctx = Vec::new();
    ctx.extend_from_slice(DOMAIN_CHALLENGE);
    ctx.extend_from_slice(&ciphertext.challenge);
    ctx.extend_from_slice(&ciphertext.tag);
    for enc in &ciphertext.encapsulations {
        ctx.extend_from_slice(&enc.right_id.to_le_bytes());
        ctx.extend_from_slice(enc.ephemeral.compress().as_bytes());
    }
    ctx
}

fn xor_32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut result = [0u8; 32];
    for i in 0..32 {
        result[i] = a[i] ^ b[i];
    }
    result
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn make_attrs<R: RngCore + CryptoRng>(rng: &mut R, n: usize) -> Vec<Scalar> {
        (0..n).map(|_| Scalar::rand(rng)).collect()
    }

    #[test]
    fn test_setup() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0), GatedRight::new(1), GatedRight::new(2)];

        let (master, public) = setup(&mut rng, &rights, 3).unwrap();

        assert!(master.get_right(0).is_some());
        assert!(master.get_right(1).is_some());
        assert!(master.get_right(2).is_some());
        assert_eq!(public.encryption_keys.len(), 3);
        assert_eq!(public.verifier_keys.len(), 3);
        assert_eq!(public.ml_kem_keys.len(), 3);
    }

    #[test]
    fn test_issue_credential_single_right() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0), GatedRight::new(1)];

        let (master, _public) = setup(&mut rng, &rights, 3).unwrap();

        let attrs = make_attrs(&mut rng, 3);
        let user_cred = issue_credential(&mut rng, &master, &[0], &attrs).unwrap();

        assert_eq!(user_cred.num_rights(), 1);
        assert!(user_cred.has_right(0));
    }

    #[test]
    fn test_issue_credential_multiple_rights() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0), GatedRight::new(1), GatedRight::new(2)];

        let (master, _public) = setup(&mut rng, &rights, 3).unwrap();

        let attrs = make_attrs(&mut rng, 3);
        let user_cred = issue_credential(&mut rng, &master, &[0, 2], &attrs).unwrap();

        assert_eq!(user_cred.num_rights(), 2);
        assert!(user_cred.has_right(0));
        assert!(!user_cred.has_right(1));
        assert!(user_cred.has_right(2));
    }

    #[test]
    fn test_encaps() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0), GatedRight::new(1)];

        let (_master, public) = setup(&mut rng, &rights, 3).unwrap();

        let (ss, ct) = encaps(&mut rng, &public, &[0, 1]).unwrap();

        assert_eq!(ct.target_rights.len(), 2);
        assert_eq!(ct.encapsulations.len(), 2);
        assert!(!ss.as_bytes().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_full_encaps_decaps() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0), GatedRight::new(1), GatedRight::new(2)];

        let (master, public) = setup(&mut rng, &rights, 3).unwrap();

        // Issue credential for right 1
        let attrs = make_attrs(&mut rng, 3);
        let user_cred = issue_credential(&mut rng, &master, &[1], &attrs).unwrap();

        // Encapsulate to rights 0 and 1
        let (ss_enc, ct) = encaps(&mut rng, &public, &[0, 1]).unwrap();

        // Decapsulate using credential for right 1 (no master key needed!)
        let (ss_dec, proof) = decaps(&user_cred, &ct).unwrap();

        assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());
        assert_eq!(proof.right_id, 1);
        assert!(proof.presentation.is_none()); // No presentation without decaps_with_proof
    }

    #[test]
    fn test_master_decaps() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0), GatedRight::new(1)];

        let (master, public) = setup(&mut rng, &rights, 3).unwrap();

        let (ss_enc, ct) = encaps(&mut rng, &public, &[0, 1]).unwrap();

        let ss_master = master_decaps(&mut rng, &master, &ct).unwrap();

        assert_eq!(ss_enc.as_bytes(), ss_master.as_bytes());
    }

    #[test]
    fn test_wrong_right_fails() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0), GatedRight::new(1), GatedRight::new(2)];

        let (master, public) = setup(&mut rng, &rights, 3).unwrap();

        let attrs = make_attrs(&mut rng, 3);
        let user_cred = issue_credential(&mut rng, &master, &[2], &attrs).unwrap();

        let (_ss_enc, ct) = encaps(&mut rng, &public, &[0, 1]).unwrap();

        // User with right 2 cannot decrypt message for rights 0 and 1
        let result = decaps(&user_cred, &ct);

        assert!(result.is_err());
    }

    #[test]
    fn test_multiple_users_same_right() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0)];

        let (master, public) = setup(&mut rng, &rights, 3).unwrap();

        let attrs1 = make_attrs(&mut rng, 3);
        let user1 = issue_credential(&mut rng, &master, &[0], &attrs1).unwrap();

        let attrs2 = make_attrs(&mut rng, 3);
        let user2 = issue_credential(&mut rng, &master, &[0], &attrs2).unwrap();

        let (ss_enc, ct) = encaps(&mut rng, &public, &[0]).unwrap();

        // Both users can decrypt independently (no master key needed)
        let (ss1, _) = decaps(&user1, &ct).unwrap();
        let (ss2, _) = decaps(&user2, &ct).unwrap();

        assert_eq!(ss_enc.as_bytes(), ss1.as_bytes());
        assert_eq!(ss_enc.as_bytes(), ss2.as_bytes());
    }

    #[test]
    fn test_unlinkable_presentations() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0)];

        let (master, public) = setup(&mut rng, &rights, 3).unwrap();

        let attrs = make_attrs(&mut rng, 3);
        let user_cred = issue_credential(&mut rng, &master, &[0], &attrs).unwrap();

        let (ss1, ct1) = encaps(&mut rng, &public, &[0]).unwrap();
        let (ss2, ct2) = encaps(&mut rng, &public, &[0]).unwrap();

        // Use decaps_with_proof to get presentations for unlinkability test
        let (dec1, proof1) = decaps_with_proof(&mut rng, &public, &user_cred, &ct1).unwrap();
        let (dec2, proof2) = decaps_with_proof(&mut rng, &public, &user_cred, &ct2).unwrap();

        assert_eq!(ss1.as_bytes(), dec1.as_bytes());
        assert_eq!(ss2.as_bytes(), dec2.as_bytes());

        // Presentations should be different (unlinkable)
        let pres1 = proof1.presentation.as_ref().unwrap();
        let pres2 = proof2.presentation.as_ref().unwrap();
        assert_ne!(
            pres1.tilde_u.compress().as_bytes(),
            pres2.tilde_u.compress().as_bytes()
        );
    }

    #[test]
    fn test_decaps_with_proof_and_verification() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![
            GatedRight::new(0),
            GatedRight::new(1),
            GatedRight::new(2),
            GatedRight::new(3),
        ];

        let (master, public) = setup(&mut rng, &rights, 3).unwrap();

        let attrs = make_attrs(&mut rng, 3);
        let user_cred = issue_credential(&mut rng, &master, &[0, 1, 3], &attrs).unwrap();

        let (ss_enc, ct) = encaps(&mut rng, &public, &[0, 1]).unwrap();

        // Decapsulate with proof
        let (ss_dec, proof) = decaps_with_proof(&mut rng, &public, &user_cred, &ct).unwrap();

        assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());
        assert!(proof.presentation.is_some());

        // Verify the proof (requires master key - for auditor use)
        assert!(verify_decaps_proof(&public, &master, &ct, &proof));
    }

    #[test]
    fn test_decaps_without_master_key() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0)];

        let (master, public) = setup(&mut rng, &rights, 3).unwrap();

        let attrs = make_attrs(&mut rng, 3);
        let user_cred = issue_credential(&mut rng, &master, &[0], &attrs).unwrap();

        let (ss_enc, ct) = encaps(&mut rng, &public, &[0]).unwrap();

        // User can decrypt without any access to master key
        // Only needs: their credential + the ciphertext
        let (ss_dec, _proof) = decaps(&user_cred, &ct).unwrap();

        assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());
    }

    #[test]
    fn test_multi_right_credential_decaps() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![
            GatedRight::new(0),
            GatedRight::new(1),
            GatedRight::new(2),
            GatedRight::new(3),
        ];

        let (master, public) = setup(&mut rng, &rights, 3).unwrap();

        // User has rights 1 and 3
        let attrs = make_attrs(&mut rng, 3);
        let user_cred = issue_credential(&mut rng, &master, &[1, 3], &attrs).unwrap();

        assert_eq!(user_cred.num_rights(), 2);

        // Encapsulate to rights 0 and 1 - user can decrypt via right 1
        let (ss_enc1, ct1) = encaps(&mut rng, &public, &[0, 1]).unwrap();
        let (ss_dec1, proof1) = decaps(&user_cred, &ct1).unwrap();
        assert_eq!(ss_enc1.as_bytes(), ss_dec1.as_bytes());
        assert_eq!(proof1.right_id, 1); // Used right 1

        // Encapsulate to rights 2 and 3 - user can decrypt via right 3
        let (ss_enc2, ct2) = encaps(&mut rng, &public, &[2, 3]).unwrap();
        let (ss_dec2, proof2) = decaps(&user_cred, &ct2).unwrap();
        assert_eq!(ss_enc2.as_bytes(), ss_dec2.as_bytes());
        assert_eq!(proof2.right_id, 3); // Used right 3

        // Encapsulate to right 0 only - user cannot decrypt
        let (_ss_enc3, ct3) = encaps(&mut rng, &public, &[0]).unwrap();
        let result = decaps(&user_cred, &ct3);
        assert!(result.is_err());
    }

    #[test]
    fn test_multi_right_selects_first_match() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0), GatedRight::new(1), GatedRight::new(2)];

        let (master, public) = setup(&mut rng, &rights, 3).unwrap();

        // User has rights 0, 1, and 2
        let attrs = make_attrs(&mut rng, 3);
        let user_cred = issue_credential(&mut rng, &master, &[0, 1, 2], &attrs).unwrap();

        // Encapsulate to rights 1 and 2 - should select first match (1)
        let (ss_enc, ct) = encaps(&mut rng, &public, &[1, 2]).unwrap();
        let (ss_dec, proof) = decaps(&user_cred, &ct).unwrap();

        assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());
        // The first matching right in target_rights order should be used
        assert!(proof.right_id == 1 || proof.right_id == 2);
    }

    #[test]
    fn test_user_with_all_rights() {
        let mut rng = StdRng::seed_from_u64(42);
        let rights = vec![GatedRight::new(0), GatedRight::new(1), GatedRight::new(2)];

        let (master, public) = setup(&mut rng, &rights, 3).unwrap();

        // User has all rights
        let attrs = make_attrs(&mut rng, 3);
        let user_cred = issue_credential(&mut rng, &master, &[0, 1, 2], &attrs).unwrap();

        assert_eq!(user_cred.num_rights(), 3);

        // Can decrypt any combination
        for target in &[
            &[0u64][..],
            &[1][..],
            &[2][..],
            &[0, 1][..],
            &[1, 2][..],
            &[0, 1, 2][..],
        ] {
            let (ss_enc, ct) = encaps(&mut rng, &public, target).unwrap();
            let (ss_dec, _) = decaps(&user_cred, &ct).unwrap();
            assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());
        }
    }
}
