//! Credential-Gated Key Encapsulation Mechanism (CG-KEM)
//!
//! This module integrates MKVAC anonymous credentials with ABE-style key encapsulation,
//! where decryption capability is tied to credential possession rather than raw secret keys.
//!
//! # Problem Solved
//!
//! In traditional ABE-KEM, user secret keys are clones of master secret key components.
//! This creates issues:
//! - Key leakage requires full system refresh
//! - No cryptographic binding between user identity and access rights
//! - Difficult to revoke individual users
//!
//! # Solution: Credential-Gated Decapsulation
//!
//! Instead of giving users raw secret keys, we:
//! 1. Associate each "right" with an MKVAC verifier keypair + derived encryption keys
//! 2. Issue credentials to users that contain **wrapped** decryption keys
//! 3. Users can only unwrap the keys using their valid credential + user secret
//! 4. Decapsulation is **self-service** - no interaction with master key holder required
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────────┐
//! │                     Credential-Gated KEM Architecture                       │
//! ├─────────────────────────────────────────────────────────────────────────────┤
//! │                                                                             │
//! │  Master Setup:                                                              │
//! │    For each Right(i):                                                       │
//! │      - (vsk_i, vpk_i) ← MKVAC.verifier_keygen()                            │
//! │      - dk_i = H(vsk_i)  // ElGamal decryption key                          │
//! │      - ek_i = dk_i * G  // ElGamal encryption key (public)                 │
//! │      - (ml_kem_dk_i, ml_kem_ek_i) ← ML-KEM.keygen()  // Post-quantum       │
//! │                                                                             │
//! │  Credential Issuance:                                                       │
//! │    - User requests credential for Right(i)                                  │
//! │    - Master issues MKVAC credential                                         │
//! │    - Master wraps dk_i and ml_kem_dk_i with key derived from credential    │
//! │    - User receives: Credential + wrapped_keys (NOT raw secrets)            │
//! │                                                                             │
//! │  Encapsulation (anyone can do):                                             │
//! │    - Hybrid encrypt to ek_i + ml_kem_ek_i for target rights                │
//! │    - Produces ciphertext that any credential holder for those rights can   │
//! │      decrypt                                                                │
//! │                                                                             │
//! │  Decapsulation (self-service, no master key needed):                        │
//! │    - User unwraps dk_i using their credential + user_secret                 │
//! │    - User performs hybrid decryption (ElGamal + ML-KEM)                     │
//! │    - Optionally: create MKVAC presentation for audit purposes              │
//! │                                                                             │
//! └─────────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Security Properties
//!
//! - **Self-service decryption**: Users decrypt without contacting the master
//! - **No key cloning**: Users never receive raw decryption keys
//! - **Credential-bound access**: Only valid credential holders can unwrap keys
//! - **Anonymous audit**: Optional MKVAC presentations prove credential validity
//! - **Post-quantum security**: Hybrid ElGamal + ML-KEM construction
//! - **Unlinkable presentations**: Multiple decapsulations cannot be linked

mod error;
mod kem;
mod keys;
mod types;

pub use error::GatedKemError;
pub use kem::{
    decaps, decaps_with_proof, encaps, encaps_dnf, issue_credential, master_decaps, setup,
    verify_decaps_proof,
};
pub use keys::{MasterKeyPair, PublicParams, RightCredential, RightKeyPair, UserCredential};
pub use types::{Ciphertext, DecapsulationProof, GatedRight, RightEncapsulation, SharedSecret};

// Re-export Credential from mkvac for serialization
pub use crate::mkvac::Credential;
