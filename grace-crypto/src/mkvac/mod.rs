//! Multi-Key Verifiable Anonymous Credentials (MKVAC)
//!
//! This module implements the AKVAC (Anonymous Keyed-Verification Anonymous Credentials)
//! scheme, which builds on the SAGA BBS-style MAC scheme to provide:
//!
//! - **Blind issuance**: Credentials are issued without the issuer learning the attributes
//! - **Anonymous presentation**: Credentials can be shown without revealing user identity
//! - **Multi-verifier support**: Multiple verifiers can verify credentials without coordination
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────────┐
//! │                           AKVAC Protocol Flow                               │
//! ├─────────────────────────────────────────────────────────────────────────────┤
//! │                                                                             │
//! │   1. Setup                                                                  │
//! │      └── akvac_setup(n) → PublicParams                                     │
//! │                                                                             │
//! │   2. Key Generation                                                         │
//! │      ├── issuer_keygen() → (IssuerSecret, IssuerPublic)                    │
//! │      └── verifier_keygen() → (VerifierSecret, VerifierPublic)              │
//! │                                                                             │
//! │   3. Credential Issuance (blind)                                           │
//! │      ├── User:   receive_cred_1(attrs) → (State, CredRequest)              │
//! │      ├── Issuer: issue_cred(request) → BlindCredential                     │
//! │      └── User:   receive_cred_2(blind) → Credential                        │
//! │                                                                             │
//! │   4. Credential Presentation                                               │
//! │      ├── User:     show_cred(cred, ctx) → Presentation                     │
//! │      └── Verifier: verify_cred_show(pres, ctx) → bool                      │
//! │                                                                             │
//! └─────────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Example
//!
//! ```rust,ignore
//! use grace_crypto::mkvac::*;
//! use rand::rngs::StdRng;
//! use rand::SeedableRng;
//!
//! let mut rng = StdRng::seed_from_u64(42);
//! let n = 3; // number of attributes
//!
//! // Setup
//! let pp = akvac_setup(&mut rng, n);
//!
//! // Key generation
//! let (isk, ipk) = issuer_keygen(&mut rng, &pp);
//! let (vsk, vpk) = verifier_keygen(&mut rng, &pp, &isk, &ipk).unwrap();
//!
//! // Credential issuance
//! let attrs = vec![Scalar::from(1u64), Scalar::from(2u64), Scalar::from(3u64)];
//! let (state, cred_req) = receive_cred_1(&mut rng, &pp, &ipk, &vpk, &attrs).unwrap();
//! let blind = issue_cred(&mut rng, &pp, &isk, &ipk, &cred_req).unwrap();
//! let cred = receive_cred_2(&pp, &ipk, &state, &blind, &cred_req).unwrap();
//!
//! // Presentation
//! let pres_ctx = b"demo-context";
//! let pres = show_cred(&mut rng, &pp, &ipk, &vpk, &cred, pres_ctx);
//! assert!(verify_cred_show(&pp, &vsk, &vpk, &pres, pres_ctx));
//! ```

mod credential;
mod errors;
mod keys;
mod mkvac;
mod nizk;

pub use credential::{
    BlindCredential, Credential, CredentialRequest, Presentation, ReceiveCredState,
};
pub use errors::AkvacError;
pub use keys::{IssuerPublic, IssuerSecret, VerifierPublic, VerifierSecret};
pub use mkvac::{
    akvac_setup, issue_cred, issuer_keygen, receive_cred_1, receive_cred_2, show_cred,
    verifier_keygen, verify_cred_show, PublicParams,
};
pub use nizk::{IssProof, ReqProof, ShowProof};
