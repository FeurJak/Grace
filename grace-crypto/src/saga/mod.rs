//! SAGA - BBS-style MAC scheme with hierarchical credentials.
//!
//! This module implements the SAGA anonymous credential scheme based on
//! BBS+ signatures, providing:
//! - MAC-based credentials with zero-knowledge proofs
//! - Hierarchical credential issuance and delegation
//! - Unlinkable presentations

pub(crate) mod bbs_saga;
mod errors;
pub mod hierarchical;
pub(crate) mod mac;
pub(crate) mod nizk;

pub use errors::SAGAError;
use rand_core::{CryptoRng, RngCore};

pub use bbs_saga::{keygen, KeyPair, Parameters, PublicKey, SecretKey};
pub use mac::Tag;
pub use nizk::{compute_predicate, verify_presentation, verify_tag_proof, Predicate, Presentation};

// Re-export common types for convenience
pub use grace_common::{smul, Point, PointExt, PointSerialize, Scalar, ScalarExt};

const PROT_NAME_MAC: &[u8] = b"AKVAC-BBSsaga-MAC";

pub fn saga_keygen<R: RngCore + CryptoRng>(rng: &mut R, l: usize) -> KeyPair {
    KeyPair::setup(rng, l)
}

impl Tag {
    pub fn verify(&self, params: &Parameters, pk: &PublicKey, messages: &[Point]) -> bool {
        verify_tag_proof(params, pk, &self.g_a, &self.e, messages, &self.proof)
    }

    pub fn get_predicate<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        params: &Parameters,
        pk: &PublicKey,
        messages: &[Point],
    ) -> Result<Predicate, SAGAError> {
        compute_predicate(rng, params, pk, self, messages)
    }
}

#[cfg(test)]
mod saga_tests {
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use super::*;

    #[test]
    fn full_saga_flow_test() -> Result<(), SAGAError> {
        let mut rng = StdRng::seed_from_u64(42);
        let l = 3;

        // 1) Setup
        let saga = saga_keygen(&mut rng, l);
        let params = saga.params();
        let pk = saga.pk();

        // 3) Messages as points (toy example: hash-free demo using multiples of G)
        let messages: Vec<Point> = (0..l)
            .map(|i| {
                let s = Scalar::from(i as u64);
                smul(&params.g, &s)
            })
            .collect();

        // 4) Compute MAC
        let tag = saga.mac(&mut rng, &messages)?;

        // 6) MAC Verification (Holder)
        let ok = tag.verify(params, pk, &messages);
        assert!(ok, "MAC verification failed");

        let predicate = tag.get_predicate(&mut rng, params, pk, &messages)?;
        let presentation = predicate.presentation();

        // 7) Holder predicate check
        let ok = predicate.check(params, pk)?;
        assert!(ok, "predicate failed");

        // 8) Issuer verification (MAC verify on randomized commitments)
        let ok = saga.verify_presentation(&presentation, &predicate.c_j_vec)?;
        assert!(ok, "verification failed");

        // 9) Issuer MAC verify on original (A,e,M)
        let ok = saga.verify_mac(&tag, &messages)?;
        assert!(ok, "MAC check failed");

        Ok(())
    }
}
