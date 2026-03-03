//! Serialization support for entity credentials.
//!
//! This module provides serializable wrappers for the cryptographic types
//! that make up an `EntityCredential`. These are used for persistent storage.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use super::EntityError;
use grace_common::{Point, PointExt, Scalar, ScalarExt};
use grace_crypto::gated_kem::{Credential, GatedRight, RightCredential, UserCredential};
use grace_primitives::{EntityCredential, EntityId, EntitySecret, SigningKey};

/// Serializable format version for future compatibility.
const FORMAT_VERSION: u8 = 1;

/// A serializable wrapper for `EntityCredential`.
#[derive(Serialize, Deserialize)]
pub struct SerializableCredential {
    version: u8,
    entity_id: u64,
    signing_key_scalar: [u8; 32],
    nonce: u64,
    credential_epoch: u64,
    attributes: Vec<[u8; 32]>,
    user_credential: SerializableUserCredential,
}

/// Serializable wrapper for `UserCredential`.
#[derive(Serialize, Deserialize)]
struct SerializableUserCredential {
    user_secret: [u8; 32],
    rights: Vec<SerializableRightCredential>,
}

/// Serializable wrapper for `RightCredential`.
#[derive(Serialize, Deserialize)]
struct SerializableRightCredential {
    right_id: u64,
    credential_u: [u8; 32],
    credential_v: [u8; 32],
    credential_attrs: Vec<[u8; 32]>,
    wrapped_dk: [u8; 32],
    wrapped_ml_kem: Vec<u8>,
}

impl SerializableCredential {
    /// Convert an `EntityCredential` to a serializable format.
    pub fn from_credential(
        cred: &EntityCredential,
        attributes: &[Scalar],
        credential_epoch: u64,
    ) -> Result<Self, EntityError> {
        // Serialize signing key scalar
        let signing_key_scalar = cred.secret.signing_key().scalar_bytes();

        // Serialize user credential
        let user_cred = &cred.gated_credential;
        let user_secret = user_cred.user_secret_bytes();

        let mut rights = Vec::new();
        for (right_id, right_cred) in user_cred.rights_iter() {
            rights.push(SerializableRightCredential {
                right_id: *right_id,
                credential_u: PointExt::to_bytes(&right_cred.credential.u),
                credential_v: PointExt::to_bytes(&right_cred.credential.v),
                credential_attrs: right_cred
                    .credential
                    .attrs
                    .iter()
                    .map(|s| ScalarExt::to_bytes(s))
                    .collect(),
                wrapped_dk: right_cred.wrapped_dk(),
                wrapped_ml_kem: right_cred.wrapped_ml_kem().to_vec(),
            });
        }

        Ok(Self {
            version: FORMAT_VERSION,
            entity_id: cred.entity_id().0,
            signing_key_scalar,
            nonce: cred.secret.current_nonce(),
            credential_epoch,
            attributes: attributes.iter().map(|s| s.to_bytes()).collect(),
            user_credential: SerializableUserCredential {
                user_secret,
                rights,
            },
        })
    }

    /// Convert from serializable format back to `EntityCredential`.
    pub fn into_credential(self) -> Result<(EntityCredential, Vec<Scalar>, u64), EntityError> {
        if self.version != FORMAT_VERSION {
            return Err(EntityError::Serialization(format!(
                "unsupported format version: {}",
                self.version
            )));
        }

        // Deserialize signing key
        let signing_scalar = <Scalar as ScalarExt>::from_bytes(&self.signing_key_scalar)
            .ok_or_else(|| EntityError::Serialization("invalid signing key scalar".to_string()))?;
        let signing_key = SigningKey::from_scalar(signing_scalar);

        // Deserialize attributes
        let attributes: Vec<Scalar> = self
            .attributes
            .iter()
            .map(|bytes| {
                <Scalar as ScalarExt>::from_bytes(bytes).ok_or_else(|| {
                    EntityError::Serialization("invalid attribute scalar".to_string())
                })
            })
            .collect::<Result<_, _>>()?;

        // Deserialize user credential
        let user_secret = <Scalar as ScalarExt>::from_bytes(&self.user_credential.user_secret)
            .ok_or_else(|| EntityError::Serialization("invalid user secret scalar".to_string()))?;

        let mut rights = HashMap::new();
        for ser_right in self.user_credential.rights {
            let u = <Point as PointExt>::from_bytes(&ser_right.credential_u).ok_or_else(|| {
                EntityError::Serialization("invalid credential U point".to_string())
            })?;
            let v = <Point as PointExt>::from_bytes(&ser_right.credential_v).ok_or_else(|| {
                EntityError::Serialization("invalid credential V point".to_string())
            })?;
            let attrs: Vec<Scalar> = ser_right
                .credential_attrs
                .iter()
                .map(|bytes| {
                    <Scalar as ScalarExt>::from_bytes(bytes).ok_or_else(|| {
                        EntityError::Serialization("invalid credential attr scalar".to_string())
                    })
                })
                .collect::<Result<_, _>>()?;

            let credential = Credential { u, v, attrs };
            let right_cred = RightCredential::from_parts(
                GatedRight::new(ser_right.right_id),
                credential,
                ser_right.wrapped_dk,
                ser_right.wrapped_ml_kem,
            );

            rights.insert(ser_right.right_id, right_cred);
        }

        let user_credential = UserCredential::from_parts(user_secret, rights);

        // Reconstruct EntitySecret
        let entity_secret =
            EntitySecret::from_parts(EntityId::new(self.entity_id), signing_key, self.nonce);

        // Reconstruct EntityCredential
        let credential = EntityCredential::from_parts(entity_secret, user_credential);

        Ok((credential, attributes, self.credential_epoch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grace_primitives::Domain;
    use rand::SeedableRng;

    #[test]
    fn test_credential_roundtrip() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 2, 10).unwrap();

        let attrs = vec![Scalar::random(&mut rng), Scalar::random(&mut rng)];
        let cred = domain.register_entity(&mut rng, &attrs).unwrap();
        let epoch = domain.revocation_epoch();

        // Serialize
        let serializable = SerializableCredential::from_credential(&cred, &attrs, epoch).unwrap();
        let json = serde_json::to_string(&serializable).unwrap();

        // Deserialize
        let recovered: SerializableCredential = serde_json::from_str(&json).unwrap();
        let (recovered_cred, recovered_attrs, recovered_epoch) =
            recovered.into_credential().unwrap();

        // Verify
        assert_eq!(recovered_cred.entity_id().0, cred.entity_id().0);
        assert_eq!(recovered_epoch, epoch);
        assert_eq!(recovered_attrs.len(), attrs.len());
    }
}
