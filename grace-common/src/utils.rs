//! Common utility functions.

use sha2::{Digest, Sha256};

use crate::Scalar;

/// Hash arbitrary bytes to a scalar.
#[inline]
pub fn hash_to_scalar(bytes: &[u8]) -> Scalar {
    let d = Sha256::digest(bytes);
    // curve25519-dalek Scalar: reduce 32 bytes mod field order
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&d);
    Scalar::from_bytes_mod_order(arr)
}
