//! Common utilities and types for the Grace cryptographic toolkit.
//!
//! This crate provides shared primitives used across all Grace crates:
//! - Curve types (Point, Scalar) with extension traits
//! - Hash utilities
//! - Serialization traits

mod types;
mod utils;

pub use types::{Point, PointExt, PointSerialize, Scalar, ScalarExt};
pub use utils::hash_to_scalar;

/// Scalar multiplication: returns s * p
#[inline]
pub fn smul(p: &Point, s: &Scalar) -> Point {
    s * p
}
