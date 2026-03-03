//! Common type aliases and helper functions for curve25519-dalek.

pub use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
pub use curve25519_dalek::edwards::EdwardsPoint as Point;
pub use curve25519_dalek::scalar::Scalar;

use curve25519_dalek::traits::Identity;

/// Extension trait to add generator() method to Point
pub trait PointExt {
    fn generator() -> Point;
    fn zero() -> Point;
    fn to_bytes(&self) -> [u8; 32];
    fn from_bytes(bytes: &[u8; 32]) -> Option<Point>;
}

impl PointExt for Point {
    #[inline]
    fn generator() -> Point {
        ED25519_BASEPOINT_POINT
    }

    #[inline]
    fn zero() -> Point {
        Point::identity()
    }

    #[inline]
    fn to_bytes(&self) -> [u8; 32] {
        self.compress().to_bytes()
    }

    #[inline]
    fn from_bytes(bytes: &[u8; 32]) -> Option<Point> {
        use curve25519_dalek::edwards::CompressedEdwardsY;
        let compressed = CompressedEdwardsY::from_slice(bytes).ok()?;
        compressed.decompress()
    }
}

/// Extension trait to add rand() method to Scalar
pub trait ScalarExt {
    fn rand<R: rand_core::RngCore + rand_core::CryptoRng>(rng: &mut R) -> Scalar;
    fn to_bytes(&self) -> [u8; 32];
    fn from_bytes(bytes: &[u8; 32]) -> Option<Scalar>;
}

impl ScalarExt for Scalar {
    #[inline]
    fn rand<R: rand_core::RngCore + rand_core::CryptoRng>(rng: &mut R) -> Scalar {
        let mut bytes = [0u8; 64];
        rng.fill_bytes(&mut bytes);
        Scalar::from_bytes_mod_order_wide(&bytes)
    }

    #[inline]
    fn to_bytes(&self) -> [u8; 32] {
        *self.as_bytes()
    }

    #[inline]
    fn from_bytes(bytes: &[u8; 32]) -> Option<Scalar> {
        // Use from_bytes_mod_order which always succeeds
        // Note: This reduces the bytes mod the group order
        Some(Scalar::from_bytes_mod_order(*bytes))
    }
}

/// Extension trait for Point serialization (compressed Edwards y-coordinate)
pub trait PointSerialize {
    fn serialize_compressed<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()>;
}

impl PointSerialize for Point {
    fn serialize_compressed<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        let compressed = self.compress();
        writer.write_all(compressed.as_bytes())
    }
}
