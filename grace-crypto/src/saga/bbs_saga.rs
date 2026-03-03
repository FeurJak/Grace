//! BBS-SAGA key generation and MAC operations.

use rand_core::{CryptoRng, RngCore};

use grace_common::{smul, Point, PointExt, Scalar, ScalarExt};

use super::errors::SAGAError;
use super::mac::{compute_tag, verify_tag, Tag};
use super::nizk::{verify_presentation, Presentation};

/// Parameters from setup. The authority keeps the discrete logs `a_j`.
#[derive(Clone, Debug)]
pub struct Parameters {
    /// The canonical curve generator G.
    pub g: Point,
    /// pp_saga := G_0
    pub pp_saga: Point,
    /// (G_1, ..., G_l)
    pub g_vec: Vec<Point>,
    /// trapdoor vector
    /// (td_1, ..., td_l) where G_j = td_j * G and G_0 = td_0 * G
    pub td_vec: Vec<Scalar>,
}

impl Parameters {
    /// Setup for SAGA scheme. Returns public parameters.
    pub fn setup<R: RngCore + CryptoRng>(rng: &mut R, l: usize) -> Self {
        let g = Point::generator();

        // G0
        let r = Scalar::rand(rng);
        let g0 = smul(&g, &r);

        // Sample td_1..td_l
        let mut td_vec = Vec::with_capacity(l);
        for _ in 1..=l {
            td_vec.push(Scalar::rand(rng));
        }

        // Build G_1..G_l
        let mut g_vec = Vec::with_capacity(l);
        for j in 0..l {
            g_vec.push(smul(&g, &td_vec[j]));
        }

        Self {
            g,
            pp_saga: g0,
            g_vec,
            td_vec,
        }
    }
}

/// Secret key and public key for a user.
#[derive(Clone, Debug)]
pub struct SecretKey {
    pub x: Scalar,
    pub y_vec: Vec<Scalar>, // y_1..y_ell
}

#[derive(Clone, Debug)]
pub struct PublicKey {
    pub g_x: Point,
    pub g_y_vec: Vec<Point>, // Y_j = y_j * G_j
}

#[derive(Clone, Debug)]
pub struct KeyPair {
    pub public_parameters: Parameters,
    pub pk: PublicKey,
    sk: SecretKey,
}

impl KeyPair {
    pub fn setup<R: RngCore + CryptoRng>(rng: &mut R, l: usize) -> KeyPair {
        let params = Parameters::setup(rng, l);
        let (sk, pk) = keygen(rng, &params);
        KeyPair {
            public_parameters: params,
            pk,
            sk,
        }
    }

    pub fn params(&self) -> &Parameters {
        &self.public_parameters
    }

    pub fn pk(&self) -> &PublicKey {
        &self.pk
    }

    pub fn mac<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        messages: &[Point],
    ) -> Result<Tag, SAGAError> {
        compute_tag(rng, &self.public_parameters, &self.sk, &self.pk, messages)
    }

    pub fn verify_mac(&self, tag: &Tag, messages: &[Point]) -> Result<bool, SAGAError> {
        verify_tag(&self.public_parameters, &self.sk, tag, messages)
    }

    pub fn verify_presentation(
        &self,
        presentation: &Presentation,
        c_j_vec: &[Point],
    ) -> Result<bool, SAGAError> {
        verify_presentation(&self.public_parameters, &self.sk, presentation, c_j_vec)
    }
}

/// Keygen: sk=(x,y_1..y_l), pk=(X=xG, Y_j=y_j G_j)
pub fn keygen<R: RngCore + CryptoRng>(rng: &mut R, params: &Parameters) -> (SecretKey, PublicKey) {
    let l = params.g_vec.len();
    let x = Scalar::rand(rng);
    let mut y_vec = Vec::with_capacity(l);
    for _ in 1..=l {
        y_vec.push(Scalar::rand(rng));
    }

    let g_x = smul(&params.g, &x);
    let mut g_y_vec = Vec::with_capacity(l);
    for j in 0..l {
        g_y_vec.push(smul(&params.g_vec[j], &y_vec[j]));
    }

    (SecretKey { x, y_vec }, PublicKey { g_x, g_y_vec })
}
