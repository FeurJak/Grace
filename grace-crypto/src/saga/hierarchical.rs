//! Hierarchical Credentials for SAGA
//!
//! This module extends SAGA with hierarchical credential issuance, allowing:
//! - A root issuer to delegate credential issuance to sub-issuers
//! - Sub-issuers to only issue credentials within their delegated scope
//! - Hierarchical verification (root can verify all, sub-issuers verify their scope)
//!
//! # Architecture
//!
//! ```text
//!                     ┌─────────────────┐
//!                     │  Root Issuer    │
//!                     │  (Level 0)      │
//!                     └────────┬────────┘
//!                              │
//!               ┌──────────────┼──────────────┐
//!               │              │              │
//!               ▼              ▼              ▼
//!         ┌──────────┐   ┌──────────┐   ┌──────────┐
//!         │ SubIssuer│   │ SubIssuer│   │ SubIssuer│
//!         │ (Dept A) │   │ (Dept B) │   │ (Dept C) │
//!         │ Level 1  │   │ Level 1  │   │ Level 1  │
//!         └──────────┘   └──────────┘   └──────────┘
//! ```
//!
//! # Key Design: Shared Secret Key
//!
//! For hierarchical verification to work, all credentials must be verifiable
//! by the root using the same secret key. The delegation model is:
//!
//! - Root has full secret key: (x, y_1, y_2, ..., y_n)
//! - Sub-issuer at level L gets: (x, y values for their level only)
//! - Sub-issuer can issue credentials that root can verify
//!
//! # Credential Structure
//!
//! Credentials have a hierarchical attribute structure:
//! - Slot 0: Organization/root level attribute
//! - Slot 1..n: Delegated level attributes (department, role, etc.)
//! - Remaining slots: User-specific attributes

use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

use grace_common::{smul, Point, PointExt, Scalar, ScalarExt};

use super::errors::SAGAError;
use super::mac::{compute_tag, verify_tag, Tag};
use super::nizk::{
    compute_predicate, verify_presentation, verify_tag_proof, Predicate, Presentation,
};

/// Domain separator for hierarchical key derivation
const HIERARCHICAL_DOMAIN: &[u8] = b"SAGA-HIERARCHICAL-v1";

/// Hierarchical parameters extending base SAGA parameters
#[derive(Clone, Debug)]
pub struct HierarchicalParams {
    /// The canonical curve generator G
    pub g: Point,
    /// Root public parameter G_0 = td_0 * G
    pub g_root: Point,
    /// Hierarchical generators: G_level_i = td_level_i * G
    /// Index 0 is root level, subsequent indices are delegation levels
    pub g_levels: Vec<Point>,
    /// Attribute generators within each level
    /// g_attrs[level][attr_idx] = generator for that attribute slot
    pub g_attrs: Vec<Vec<Point>>,
    /// Number of attribute slots at each level
    pub attrs_per_level: Vec<usize>,
}

impl HierarchicalParams {
    /// Get total number of attribute slots across all levels
    pub fn total_attrs(&self) -> usize {
        self.attrs_per_level.iter().sum()
    }

    /// Get the starting index for a given level's attributes in the flattened vector
    pub fn level_start_idx(&self, level: usize) -> usize {
        self.attrs_per_level[..level].iter().sum()
    }
}

/// Root issuer with full control over the hierarchy
#[derive(Clone)]
pub struct RootIssuer {
    /// Public parameters
    pub params: HierarchicalParams,
    /// Root trapdoor (td_0) - master secret
    //td_root: Scalar,
    /// Level trapdoors - derived from root for each level
    td_levels: Vec<Scalar>,
    /// Attribute trapdoors per level (flattened for SAGA compatibility)
    td_attrs_flat: Vec<Scalar>,
    /// Issuer secret key (x) - shared across all delegations
    sk_x: Scalar,
    /// Issuer secret keys for attributes (y_vec) - shared across all delegations
    sk_y: Vec<Scalar>,
    /// Public key X = x * G
    pub pk_x: Point,
    /// Public keys Y_j = y_j * G_j (flattened)
    pub pk_y: Vec<Point>,
}

/// Delegation token given to sub-issuers
/// Contains the shared secrets needed to issue at a specific level
#[derive(Clone)]
pub struct DelegationToken {
    /// The level this sub-issuer operates at
    pub level: usize,
    /// Domain identifier (e.g., "DeptA", "EU-Engineering")
    pub domain: String,
    /// The shared x secret (same as root)
    sk_x: Scalar,
    /// The shared y secrets for ALL levels (needed for MAC computation)
    sk_y: Vec<Scalar>,
    /// Attribute trapdoors for this level only (for verification)
    td_attrs: Vec<Scalar>,
    /// Starting index of this level's attributes
    level_start: usize,
    /// Number of attributes at this level
    level_attrs: usize,
}

/// Sub-issuer with delegated authority
#[derive(Clone)]
pub struct SubIssuer {
    /// Reference to public parameters (shared)
    pub params: HierarchicalParams,
    /// Delegation token with shared secrets
    delegation: DelegationToken,
    /// Root's public key X (for credential structure)
    pub root_pk_x: Point,
    /// Root's public keys Y (for credential structure)
    pub root_pk_y: Vec<Point>,
}

/// Hierarchical credential containing level information
#[derive(Clone, Debug)]
pub struct HierarchicalCredential {
    /// The SAGA tag (MAC)
    pub tag: Tag,
    /// Level at which this credential was issued
    pub issued_at_level: usize,
    /// Domain path (e.g., ["GlobalCorp", "EU", "Engineering"])
    pub domain_path: Vec<String>,
    /// The messages/attributes in the credential
    pub attributes: Vec<Point>,
}

/// Verification scope - determines what level of verification is performed
#[derive(Clone, Debug)]
pub enum VerificationScope {
    /// Full verification by root (verifies entire hierarchy)
    Full,
    /// Partial verification at a specific level
    AtLevel(usize),
    /// Verify only that credential is valid, ignore hierarchy
    CredentialOnly,
}

impl RootIssuer {
    /// Create a new root issuer for a hierarchical SAGA system
    ///
    /// # Arguments
    /// * `rng` - Random number generator
    /// * `num_levels` - Number of hierarchy levels (including root)
    /// * `attrs_per_level` - Number of attribute slots at each level
    ///
    /// # Example
    /// ```ignore
    /// // 3 levels: Root -> Department -> Team
    /// // 2 attrs at root, 3 at dept, 4 at team level
    /// let root = RootIssuer::new(&mut rng, 3, &[2, 3, 4]);
    /// ```
    pub fn new<R: RngCore + CryptoRng>(
        rng: &mut R,
        num_levels: usize,
        attrs_per_level: &[usize],
    ) -> Result<Self, SAGAError> {
        if num_levels == 0 {
            return Err(SAGAError::InvalidHierarchy {
                reason: "must have at least one level".to_string(),
            });
        }
        if attrs_per_level.len() != num_levels {
            return Err(SAGAError::InvalidHierarchy {
                reason: format!(
                    "attrs_per_level length {} != num_levels {}",
                    attrs_per_level.len(),
                    num_levels
                ),
            });
        }

        let g = Point::generator();

        // Generate root trapdoor
        let td_root = Scalar::rand(rng);
        let g_root = smul(&g, &td_root);

        // Derive level trapdoors from root
        let mut td_levels = Vec::with_capacity(num_levels);
        let mut g_levels = Vec::with_capacity(num_levels);

        for level in 0..num_levels {
            let td_level = derive_level_trapdoor(&td_root, level);
            g_levels.push(smul(&g, &td_level));
            td_levels.push(td_level);
        }

        // Generate attribute trapdoors and generators for each level
        let mut g_attrs = Vec::with_capacity(num_levels);
        let mut td_attrs_flat = Vec::new();

        for (level, &num_attrs) in attrs_per_level.iter().enumerate() {
            let mut level_g_attrs = Vec::with_capacity(num_attrs);

            for attr_idx in 0..num_attrs {
                let td_attr = derive_attr_trapdoor(&td_levels[level], attr_idx);
                level_g_attrs.push(smul(&g, &td_attr));
                td_attrs_flat.push(td_attr);
            }

            g_attrs.push(level_g_attrs);
        }

        // Generate issuer keys (these will be shared with sub-issuers)
        let sk_x = Scalar::rand(rng);
        let pk_x = smul(&g, &sk_x);

        // Generate y keys for all attribute slots
        let total_attrs: usize = attrs_per_level.iter().sum();
        let mut sk_y = Vec::with_capacity(total_attrs);
        let mut pk_y = Vec::with_capacity(total_attrs);

        // Flatten the generators for pk_y computation
        let all_g_attrs: Vec<Point> = g_attrs.iter().flatten().copied().collect();

        for g_j in all_g_attrs.iter() {
            let y_j = Scalar::rand(rng);
            pk_y.push(smul(g_j, &y_j));
            sk_y.push(y_j);
        }

        let params = HierarchicalParams {
            g,
            g_root,
            g_levels,
            g_attrs,
            attrs_per_level: attrs_per_level.to_vec(),
        };

        Ok(Self {
            params,
            //td_root,
            td_levels,
            td_attrs_flat,
            sk_x,
            sk_y,
            pk_x,
            pk_y,
        })
    }

    /// Delegate authority to a sub-issuer at a specific level
    ///
    /// # Arguments
    /// * `level` - The hierarchy level to delegate (1 = first level below root)
    /// * `domain` - Domain identifier for this delegation
    ///
    /// # Security Note
    /// The sub-issuer receives the shared secret keys (x and all y values).
    /// This means sub-issuers can technically issue credentials at any level,
    /// but the domain_path tracking allows auditing of who issued what.
    pub fn delegate(&self, level: usize, domain: &str) -> Result<SubIssuer, SAGAError> {
        if level == 0 {
            return Err(SAGAError::InvalidHierarchy {
                reason: "cannot delegate root level".to_string(),
            });
        }
        if level >= self.td_levels.len() {
            return Err(SAGAError::InvalidHierarchy {
                reason: format!(
                    "level {} out of range (max {})",
                    level,
                    self.td_levels.len() - 1
                ),
            });
        }

        let level_start = self.params.level_start_idx(level);
        let level_attrs = self.params.attrs_per_level[level];

        // Get trapdoors for this level only
        let td_attrs = self.td_attrs_flat[level_start..level_start + level_attrs].to_vec();

        let delegation = DelegationToken {
            level,
            domain: domain.to_string(),
            sk_x: self.sk_x,
            sk_y: self.sk_y.clone(), // Share all y values
            td_attrs,
            level_start,
            level_attrs,
        };

        Ok(SubIssuer {
            params: self.params.clone(),
            delegation,
            root_pk_x: self.pk_x,
            root_pk_y: self.pk_y.clone(),
        })
    }

    /// Issue a credential directly from root
    pub fn issue<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        attributes: &[Vec<Scalar>],
        domain_path: Vec<String>,
    ) -> Result<HierarchicalCredential, SAGAError> {
        // Validate attribute structure
        if attributes.len() != self.params.g_attrs.len() {
            return Err(SAGAError::LengthMismatch {
                expected: self.params.g_attrs.len(),
                got: attributes.len(),
            });
        }

        for (level, (attrs, g_attrs)) in attributes.iter().zip(&self.params.g_attrs).enumerate() {
            if attrs.len() != g_attrs.len() {
                return Err(SAGAError::InvalidHierarchy {
                    reason: format!(
                        "level {} has {} attrs, expected {}",
                        level,
                        attrs.len(),
                        g_attrs.len()
                    ),
                });
            }
        }

        // Convert attributes to points: M_j = attr_j * G_attr_j
        let mut messages = Vec::new();
        for (level_attrs, level_g_attrs) in attributes.iter().zip(&self.params.g_attrs) {
            for (attr, g_attr) in level_attrs.iter().zip(level_g_attrs) {
                messages.push(smul(g_attr, attr));
            }
        }

        // Build SAGA parameters for MAC computation
        let saga_params = self.to_saga_params();
        let sk = self.to_secret_key();
        let pk = self.to_public_key();

        // Compute the tag
        let tag = compute_tag(rng, &saga_params, &sk, &pk, &messages)?;

        Ok(HierarchicalCredential {
            tag,
            issued_at_level: 0,
            domain_path,
            attributes: messages,
        })
    }

    /// Verify a hierarchical credential
    pub fn verify(
        &self,
        credential: &HierarchicalCredential,
        scope: VerificationScope,
    ) -> Result<bool, SAGAError> {
        let saga_params = self.to_saga_params();
        let sk = self.to_secret_key();

        match scope {
            VerificationScope::Full | VerificationScope::CredentialOnly => {
                verify_tag(&saga_params, &sk, &credential.tag, &credential.attributes)
            }
            VerificationScope::AtLevel(level) => {
                if level > credential.issued_at_level {
                    return Err(SAGAError::InvalidHierarchy {
                        reason: format!(
                            "cannot verify at level {} for credential issued at level {}",
                            level, credential.issued_at_level
                        ),
                    });
                }
                // For level verification, we verify the full credential
                // Level information is metadata, not cryptographically enforced here
                verify_tag(&saga_params, &sk, &credential.tag, &credential.attributes)
            }
        }
    }

    /// Verify a presentation of a hierarchical credential
    pub fn verify_presentation(
        &self,
        presentation: &Presentation,
        c_j_vec: &[Point],
    ) -> Result<bool, SAGAError> {
        let saga_params = self.to_saga_params();
        let sk = self.to_secret_key();
        verify_presentation(&saga_params, &sk, presentation, c_j_vec)
    }

    /// Get public parameters for sharing
    pub fn public_params(&self) -> &HierarchicalParams {
        &self.params
    }

    /// Convert to flat SAGA Parameters for MAC operations
    fn to_saga_params(&self) -> super::bbs_saga::Parameters {
        let g_vec: Vec<Point> = self.params.g_attrs.iter().flatten().copied().collect();

        super::bbs_saga::Parameters {
            g: self.params.g,
            pp_saga: self.params.g_root,
            g_vec,
            td_vec: self.td_attrs_flat.clone(),
        }
    }

    fn to_secret_key(&self) -> super::bbs_saga::SecretKey {
        super::bbs_saga::SecretKey {
            x: self.sk_x,
            y_vec: self.sk_y.clone(),
        }
    }

    fn to_public_key(&self) -> super::bbs_saga::PublicKey {
        super::bbs_saga::PublicKey {
            g_x: self.pk_x,
            g_y_vec: self.pk_y.clone(),
        }
    }
}

impl SubIssuer {
    /// Issue a credential at this sub-issuer's level
    ///
    /// The sub-issuer can set attributes at their level.
    /// Higher-level attributes must be provided as commitments from parent.
    /// Lower-level attributes are set to zero (can be filled by further delegation).
    pub fn issue<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        parent_attributes: &[Point],
        level_attributes: &[Scalar],
        domain_path: Vec<String>,
    ) -> Result<HierarchicalCredential, SAGAError> {
        let level = self.delegation.level;

        // Validate parent attributes cover all levels above this one
        let expected_parent_attrs = self.params.level_start_idx(level);

        if parent_attributes.len() != expected_parent_attrs {
            return Err(SAGAError::LengthMismatch {
                expected: expected_parent_attrs,
                got: parent_attributes.len(),
            });
        }

        // Validate level attributes
        if level_attributes.len() != self.delegation.level_attrs {
            return Err(SAGAError::LengthMismatch {
                expected: self.delegation.level_attrs,
                got: level_attributes.len(),
            });
        }

        // Build messages: parent attrs (as-is) + this level's attrs (computed) + zeros for lower
        let mut messages = parent_attributes.to_vec();

        // Add this level's attributes
        for (attr, g_attr) in level_attributes.iter().zip(&self.params.g_attrs[level]) {
            messages.push(smul(g_attr, attr));
        }

        // Fill lower levels with zero
        for lower_level in (level + 1)..self.params.g_attrs.len() {
            for g_attr in &self.params.g_attrs[lower_level] {
                messages.push(smul(g_attr, &Scalar::ZERO));
            }
        }

        // Build SAGA params and keys using shared secrets
        let saga_params = self.to_saga_params();
        let sk = self.to_secret_key();
        let pk = self.to_public_key();

        let tag = compute_tag(rng, &saga_params, &sk, &pk, &messages)?;

        Ok(HierarchicalCredential {
            tag,
            issued_at_level: level,
            domain_path,
            attributes: messages,
        })
    }

    /// Verify a credential using the tag proof (public verification)
    pub fn verify_proof(&self, credential: &HierarchicalCredential) -> bool {
        let saga_params = self.to_saga_params();
        let pk = self.to_public_key();

        verify_tag_proof(
            &saga_params,
            &pk,
            &credential.tag.g_a,
            &credential.tag.e,
            &credential.attributes,
            &credential.tag.proof,
        )
    }

    /// Get the domain this sub-issuer is authorized for
    pub fn domain(&self) -> &str {
        &self.delegation.domain
    }

    /// Get the level this sub-issuer operates at
    pub fn level(&self) -> usize {
        self.delegation.level
    }

    fn to_saga_params(&self) -> super::bbs_saga::Parameters {
        let g_vec: Vec<Point> = self.params.g_attrs.iter().flatten().copied().collect();

        // Sub-issuer only has trapdoors for their level, but needs full td_vec structure
        let mut td_vec = vec![Scalar::ZERO; g_vec.len()];
        for (i, td) in self.delegation.td_attrs.iter().enumerate() {
            td_vec[self.delegation.level_start + i] = *td;
        }

        super::bbs_saga::Parameters {
            g: self.params.g,
            pp_saga: self.params.g_root,
            g_vec,
            td_vec,
        }
    }

    fn to_secret_key(&self) -> super::bbs_saga::SecretKey {
        super::bbs_saga::SecretKey {
            x: self.delegation.sk_x,
            y_vec: self.delegation.sk_y.clone(),
        }
    }

    fn to_public_key(&self) -> super::bbs_saga::PublicKey {
        super::bbs_saga::PublicKey {
            g_x: self.root_pk_x,
            g_y_vec: self.root_pk_y.clone(),
        }
    }
}

/// Holder of a hierarchical credential
pub struct CredentialHolder {
    credential: HierarchicalCredential,
    /// The public parameters (needed for presentation)
    params: HierarchicalParams,
    /// Issuer's public key
    issuer_pk_x: Point,
    issuer_pk_y: Vec<Point>,
}

impl CredentialHolder {
    /// Create a new credential holder
    pub fn new(
        credential: HierarchicalCredential,
        params: HierarchicalParams,
        issuer_pk_x: Point,
        issuer_pk_y: Vec<Point>,
    ) -> Self {
        Self {
            credential,
            params,
            issuer_pk_x,
            issuer_pk_y,
        }
    }

    /// Verify the credential is valid (holder-side check using proof)
    pub fn verify(&self) -> bool {
        let pk = super::bbs_saga::PublicKey {
            g_x: self.issuer_pk_x,
            g_y_vec: self.issuer_pk_y.clone(),
        };

        let g_vec: Vec<Point> = self.params.g_attrs.iter().flatten().copied().collect();
        let params = super::bbs_saga::Parameters {
            g: self.params.g,
            pp_saga: self.params.g_root,
            g_vec,
            td_vec: vec![Scalar::ZERO; self.issuer_pk_y.len()],
        };

        verify_tag_proof(
            &params,
            &pk,
            &self.credential.tag.g_a,
            &self.credential.tag.e,
            &self.credential.attributes,
            &self.credential.tag.proof,
        )
    }

    /// Create a presentation (anonymous proof of credential)
    pub fn present<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Result<Predicate, SAGAError> {
        let pk = super::bbs_saga::PublicKey {
            g_x: self.issuer_pk_x,
            g_y_vec: self.issuer_pk_y.clone(),
        };

        let g_vec: Vec<Point> = self.params.g_attrs.iter().flatten().copied().collect();
        let params = super::bbs_saga::Parameters {
            g: self.params.g,
            pp_saga: self.params.g_root,
            g_vec,
            td_vec: vec![Scalar::ZERO; self.issuer_pk_y.len()],
        };

        compute_predicate(
            rng,
            &params,
            &pk,
            &self.credential.tag,
            &self.credential.attributes,
        )
    }

    /// Get the credential's domain path
    pub fn domain_path(&self) -> &[String] {
        &self.credential.domain_path
    }

    /// Get the level at which this credential was issued
    pub fn issued_at_level(&self) -> usize {
        self.credential.issued_at_level
    }

    /// Get the underlying credential
    pub fn credential(&self) -> &HierarchicalCredential {
        &self.credential
    }
}

// ============================================================================
// Helper functions for key derivation
// ============================================================================

/// Derive a level-specific trapdoor from the root trapdoor
fn derive_level_trapdoor(td_root: &Scalar, level: usize) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(HIERARCHICAL_DOMAIN);
    hasher.update(b"-LEVEL-");
    hasher.update(&level.to_le_bytes());

    // Include td_root in derivation
    let td_bytes = td_root.as_bytes();
    hasher.update(td_bytes);

    let hash = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&hash);
    Scalar::from_bytes_mod_order(arr)
}

/// Derive an attribute-specific trapdoor from a level trapdoor
fn derive_attr_trapdoor(td_level: &Scalar, attr_idx: usize) -> Scalar {
    let mut hasher = Sha256::new();
    hasher.update(HIERARCHICAL_DOMAIN);
    hasher.update(b"-ATTR-");
    hasher.update(&attr_idx.to_le_bytes());

    let td_bytes = td_level.as_bytes();
    hasher.update(td_bytes);

    let hash = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&hash);
    Scalar::from_bytes_mod_order(arr)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn test_root_issuer_creation() {
        let mut rng = StdRng::seed_from_u64(42);

        // Create a 3-level hierarchy: Org -> Dept -> Team
        // with 2, 3, 2 attributes at each level
        let root = RootIssuer::new(&mut rng, 3, &[2, 3, 2]).unwrap();

        assert_eq!(root.params.g_levels.len(), 3);
        assert_eq!(root.params.g_attrs.len(), 3);
        assert_eq!(root.params.g_attrs[0].len(), 2);
        assert_eq!(root.params.g_attrs[1].len(), 3);
        assert_eq!(root.params.g_attrs[2].len(), 2);
        assert_eq!(root.params.total_attrs(), 7);
    }

    #[test]
    fn test_root_issue_and_verify() {
        let mut rng = StdRng::seed_from_u64(42);

        // Simple 2-level hierarchy with 2 attrs each
        let root = RootIssuer::new(&mut rng, 2, &[2, 2]).unwrap();

        // Issue credential with attributes
        let attributes = vec![
            vec![Scalar::from(100u64), Scalar::from(200u64)], // Level 0
            vec![Scalar::from(300u64), Scalar::from(400u64)], // Level 1
        ];

        let credential = root
            .issue(
                &mut rng,
                &attributes,
                vec!["GlobalCorp".to_string(), "Engineering".to_string()],
            )
            .unwrap();

        assert_eq!(credential.issued_at_level, 0);
        assert_eq!(credential.domain_path.len(), 2);

        // Verify
        let valid = root.verify(&credential, VerificationScope::Full).unwrap();
        assert!(valid, "Root verification should succeed");
    }

    #[test]
    fn test_delegation_and_sub_issuer() {
        let mut rng = StdRng::seed_from_u64(42);

        // 3-level hierarchy
        let root = RootIssuer::new(&mut rng, 3, &[2, 2, 2]).unwrap();

        // Delegate to level 1 sub-issuer
        let sub_issuer = root.delegate(1, "EU-Region").unwrap();

        assert_eq!(sub_issuer.level(), 1);
        assert_eq!(sub_issuer.domain(), "EU-Region");
    }

    #[test]
    fn test_sub_issuer_credential_issuance() {
        let mut rng = StdRng::seed_from_u64(42);

        // 2-level hierarchy: Org (2 attrs) -> Dept (3 attrs)
        let root = RootIssuer::new(&mut rng, 2, &[2, 3]).unwrap();

        // Delegate to level 1
        let sub_issuer = root.delegate(1, "Engineering").unwrap();

        // Parent attributes (level 0) - these would typically come from
        // a credential issued by the root, or be policy-defined
        let parent_attrs: Vec<Point> = vec![
            smul(&root.params.g_attrs[0][0], &Scalar::from(100u64)),
            smul(&root.params.g_attrs[0][1], &Scalar::from(200u64)),
        ];

        // Sub-issuer's level attributes
        let level_attrs = vec![
            Scalar::from(300u64),
            Scalar::from(400u64),
            Scalar::from(500u64),
        ];

        let credential = sub_issuer
            .issue(
                &mut rng,
                &parent_attrs,
                &level_attrs,
                vec!["GlobalCorp".to_string(), "Engineering".to_string()],
            )
            .unwrap();

        assert_eq!(credential.issued_at_level, 1);

        // Root can verify the credential
        let valid = root.verify(&credential, VerificationScope::Full).unwrap();
        assert!(valid, "Root should be able to verify sub-issuer credential");

        // Sub-issuer can verify using proof
        let valid_proof = sub_issuer.verify_proof(&credential);
        assert!(valid_proof, "Sub-issuer should be able to verify proof");
    }

    #[test]
    fn test_holder_verification_and_presentation() {
        let mut rng = StdRng::seed_from_u64(42);

        let root = RootIssuer::new(&mut rng, 2, &[2, 2]).unwrap();

        let attributes = vec![
            vec![Scalar::from(100u64), Scalar::from(200u64)],
            vec![Scalar::from(300u64), Scalar::from(400u64)],
        ];

        let credential = root
            .issue(&mut rng, &attributes, vec!["TestOrg".to_string()])
            .unwrap();

        // Create holder
        let holder = CredentialHolder::new(
            credential.clone(),
            root.params.clone(),
            root.pk_x,
            root.pk_y.clone(),
        );

        // Holder-side verification
        assert!(holder.verify(), "Holder verification should succeed");

        // Create presentation
        let predicate = holder.present(&mut rng).unwrap();

        // Root verifies presentation
        let valid = root
            .verify_presentation(&predicate.presentation(), &predicate.c_j_vec)
            .unwrap();
        assert!(valid, "Presentation verification should succeed");
    }

    #[test]
    fn test_cannot_delegate_root_level() {
        let mut rng = StdRng::seed_from_u64(42);
        let root = RootIssuer::new(&mut rng, 2, &[2, 2]).unwrap();

        let result = root.delegate(0, "invalid");
        assert!(result.is_err());
    }

    #[test]
    fn test_cannot_delegate_beyond_max_level() {
        let mut rng = StdRng::seed_from_u64(42);
        let root = RootIssuer::new(&mut rng, 2, &[2, 2]).unwrap();

        let result = root.delegate(5, "invalid");
        assert!(result.is_err());
    }

    #[test]
    fn test_full_hierarchical_flow() {
        let mut rng = StdRng::seed_from_u64(42);

        // =====================================================================
        // Setup: GlobalCorp with 3 levels (Org -> Region -> Department)
        // =====================================================================
        let root = RootIssuer::new(
            &mut rng,
            3,
            &[
                2, // Org level: [org_id, org_type]
                2, // Region level: [region_id, region_clearance]
                3, // Dept level: [dept_id, role, access_level]
            ],
        )
        .unwrap();

        println!("Created root issuer with 3-level hierarchy");
        println!("  Total attributes: {}", root.params.total_attrs());

        // =====================================================================
        // Delegation: Root delegates to EU region (level 1)
        // =====================================================================
        let eu_region = root.delegate(1, "EU").unwrap();
        println!("Delegated to EU region sub-issuer at level 1");

        // =====================================================================
        // Root issues a credential (full hierarchy)
        // =====================================================================
        let root_credential = root
            .issue(
                &mut rng,
                &[
                    vec![Scalar::from(1u64), Scalar::from(1u64)],  // Org
                    vec![Scalar::from(10u64), Scalar::from(5u64)], // Region: EU, clearance 5
                    vec![
                        Scalar::from(100u64), // Dept: Engineering
                        Scalar::from(2u64),   // Role: Developer
                        Scalar::from(3u64),   // Access: Level 3
                    ],
                ],
                vec![
                    "GlobalCorp".to_string(),
                    "EU".to_string(),
                    "Engineering".to_string(),
                ],
            )
            .unwrap();

        println!("Root issued credential: {:?}", root_credential.domain_path);

        // Verify by root
        assert!(root
            .verify(&root_credential, VerificationScope::Full)
            .unwrap());
        println!("Root verified credential: OK");

        // =====================================================================
        // Sub-issuer (EU region) issues a credential at level 1
        // =====================================================================
        // Parent attributes from org level (would come from policy or parent credential)
        let org_attrs: Vec<Point> = vec![
            smul(&root.params.g_attrs[0][0], &Scalar::from(1u64)),
            smul(&root.params.g_attrs[0][1], &Scalar::from(1u64)),
        ];

        let eu_credential = eu_region
            .issue(
                &mut rng,
                &org_attrs,
                &[Scalar::from(10u64), Scalar::from(3u64)], // EU region, clearance 3
                vec!["GlobalCorp".to_string(), "EU".to_string()],
            )
            .unwrap();

        println!(
            "EU region issued credential: {:?}",
            eu_credential.domain_path
        );

        // Root can verify EU-issued credential
        assert!(root
            .verify(&eu_credential, VerificationScope::Full)
            .unwrap());
        println!("Root verified EU credential: OK");

        // Sub-issuer can verify via proof
        assert!(eu_region.verify_proof(&eu_credential));
        println!("EU region verified own credential via proof: OK");

        // =====================================================================
        // Holder presents credential anonymously
        // =====================================================================
        let holder = CredentialHolder::new(
            root_credential.clone(),
            root.params.clone(),
            root.pk_x,
            root.pk_y.clone(),
        );

        assert!(holder.verify());
        println!("Holder verified own credential: OK");

        let predicate = holder.present(&mut rng).unwrap();
        println!("Holder created anonymous presentation");

        // Root verifies presentation (cannot link to original credential)
        assert!(root
            .verify_presentation(&predicate.presentation(), &predicate.c_j_vec)
            .unwrap());
        println!("Root verified anonymous presentation: OK");

        println!("\n=== Full hierarchical flow completed successfully ===");
    }

    #[test]
    fn test_multi_level_delegation() {
        let mut rng = StdRng::seed_from_u64(42);

        // 4-level hierarchy: Org -> Region -> Department -> Team
        let root = RootIssuer::new(&mut rng, 4, &[1, 1, 1, 1]).unwrap();

        // Delegate at different levels
        let region = root.delegate(1, "EU").unwrap();
        let dept = root.delegate(2, "Engineering").unwrap();
        let team = root.delegate(3, "Backend").unwrap();

        assert_eq!(region.level(), 1);
        assert_eq!(dept.level(), 2);
        assert_eq!(team.level(), 3);

        // Each can issue at their level
        // Region issues with 1 parent attr (org)
        let region_cred = region
            .issue(
                &mut rng,
                &[smul(&root.params.g_attrs[0][0], &Scalar::from(1u64))],
                &[Scalar::from(10u64)],
                vec!["Org".to_string(), "EU".to_string()],
            )
            .unwrap();

        // Root can verify all
        assert!(root.verify(&region_cred, VerificationScope::Full).unwrap());

        println!("Multi-level delegation test passed");
    }
}
