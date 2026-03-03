//! Core types for the ERS module.

use std::fmt;
use std::ops::{BitAnd, BitOr};

/// Unique identifier for an entity in the ERS.
///
/// This maps directly to a `right_id` in the underlying gated_kem.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EntityId(pub u64);

impl EntityId {
    /// Create a new entity ID.
    pub fn new(id: u64) -> Self {
        Self(id)
    }

    /// Get the underlying ID value.
    pub fn id(&self) -> u64 {
        self.0
    }

    /// Special broadcast entity ID (0).
    /// All entities can decrypt messages targeted at broadcast.
    pub const BROADCAST: EntityId = EntityId(0);
}

impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            write!(f, "BROADCAST")
        } else {
            write!(f, "Entity({})", self.0)
        }
    }
}

impl From<u64> for EntityId {
    fn from(id: u64) -> Self {
        Self(id)
    }
}

/// Association policy - a boolean expression of entity IDs.
///
/// Supports both AND (conjunction) and OR (disjunction) operations.
/// The policy is converted to DNF (Disjunctive Normal Form) for encryption.
///
/// # Semantics
///
/// - `Term(entity)` - Entity must have this ID in their credential
/// - `Conjunction(a, b)` - Entity must satisfy BOTH a AND b  
/// - `Disjunction(a, b)` - Entity can satisfy EITHER a OR b
/// - `Broadcast` - Any entity can decrypt
///
/// # DNF Conversion
///
/// For encryption, the policy is converted to DNF (OR of ANDs).
/// Each conjunction becomes a "compound right" - a set of entity IDs that
/// must all be present for decryption.
///
/// # Examples
///
/// ```ignore
/// // Single entity
/// let policy = AssociationPolicy::entity(EntityId::new(1));
///
/// // Multiple entities (OR)
/// let policy = AssociationPolicy::entity(EntityId::new(1))
///     | AssociationPolicy::entity(EntityId::new(2));
///
/// // Compound policy (AND)
/// let policy = AssociationPolicy::entity(EntityId::new(1))
///     & AssociationPolicy::entity(EntityId::new(2));
///
/// // Complex policy: (A && B) || C
/// let policy = (AssociationPolicy::entity(EntityId::new(1))
///     & AssociationPolicy::entity(EntityId::new(2)))
///     | AssociationPolicy::entity(EntityId::new(3));
///
/// // Broadcast (anyone can decrypt)
/// let policy = AssociationPolicy::broadcast();
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssociationPolicy {
    /// Broadcast - any entity can decrypt
    Broadcast,
    /// A single entity
    Term(EntityId),
    /// Both policies must be satisfied (AND)
    Conjunction(Box<AssociationPolicy>, Box<AssociationPolicy>),
    /// Either policy can be satisfied (OR)
    Disjunction(Box<AssociationPolicy>, Box<AssociationPolicy>),
}

impl AssociationPolicy {
    /// Create a policy targeting a single entity.
    pub fn entity(id: EntityId) -> Self {
        Self::Term(id)
    }

    /// Create a policy where any of the given entities can decrypt (OR).
    pub fn any_of(entities: &[EntityId]) -> Self {
        if entities.is_empty() {
            return Self::Broadcast;
        }
        if entities.len() == 1 {
            return Self::Term(entities[0]);
        }

        let mut policy = Self::Term(entities[0]);
        for entity in &entities[1..] {
            policy = policy | Self::Term(*entity);
        }
        policy
    }

    /// Create a policy requiring ALL of the given entities (AND).
    pub fn all_of(entities: &[EntityId]) -> Self {
        if entities.is_empty() {
            return Self::Broadcast;
        }
        if entities.len() == 1 {
            return Self::Term(entities[0]);
        }

        let mut policy = Self::Term(entities[0]);
        for entity in &entities[1..] {
            policy = policy & Self::Term(*entity);
        }
        policy
    }

    /// Create a broadcast policy (anyone can decrypt).
    pub fn broadcast() -> Self {
        Self::Broadcast
    }

    /// Check if this is a broadcast policy.
    pub fn is_broadcast(&self) -> bool {
        matches!(self, Self::Broadcast)
    }

    /// Convert the policy to Disjunctive Normal Form (DNF).
    ///
    /// Returns a list of conjunctions, where each conjunction is a list of entity IDs.
    /// A user can decrypt if they have ALL entity IDs in ANY conjunction.
    ///
    /// Examples:
    /// - `A` -> `[[A]]` (single term)
    /// - `A || B` -> `[[A], [B]]` (either A or B)
    /// - `A && B` -> `[[A, B]]` (must have both A and B)
    /// - `(A && B) || C` -> `[[A, B], [C]]` (either (both A and B) or C)
    /// - `(A || B) && C` -> `[[A, C], [B, C]]` (distributed: either (A and C) or (B and C))
    pub fn to_dnf(&self) -> Vec<Vec<EntityId>> {
        match self {
            Self::Broadcast => vec![vec![EntityId::BROADCAST]],
            Self::Term(entity) => vec![vec![*entity]],
            Self::Conjunction(lhs, rhs) => {
                // (A || B) && (C || D) = (A && C) || (A && D) || (B && C) || (B && D)
                let left_dnf = lhs.to_dnf();
                let right_dnf = rhs.to_dnf();
                let mut result = Vec::with_capacity(left_dnf.len() * right_dnf.len());
                for left_conj in &left_dnf {
                    for right_conj in &right_dnf {
                        // Merge the two conjunctions
                        let mut combined = left_conj.clone();
                        for entity in right_conj {
                            if !combined.contains(entity) {
                                combined.push(*entity);
                            }
                        }
                        // Sort for canonical representation
                        combined.sort();
                        result.push(combined);
                    }
                }
                result
            }
            Self::Disjunction(lhs, rhs) => {
                // (A && B) || (C && D) = [[A,B], [C,D]]
                let mut result = lhs.to_dnf();
                result.extend(rhs.to_dnf());
                result
            }
        }
    }

    /// Get all entity IDs referenced in this policy.
    pub fn all_entities(&self) -> Vec<EntityId> {
        let dnf = self.to_dnf();
        let mut entities: Vec<EntityId> = dnf.into_iter().flatten().collect();
        entities.sort();
        entities.dedup();
        entities
    }

    /// Convert to simple right IDs for legacy OR-only policies.
    ///
    /// This returns the flat list of entity IDs for backward compatibility
    /// with OR-only encapsulation. For AND policies, use `to_dnf()` instead.
    pub fn to_right_ids(&self) -> Vec<u64> {
        // For encapsulation, we need all the entity IDs involved
        self.all_entities().iter().map(|e| e.0).collect()
    }

    /// Check if this policy includes a specific entity (can decrypt).
    ///
    /// Note: For AND policies, this only checks if the entity appears in
    /// the policy, not whether they can actually decrypt (which requires
    /// all entities in a conjunction).
    pub fn references(&self, entity: EntityId) -> bool {
        match self {
            Self::Broadcast => true,
            Self::Term(e) => *e == entity || *e == EntityId::BROADCAST,
            Self::Conjunction(lhs, rhs) => lhs.references(entity) || rhs.references(entity),
            Self::Disjunction(lhs, rhs) => lhs.references(entity) || rhs.references(entity),
        }
    }

    /// Check if this policy has any AND (conjunction) operations.
    pub fn has_conjunctions(&self) -> bool {
        match self {
            Self::Broadcast | Self::Term(_) => false,
            Self::Conjunction(_, _) => true,
            Self::Disjunction(lhs, rhs) => lhs.has_conjunctions() || rhs.has_conjunctions(),
        }
    }
}

impl BitAnd for AssociationPolicy {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        if self == Self::Broadcast {
            rhs
        } else if rhs == Self::Broadcast {
            self
        } else {
            Self::Conjunction(Box::new(self), Box::new(rhs))
        }
    }
}

impl BitOr for AssociationPolicy {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        if self == Self::Broadcast {
            self
        } else if rhs == Self::Broadcast {
            rhs
        } else {
            Self::Disjunction(Box::new(self), Box::new(rhs))
        }
    }
}

impl fmt::Display for AssociationPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Broadcast => write!(f, "*"),
            Self::Term(entity) => write!(f, "{}", entity),
            Self::Conjunction(lhs, rhs) => write!(f, "({} && {})", lhs, rhs),
            Self::Disjunction(lhs, rhs) => write!(f, "({} || {})", lhs, rhs),
        }
    }
}

/// An attestation that one entity has verified and accepted another.
///
/// When entity A decrypts entity B's header and decides to associate,
/// A creates this attestation to prove the association.
#[derive(Clone, Debug)]
pub struct AssociationAttestation {
    /// The entity creating this attestation.
    pub attester_id: EntityId,

    /// The entity being attested to (whose header was decrypted).
    pub target_id: EntityId,

    /// The signature from the target's header (proves attester saw it).
    pub target_header_signature: [u8; 64],

    /// Incremental nonce for this attester (prevents replay).
    pub nonce: u64,

    /// Attester's signature over (target_id, target_signature, nonce).
    pub attester_signature: [u8; 64],
}

impl AssociationAttestation {
    /// Get the data that the attester signs.
    pub fn signing_data(&self) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&self.target_id.0.to_le_bytes());
        data.extend_from_slice(&self.target_header_signature);
        data.extend_from_slice(&self.nonce.to_le_bytes());
        data
    }
}

/// Version number for ERS protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErsVersion(pub u32);

impl Default for ErsVersion {
    fn default() -> Self {
        Self(1)
    }
}

/// Information about a revoked entity.
#[derive(Clone, Debug)]
pub struct RevocationInfo {
    /// The entity that was revoked.
    pub entity_id: EntityId,
    /// The epoch at which the entity was revoked.
    pub revoked_at_epoch: u64,
    /// Optional reason for revocation.
    pub reason: Option<String>,
}

impl RevocationInfo {
    /// Create new revocation info.
    pub fn new(entity_id: EntityId, epoch: u64, reason: Option<String>) -> Self {
        Self {
            entity_id,
            revoked_at_epoch: epoch,
            reason,
        }
    }
}

/// Result of a revocation operation.
#[derive(Clone, Debug)]
pub struct RevocationResult {
    /// The revoked entity.
    pub revoked_entity: EntityId,
    /// The new revocation epoch.
    pub new_epoch: u64,
    /// Entities that had associations with the revoked entity and need credential refresh.
    pub affected_entities: Vec<EntityId>,
    /// Number of associations removed.
    pub associations_removed: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_or() {
        let a = EntityId::new(1);
        let b = EntityId::new(2);
        let c = EntityId::new(3);

        // A || B || C
        let policy = AssociationPolicy::any_of(&[a, b, c]);
        let dnf = policy.to_dnf();

        // Should produce [[A], [B], [C]]
        assert_eq!(dnf.len(), 3);
        assert!(dnf.contains(&vec![a]));
        assert!(dnf.contains(&vec![b]));
        assert!(dnf.contains(&vec![c]));
    }

    #[test]
    fn test_policy_and() {
        let a = EntityId::new(1);
        let b = EntityId::new(2);

        // A && B
        let policy = AssociationPolicy::all_of(&[a, b]);
        let dnf = policy.to_dnf();

        // Should produce [[A, B]] (single conjunction with both entities)
        assert_eq!(dnf.len(), 1);
        assert_eq!(dnf[0].len(), 2);
        assert!(dnf[0].contains(&a));
        assert!(dnf[0].contains(&b));
    }

    #[test]
    fn test_policy_complex_dnf() {
        let a = EntityId::new(1);
        let b = EntityId::new(2);
        let c = EntityId::new(3);

        // (A && B) || C
        let policy = (AssociationPolicy::entity(a) & AssociationPolicy::entity(b))
            | AssociationPolicy::entity(c);
        let dnf = policy.to_dnf();

        // Should produce [[A, B], [C]]
        assert_eq!(dnf.len(), 2);
        // Check that one is [A, B] and one is [C]
        let has_ab = dnf
            .iter()
            .any(|conj| conj.len() == 2 && conj.contains(&a) && conj.contains(&b));
        let has_c = dnf.iter().any(|conj| conj.len() == 1 && conj[0] == c);
        assert!(has_ab, "Expected [A, B] in DNF");
        assert!(has_c, "Expected [C] in DNF");
    }

    #[test]
    fn test_policy_distribute_and_over_or() {
        let a = EntityId::new(1);
        let b = EntityId::new(2);
        let c = EntityId::new(3);

        // (A || B) && C = (A && C) || (B && C)
        let policy = (AssociationPolicy::entity(a) | AssociationPolicy::entity(b))
            & AssociationPolicy::entity(c);
        let dnf = policy.to_dnf();

        // Should produce [[A, C], [B, C]]
        assert_eq!(dnf.len(), 2);
        let has_ac = dnf
            .iter()
            .any(|conj| conj.len() == 2 && conj.contains(&a) && conj.contains(&c));
        let has_bc = dnf
            .iter()
            .any(|conj| conj.len() == 2 && conj.contains(&b) && conj.contains(&c));
        assert!(has_ac, "Expected [A, C] in DNF");
        assert!(has_bc, "Expected [B, C] in DNF");
    }

    #[test]
    fn test_policy_display() {
        let a = EntityId::new(1);
        let b = EntityId::new(2);

        let policy = AssociationPolicy::broadcast();
        assert_eq!(format!("{}", policy), "*");

        let policy = AssociationPolicy::entity(a);
        assert_eq!(format!("{}", policy), "Entity(1)");

        let policy = AssociationPolicy::entity(a) & AssociationPolicy::entity(b);
        assert_eq!(format!("{}", policy), "(Entity(1) && Entity(2))");

        let policy = AssociationPolicy::entity(a) | AssociationPolicy::entity(b);
        assert_eq!(format!("{}", policy), "(Entity(1) || Entity(2))");
    }
}
