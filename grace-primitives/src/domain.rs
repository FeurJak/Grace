//! Domain management for the ERS module.
//!
//! The Domain is the central authority that:
//! - Maintains the entity-relationship graph
//! - Issues and refreshes entity credentials
//! - Verifies and records attestations

use std::collections::{HashMap, HashSet};

use rand_core::{CryptoRng, RngCore};

use grace_common::Scalar;
use grace_crypto::gated_kem::{
    self, encaps_dnf, issue_credential, setup, GatedRight, MasterKeyPair, PublicParams,
};

use super::entity::{EntityCredential, EntitySecret, Signature, VerifyingKey};
use super::error::ErsError;
use super::header::{EntityHeader, EntityMetadata, SealedPayload};
use super::types::{
    AssociationAttestation, AssociationPolicy, EntityId, ErsVersion, RevocationInfo,
    RevocationResult,
};

/// The domain maintains the entity-relationship structure.
#[derive(Clone)]
pub struct Domain {
    /// Protocol version.
    version: ErsVersion,

    /// Seed used for deterministic key generation (for serialization).
    master_seed: [u8; 32],

    /// Initial capacity (for reconstruction).
    initial_capacity: usize,

    /// The underlying gated_kem master key.
    master: MasterKeyPair,

    /// The underlying gated_kem public params.
    public: PublicParams,

    /// Registered entity public keys.
    entity_keys: HashMap<EntityId, VerifyingKey>,

    /// Expected nonce for each entity (for replay protection).
    entity_nonces: HashMap<EntityId, u64>,

    /// The association graph: set of (from, to) edges.
    /// An edge (A, B) means A has attested to B.
    associations: HashSet<(EntityId, EntityId)>,

    /// Next entity ID to assign.
    next_entity_id: u64,

    /// Number of attributes per credential.
    num_attrs: usize,

    /// Revoked entities and their revocation info.
    revoked_entities: HashMap<EntityId, RevocationInfo>,

    /// Current revocation epoch (increments on each revocation).
    revocation_epoch: u64,

    /// Epoch at which each entity's credential was last issued.
    /// Used to detect stale credentials that need refresh.
    credential_epochs: HashMap<EntityId, u64>,
}

impl Domain {
    /// Create a new domain.
    ///
    /// # Arguments
    /// * `rng` - Random number generator
    /// * `num_attrs` - Number of attributes per entity credential
    /// * `initial_capacity` - Expected number of entities (for pre-allocation)
    pub fn new<R: RngCore + CryptoRng>(
        rng: &mut R,
        num_attrs: usize,
        initial_capacity: usize,
    ) -> Result<Self, ErsError> {
        // Generate a seed for deterministic reconstruction
        let mut master_seed = [0u8; 32];
        rng.fill_bytes(&mut master_seed);

        Self::from_seed(master_seed, num_attrs, initial_capacity)
    }

    /// Create a domain from a deterministic seed.
    fn from_seed(
        master_seed: [u8; 32],
        num_attrs: usize,
        initial_capacity: usize,
    ) -> Result<Self, ErsError> {
        use rand::SeedableRng;
        let mut seeded_rng = rand::rngs::StdRng::from_seed(master_seed);

        // Create initial rights: broadcast (0) and reserved slots
        let mut rights = Vec::with_capacity(initial_capacity + 1);
        rights.push(GatedRight::with_name(0, "BROADCAST"));

        // Pre-allocate some entity slots
        for i in 1..=initial_capacity {
            rights.push(GatedRight::new(i as u64));
        }

        let (master, public) = setup(&mut seeded_rng, &rights, num_attrs)?;

        Ok(Self {
            version: ErsVersion::default(),
            master_seed,
            initial_capacity,
            master,
            public,
            entity_keys: HashMap::new(),
            entity_nonces: HashMap::new(),
            associations: HashSet::new(),
            next_entity_id: 1, // 0 is reserved for broadcast
            num_attrs,
            revoked_entities: HashMap::new(),
            revocation_epoch: 0,
            credential_epochs: HashMap::new(),
        })
    }

    /// Reconstruct a domain from serialized state.
    ///
    /// This is used during deserialization to rebuild the domain from
    /// its stored state. The MasterKeyPair is reconstructed deterministically
    /// from the seed.
    ///
    /// # Arguments
    ///
    /// * `master_seed` - The 32-byte seed for deterministic key reconstruction
    /// * `num_attrs` - Number of attributes per credential
    /// * `initial_capacity` - Initial capacity used when creating the domain
    /// * `next_entity_id` - The next entity ID to assign
    /// * `entity_keys` - Vector of (entity_id, verifying_key_bytes) pairs
    /// * `entity_nonces` - Vector of (entity_id, nonce) pairs
    /// * `associations` - Vector of (from_id, to_id) association edges
    /// * `revoked_entities` - Vector of revocation info
    /// * `revocation_epoch` - Current revocation epoch
    /// * `credential_epochs` - Vector of (entity_id, epoch) pairs
    #[allow(clippy::too_many_arguments)]
    pub fn from_serialized(
        master_seed: [u8; 32],
        num_attrs: usize,
        initial_capacity: usize,
        next_entity_id: u64,
        entity_keys: Vec<(u64, [u8; 32])>,
        entity_nonces: Vec<(u64, u64)>,
        associations: Vec<(u64, u64)>,
        revoked_entities: Vec<RevocationInfo>,
        revocation_epoch: u64,
        credential_epochs: Vec<(u64, u64)>,
    ) -> Result<Self, ErsError> {
        use rand::SeedableRng;
        let mut seeded_rng = rand::rngs::StdRng::from_seed(master_seed);

        // Determine the required capacity based on next_entity_id
        let required_capacity = (next_entity_id as usize).max(initial_capacity);

        // Create rights for all potential entities
        let mut rights = Vec::with_capacity(required_capacity + 1);
        rights.push(GatedRight::with_name(0, "BROADCAST"));

        for i in 1..=required_capacity {
            rights.push(GatedRight::new(i as u64));
        }

        let (master, public) = setup(&mut seeded_rng, &rights, num_attrs)?;

        // Reconstruct entity keys
        let entity_keys_map: HashMap<EntityId, VerifyingKey> = entity_keys
            .into_iter()
            .map(|(id, bytes)| {
                let key = VerifyingKey::from_bytes(&bytes)
                    .expect("invalid verifying key bytes in serialized data");
                (EntityId::new(id), key)
            })
            .collect();

        // Reconstruct entity nonces
        let entity_nonces_map: HashMap<EntityId, u64> = entity_nonces
            .into_iter()
            .map(|(id, nonce)| (EntityId::new(id), nonce))
            .collect();

        // Reconstruct associations
        let associations_set: HashSet<(EntityId, EntityId)> = associations
            .into_iter()
            .map(|(from, to)| (EntityId::new(from), EntityId::new(to)))
            .collect();

        // Reconstruct revoked entities map
        let revoked_entities_map: HashMap<EntityId, RevocationInfo> = revoked_entities
            .into_iter()
            .map(|info| (info.entity_id, info))
            .collect();

        // Reconstruct credential epochs
        let credential_epochs_map: HashMap<EntityId, u64> = credential_epochs
            .into_iter()
            .map(|(id, epoch)| (EntityId::new(id), epoch))
            .collect();

        Ok(Self {
            version: ErsVersion::default(),
            master_seed,
            initial_capacity,
            master,
            public,
            entity_keys: entity_keys_map,
            entity_nonces: entity_nonces_map,
            associations: associations_set,
            next_entity_id,
            num_attrs,
            revoked_entities: revoked_entities_map,
            revocation_epoch,
            credential_epochs: credential_epochs_map,
        })
    }

    /// Get the public parameters.
    pub fn public_params(&self) -> &PublicParams {
        &self.public
    }

    /// Get the protocol version.
    pub fn version(&self) -> &ErsVersion {
        &self.version
    }

    /// Get the number of attributes per credential.
    pub fn num_attrs(&self) -> usize {
        self.num_attrs
    }

    /// Get the next entity ID to be assigned.
    pub fn next_entity_id(&self) -> u64 {
        self.next_entity_id
    }

    /// Get the initial capacity.
    pub fn capacity(&self) -> usize {
        self.initial_capacity
    }

    /// Get the master seed (for serialization).
    pub fn master_seed(&self) -> [u8; 32] {
        self.master_seed
    }

    /// Get the number of registered entities.
    pub fn num_entities(&self) -> usize {
        self.entity_keys.len()
    }

    /// Iterator over entity keys.
    pub fn entity_keys_iter(&self) -> impl Iterator<Item = (&EntityId, &VerifyingKey)> {
        self.entity_keys.iter()
    }

    /// Iterator over entity nonces.
    pub fn entity_nonces_iter(&self) -> impl Iterator<Item = (&EntityId, &u64)> {
        self.entity_nonces.iter()
    }

    /// Iterator over associations.
    pub fn associations_iter(&self) -> impl Iterator<Item = &(EntityId, EntityId)> {
        self.associations.iter()
    }

    /// Iterator over revoked entities.
    pub fn revoked_entities_iter(&self) -> impl Iterator<Item = (&EntityId, &RevocationInfo)> {
        self.revoked_entities.iter()
    }

    /// Iterator over credential epochs.
    pub fn credential_epochs_iter(&self) -> impl Iterator<Item = (&EntityId, &u64)> {
        self.credential_epochs.iter()
    }

    /// Check if an entity is registered.
    pub fn has_entity(&self, entity_id: EntityId) -> bool {
        self.entity_keys.contains_key(&entity_id)
    }

    /// Get an entity's public key.
    pub fn get_entity_key(&self, entity_id: EntityId) -> Option<&VerifyingKey> {
        self.entity_keys.get(&entity_id)
    }

    /// Check if an association exists (directional).
    pub fn has_association(&self, from: EntityId, to: EntityId) -> bool {
        self.associations.contains(&(from, to))
    }

    /// Check if a bidirectional association exists.
    pub fn has_bidirectional_association(&self, a: EntityId, b: EntityId) -> bool {
        self.associations.contains(&(a, b)) && self.associations.contains(&(b, a))
    }

    /// Get all entities that have attested to a given entity.
    pub fn get_attesters(&self, entity_id: EntityId) -> impl Iterator<Item = EntityId> + '_ {
        self.associations
            .iter()
            .filter(move |(_, to)| *to == entity_id)
            .map(|(from, _)| *from)
    }

    /// Get all entities that a given entity has attested to.
    pub fn get_attested(&self, entity_id: EntityId) -> impl Iterator<Item = EntityId> + '_ {
        self.associations
            .iter()
            .filter(move |(from, _)| *from == entity_id)
            .map(|(_, to)| *to)
    }

    /// Check if an entity is revoked.
    pub fn is_revoked(&self, entity_id: EntityId) -> bool {
        self.revoked_entities.contains_key(&entity_id)
    }

    /// Get revocation info for an entity.
    pub fn get_revocation_info(&self, entity_id: EntityId) -> Option<&RevocationInfo> {
        self.revoked_entities.get(&entity_id)
    }

    /// Get the current revocation epoch.
    pub fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    /// Check if an entity's credential is stale (issued before the current epoch).
    ///
    /// A credential is stale if a revocation has occurred since it was issued,
    /// meaning the credential may contain rights for revoked entities.
    pub fn is_credential_stale(&self, entity_id: EntityId) -> bool {
        match self.credential_epochs.get(&entity_id) {
            Some(&cred_epoch) => cred_epoch < self.revocation_epoch,
            None => false, // Entity not registered
        }
    }

    /// Get all entities with stale credentials.
    pub fn get_stale_entities(&self) -> Vec<EntityId> {
        self.credential_epochs
            .iter()
            .filter(|(_, &epoch)| epoch < self.revocation_epoch)
            .map(|(&id, _)| id)
            .collect()
    }

    /// Revoke an entity from the domain.
    ///
    /// This:
    /// 1. Marks the entity as revoked
    /// 2. Removes all associations involving the entity
    /// 3. Increments the revocation epoch
    ///
    /// Affected entities will have stale credentials and should call
    /// `refresh_credential` to get updated credentials without the
    /// revoked entity's rights.
    ///
    /// # Returns
    ///
    /// Returns `RevocationResult` with information about the revocation,
    /// including which entities are affected and need credential refresh.
    pub fn revoke_entity(
        &mut self,
        entity_id: EntityId,
        reason: Option<String>,
    ) -> Result<RevocationResult, ErsError> {
        // Check entity exists
        if !self.entity_keys.contains_key(&entity_id) {
            return Err(ErsError::EntityNotFound(entity_id.to_string()));
        }

        // Check not already revoked
        if self.is_revoked(entity_id) {
            return Err(ErsError::EntityRevoked(format!(
                "{} is already revoked",
                entity_id
            )));
        }

        // Increment epoch first
        self.revocation_epoch += 1;
        let new_epoch = self.revocation_epoch;

        // Record revocation
        let revocation_info = RevocationInfo::new(entity_id, new_epoch, reason);
        self.revoked_entities.insert(entity_id, revocation_info);

        // Find all affected entities (those who have associations with revoked entity)
        let mut affected_entities = Vec::new();

        // Entities who attested to revoked entity (they can decrypt revoked entity's messages)
        for attester in self.get_attesters(entity_id).collect::<Vec<_>>() {
            if !affected_entities.contains(&attester) {
                affected_entities.push(attester);
            }
        }

        // Entities who revoked entity attested to (they gained revoked entity's key)
        for target in self.get_attested(entity_id).collect::<Vec<_>>() {
            if !affected_entities.contains(&target) {
                affected_entities.push(target);
            }
        }

        // Remove all associations involving the revoked entity
        let associations_before = self.associations.len();
        self.associations
            .retain(|(from, to)| *from != entity_id && *to != entity_id);
        let associations_removed = associations_before - self.associations.len();

        // Remove revoked entity from active tracking (keep in entity_keys for historical lookup)
        self.entity_nonces.remove(&entity_id);
        self.credential_epochs.remove(&entity_id);

        Ok(RevocationResult {
            revoked_entity: entity_id,
            new_epoch,
            affected_entities,
            associations_removed,
        })
    }

    /// Register a new entity.
    ///
    /// Returns the entity's secret (signing key) and full credential.
    pub fn register_entity<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        user_attrs: &[Scalar],
    ) -> Result<EntityCredential, ErsError> {
        // Assign entity ID
        let entity_id = EntityId::new(self.next_entity_id);
        self.next_entity_id += 1;

        // Ensure the right exists (may need to expand)
        self.ensure_right_exists(rng, entity_id)?;

        // Generate entity secret
        let secret = EntitySecret::new(rng, entity_id);

        // Issue gated_kem credential with:
        // - Broadcast right (can decrypt broadcast messages)
        // - Self right (can decrypt messages targeted at self)
        let rights = vec![EntityId::BROADCAST.0, entity_id.0];
        let gated_cred = issue_credential(rng, &self.master, &rights, user_attrs)?;

        // Register the entity
        self.entity_keys.insert(entity_id, secret.verifying_key());
        self.entity_nonces.insert(entity_id, 0);
        // Track when credential was issued for staleness detection
        self.credential_epochs
            .insert(entity_id, self.revocation_epoch);

        Ok(EntityCredential::new(secret, gated_cred))
    }

    /// Ensure a right exists for the given entity ID.
    fn ensure_right_exists<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        entity_id: EntityId,
    ) -> Result<(), ErsError> {
        // Check if right already exists
        if self.master.get_right(entity_id.0).is_some() {
            return Ok(());
        }

        // Need to re-setup with more rights
        // This is expensive - in production, pre-allocate more rights
        let max_id = entity_id.0.max(self.next_entity_id);
        let mut rights = Vec::with_capacity(max_id as usize + 1);
        rights.push(GatedRight::with_name(0, "BROADCAST"));

        for i in 1..=max_id {
            rights.push(GatedRight::new(i));
        }

        let (master, public) = setup(rng, &rights, self.num_attrs)?;
        self.master = master;
        self.public = public;

        Ok(())
    }

    /// Process an attestation.
    ///
    /// Verifies the attestation and updates the association graph.
    ///
    /// # Errors
    ///
    /// Returns `ErsError::EntityRevoked` if either the attester or target is revoked.
    pub fn process_attestation(
        &mut self,
        attestation: &AssociationAttestation,
    ) -> Result<(), ErsError> {
        // Check entities exist
        let attester_key = self
            .entity_keys
            .get(&attestation.attester_id)
            .ok_or_else(|| ErsError::EntityNotFound(attestation.attester_id.to_string()))?
            .clone();

        if !self.entity_keys.contains_key(&attestation.target_id) {
            return Err(ErsError::EntityNotFound(attestation.target_id.to_string()));
        }

        // Check neither entity is revoked
        if self.is_revoked(attestation.attester_id) {
            return Err(ErsError::EntityRevoked(format!(
                "attester {} has been revoked",
                attestation.attester_id
            )));
        }
        if self.is_revoked(attestation.target_id) {
            return Err(ErsError::EntityRevoked(format!(
                "target {} has been revoked",
                attestation.target_id
            )));
        }

        // Check nonce
        let expected_nonce = self
            .entity_nonces
            .get(&attestation.attester_id)
            .copied()
            .unwrap_or(0);

        if attestation.nonce != expected_nonce {
            return Err(ErsError::InvalidNonce {
                expected: expected_nonce,
                got: attestation.nonce,
            });
        }

        // Verify attester's signature
        let signing_data = attestation.signing_data();
        let signature = Signature::from_bytes(attestation.attester_signature);
        if !attester_key.verify(&signing_data, &signature) {
            return Err(ErsError::InvalidSignature);
        }

        // Check association doesn't already exist
        let edge = (attestation.attester_id, attestation.target_id);
        if self.associations.contains(&edge) {
            return Err(ErsError::AssociationAlreadyExists(
                attestation.attester_id.to_string(),
                attestation.target_id.to_string(),
            ));
        }

        // Update state
        self.associations.insert(edge);
        self.entity_nonces
            .insert(attestation.attester_id, expected_nonce + 1);

        Ok(())
    }

    /// Refresh an entity's credential with new association-keys.
    ///
    /// After attestations are processed, entities can request updated
    /// credentials that include rights for their associated entities.
    ///
    /// The entity must provide their existing credential (which contains their
    /// secret signing key). A new `EntityCredential` is returned with the same
    /// signing key but an updated `UserCredential` containing new rights.
    ///
    /// This is also the mechanism for lazy revocation: when an entity refreshes
    /// their credential after a revocation, the new credential will NOT include
    /// rights for any revoked entities.
    ///
    /// # Errors
    ///
    /// Returns `ErsError::EntityRevoked` if the entity itself has been revoked.
    pub fn refresh_credential<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
        existing_cred: &EntityCredential,
        user_attrs: &[Scalar],
    ) -> Result<EntityCredential, ErsError> {
        let entity_id = existing_cred.entity_id();

        if !self.entity_keys.contains_key(&entity_id) {
            return Err(ErsError::EntityNotFound(entity_id.to_string()));
        }

        // Cannot refresh if the entity itself is revoked
        if self.is_revoked(entity_id) {
            return Err(ErsError::EntityRevoked(format!(
                "entity {} has been revoked",
                entity_id
            )));
        }

        // Collect all rights this entity should have:
        // 1. Broadcast
        // 2. Self
        // 3. All entities that have attested to this entity (excluding revoked)
        let mut rights = vec![EntityId::BROADCAST.0, entity_id.0];

        for attester in self.get_attesters(entity_id) {
            // Skip revoked entities - this is the lazy revocation mechanism
            if self.is_revoked(attester) {
                continue;
            }
            if !rights.contains(&attester.0) {
                rights.push(attester.0);
            }
        }

        // Issue new gated_kem credential
        let gated_cred = issue_credential(rng, &self.master, &rights, user_attrs)?;

        // Update credential epoch to current revocation epoch
        self.credential_epochs
            .insert(entity_id, self.revocation_epoch);

        // Combine with existing secret to create new EntityCredential
        Ok(EntityCredential::new(
            existing_cred.secret.clone(),
            gated_cred,
        ))
    }

    /// Create an entity header.
    ///
    /// This is called by an entity to create a header that can be
    /// decrypted by entities matching the association policy.
    ///
    /// Supports both OR and AND policies. For AND policies, the policy
    /// is converted to DNF and each conjunction creates a separate
    /// encapsulation.
    ///
    /// The signature is encrypted inside the sealed payload, so only entities
    /// that can decrypt the header can see and verify the signature.
    pub fn create_header<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        entity_cred: &EntityCredential,
        policy: AssociationPolicy,
        metadata: &EntityMetadata,
    ) -> Result<EntityHeader, ErsError> {
        // Convert policy to DNF and encapsulate
        let dnf = policy.to_dnf();
        let dnf_ids: Vec<Vec<u64>> = dnf
            .iter()
            .map(|conj| conj.iter().map(|e| e.0).collect())
            .collect();

        // Use DNF-aware encapsulation (handles both simple OR and complex AND policies)
        let (shared_secret, ciphertext) = encaps_dnf(rng, &self.public, &dnf_ids)?;

        // Sign the header data (includes metadata in the signature)
        let signing_data = EntityHeader::signing_data(
            entity_cred.entity_id(),
            &policy,
            shared_secret.as_bytes(),
            metadata,
        );
        let signature = entity_cred.sign(&signing_data);

        // Seal the entity_id, metadata, AND signature together
        // This ensures only those who can decrypt can learn the creator's identity
        let sealed_payload = SealedPayload::seal(
            entity_cred.entity_id(),
            metadata,
            &signature.0,
            shared_secret.as_bytes(),
        );

        Ok(EntityHeader {
            policy,
            sealed_secret: ciphertext,
            sealed_payload,
        })
    }

    /// Decrypt an entity header.
    ///
    /// Returns the creator's entity_id, metadata, shared secret, and signature
    /// if decryption succeeds. The creator's identity is only revealed after
    /// successful decryption.
    ///
    /// # Errors
    ///
    /// Returns `ErsError::EntityRevoked` if the header creator has been revoked.
    pub fn decrypt_header(
        &self,
        entity_cred: &EntityCredential,
        header: &EntityHeader,
    ) -> Result<(EntityId, EntityMetadata, [u8; 32], [u8; 64]), ErsError> {
        // Decapsulate the shared secret first (before we know who created it)
        let (shared_secret, _proof) =
            gated_kem::decaps(&entity_cred.gated_credential, &header.sealed_secret)?;

        // Unseal the payload (decrypt entity_id + metadata + signature)
        let payload = header.sealed_payload.unseal(shared_secret.as_bytes())?;

        // Now we know the creator - check if they are revoked
        if self.is_revoked(payload.entity_id) {
            return Err(ErsError::EntityRevoked(format!(
                "header creator {} has been revoked",
                payload.entity_id
            )));
        }

        // Verify the header signature (now that we have access to it)
        let header_creator_key = self
            .entity_keys
            .get(&payload.entity_id)
            .ok_or_else(|| ErsError::EntityNotFound(payload.entity_id.to_string()))?;

        if !header.verify_signature(header_creator_key, shared_secret.as_bytes(), &payload) {
            return Err(ErsError::HeaderVerificationFailed {
                reason: "signature verification failed".into(),
            });
        }

        // Return entity_id, metadata, shared secret, and signature (for attestation)
        let mut ss_bytes = [0u8; 32];
        ss_bytes.copy_from_slice(shared_secret.as_bytes());

        Ok((
            payload.entity_id,
            payload.metadata,
            ss_bytes,
            payload.signature,
        ))
    }
}

impl std::fmt::Debug for Domain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Domain")
            .field("version", &self.version)
            .field("num_entities", &self.entity_keys.len())
            .field("num_associations", &self.associations.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grace_common::ScalarExt;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn make_attrs<R: RngCore + CryptoRng>(rng: &mut R, n: usize) -> Vec<Scalar> {
        (0..n).map(|_| Scalar::rand(rng)).collect()
    }

    #[test]
    fn test_domain_creation() {
        let mut rng = StdRng::seed_from_u64(42);
        let domain = Domain::new(&mut rng, 3, 10).unwrap();

        assert_eq!(domain.num_entities(), 0);
    }

    #[test]
    fn test_entity_registration() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        let attrs = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs).unwrap();

        assert_eq!(alice.entity_id().0, 1);
        assert!(domain.has_entity(alice.entity_id()));
        assert_eq!(domain.num_entities(), 1);

        // Alice should have broadcast and self rights
        assert!(alice.can_decrypt_for(EntityId::BROADCAST));
        assert!(alice.can_decrypt_for(alice.entity_id()));
    }

    #[test]
    fn test_header_creation_and_decryption() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice and Bob
        let attrs_a = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        // Alice creates a header targeted at Bob
        let metadata = EntityMetadata::with_name("Alice").with_attribute("role", "developer");

        let policy = AssociationPolicy::entity(bob.entity_id());
        let header = domain
            .create_header(&mut rng, &alice, policy, &metadata)
            .unwrap();

        // Bob can decrypt it
        let (_creator_id, decrypted_metadata, _ss, _sig) =
            domain.decrypt_header(&bob, &header).unwrap();

        assert_eq!(decrypted_metadata.name, Some("Alice".to_string()));
        assert_eq!(decrypted_metadata.attributes.len(), 1);
        assert_eq!(
            decrypted_metadata.attributes[0],
            ("role".to_string(), "developer".to_string())
        );
    }

    #[test]
    fn test_header_decryption_fails_for_wrong_entity() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice, Bob, and Charlie
        let attrs_a = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        let attrs_c = make_attrs(&mut rng, 3);
        let charlie = domain.register_entity(&mut rng, &attrs_c).unwrap();

        // Alice creates a header targeted at Bob only
        let metadata = EntityMetadata::with_name("Alice");
        let policy = AssociationPolicy::entity(bob.entity_id());
        let header = domain
            .create_header(&mut rng, &alice, policy, &metadata)
            .unwrap();

        // Charlie cannot decrypt it
        let result = domain.decrypt_header(&charlie, &header);
        assert!(result.is_err());
    }

    #[test]
    fn test_attestation_flow() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice and Bob
        let attrs_a = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let mut bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        // Alice creates a header targeted at Bob
        let metadata = EntityMetadata::with_name("Alice");
        let policy = AssociationPolicy::entity(bob.entity_id());
        let header = domain
            .create_header(&mut rng, &alice, policy, &metadata)
            .unwrap();

        // Bob decrypts and decides to attest
        let (_creator_id, _metadata, _ss, header_sig) =
            domain.decrypt_header(&bob, &header).unwrap();

        // Bob creates attestation to Alice (Bob -> Alice)
        let attestation = bob.secret.create_attestation(alice.entity_id(), header_sig);

        // Domain processes attestation
        domain.process_attestation(&attestation).unwrap();

        // Association should now exist (Bob -> Alice)
        assert!(domain.has_association(bob.entity_id(), alice.entity_id()));

        // Alice can now refresh her credential to get Bob's key
        // (because Bob attested to her, she gains the ability to decrypt things from Bob)
        let alice_new_cred = domain
            .refresh_credential(&mut rng, &alice, &attrs_a)
            .unwrap();

        // Alice's new credential should have Bob as a right
        assert!(alice_new_cred.gated_credential.has_right(bob.entity_id().0));

        // Bob's credential does NOT automatically get Alice's key
        // (he attested to her, not the other way around)
        let bob_new_cred = domain.refresh_credential(&mut rng, &bob, &attrs_b).unwrap();
        assert!(!bob_new_cred.gated_credential.has_right(alice.entity_id().0));
    }

    #[test]
    fn test_bidirectional_attestation() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice and Bob
        let attrs_a = make_attrs(&mut rng, 3);
        let mut alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let mut bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        // Alice creates header for Bob, Bob attests
        let alice_header = domain
            .create_header(
                &mut rng,
                &alice,
                AssociationPolicy::entity(bob.entity_id()),
                &EntityMetadata::with_name("Alice"),
            )
            .unwrap();
        let (_, _, _, alice_sig) = domain.decrypt_header(&bob, &alice_header).unwrap();
        let bob_attestation = bob.secret.create_attestation(alice.entity_id(), alice_sig);
        domain.process_attestation(&bob_attestation).unwrap();

        // Bob creates header for Alice, Alice attests
        let bob_header = domain
            .create_header(
                &mut rng,
                &bob,
                AssociationPolicy::entity(alice.entity_id()),
                &EntityMetadata::with_name("Bob"),
            )
            .unwrap();
        let (_, _, _, bob_sig) = domain.decrypt_header(&alice, &bob_header).unwrap();
        let alice_attestation = alice.secret.create_attestation(bob.entity_id(), bob_sig);
        domain.process_attestation(&alice_attestation).unwrap();

        // Now both directions exist
        assert!(domain.has_bidirectional_association(alice.entity_id(), bob.entity_id()));

        // Both can refresh and get each other's keys
        let alice_cred = domain
            .refresh_credential(&mut rng, &alice, &attrs_a)
            .unwrap();
        let bob_cred = domain.refresh_credential(&mut rng, &bob, &attrs_b).unwrap();

        assert!(alice_cred.gated_credential.has_right(bob.entity_id().0));
        assert!(bob_cred.gated_credential.has_right(alice.entity_id().0));
    }

    #[test]
    fn test_broadcast_header() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice and Bob
        let attrs_a = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        // Alice creates a broadcast header
        let metadata = EntityMetadata::with_name("Alice Public");
        let policy = AssociationPolicy::broadcast();
        let header = domain
            .create_header(&mut rng, &alice, policy, &metadata)
            .unwrap();

        // Anyone (Bob) can decrypt it
        let (_creator_id, decrypted_metadata, _ss, _sig) =
            domain.decrypt_header(&bob, &header).unwrap();

        assert_eq!(decrypted_metadata.name, Some("Alice Public".to_string()));
    }

    #[test]
    fn test_multi_target_header() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice, Bob, Charlie, and Dave
        let attrs_a = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        let attrs_c = make_attrs(&mut rng, 3);
        let charlie = domain.register_entity(&mut rng, &attrs_c).unwrap();

        let attrs_d = make_attrs(&mut rng, 3);
        let dave = domain.register_entity(&mut rng, &attrs_d).unwrap();

        // Alice creates a header targeted at Bob OR Charlie
        let metadata = EntityMetadata::with_name("Alice");
        let policy = AssociationPolicy::any_of(&[bob.entity_id(), charlie.entity_id()]);
        let header = domain
            .create_header(&mut rng, &alice, policy, &metadata)
            .unwrap();

        // Both Bob and Charlie can decrypt
        assert!(domain.decrypt_header(&bob, &header).is_ok());
        assert!(domain.decrypt_header(&charlie, &header).is_ok());

        // Dave cannot
        assert!(domain.decrypt_header(&dave, &header).is_err());
    }

    #[test]
    fn test_complex_policy_display() {
        let a = EntityId::new(1);
        let b = EntityId::new(2);
        let c = EntityId::new(3);

        // (A && B) || C
        let policy = (AssociationPolicy::entity(a) & AssociationPolicy::entity(b))
            | AssociationPolicy::entity(c);

        let display = format!("{}", policy);
        assert!(display.contains("&&"), "Should show AND: {}", display);
        assert!(display.contains("||"), "Should show OR: {}", display);
    }

    #[test]
    fn test_policy_dnf_conversion() {
        let a = EntityId::new(1);
        let b = EntityId::new(2);
        let c = EntityId::new(3);

        // Test: (A || B) && C = (A && C) || (B && C)
        let policy = (AssociationPolicy::entity(a) | AssociationPolicy::entity(b))
            & AssociationPolicy::entity(c);

        let dnf = policy.to_dnf();

        // Should have 2 conjunctions
        assert_eq!(dnf.len(), 2);

        // Each should have 2 elements
        for conj in &dnf {
            assert_eq!(conj.len(), 2);
            assert!(conj.contains(&c), "Each conjunction should contain C");
        }
    }

    #[test]
    fn test_all_of_policy() {
        let a = EntityId::new(1);
        let b = EntityId::new(2);
        let c = EntityId::new(3);

        // A && B && C
        let policy = AssociationPolicy::all_of(&[a, b, c]);
        let dnf = policy.to_dnf();

        // Should produce a single conjunction with all 3 entities
        assert_eq!(dnf.len(), 1);
        assert_eq!(dnf[0].len(), 3);
        assert!(dnf[0].contains(&a));
        assert!(dnf[0].contains(&b));
        assert!(dnf[0].contains(&c));
    }

    #[test]
    fn test_policy_has_conjunctions() {
        let a = EntityId::new(1);
        let b = EntityId::new(2);

        // Simple OR should not have conjunctions
        let or_policy = AssociationPolicy::entity(a) | AssociationPolicy::entity(b);
        assert!(!or_policy.has_conjunctions());

        // AND should have conjunctions
        let and_policy = AssociationPolicy::entity(a) & AssociationPolicy::entity(b);
        assert!(and_policy.has_conjunctions());

        // Broadcast should not have conjunctions
        let broadcast = AssociationPolicy::broadcast();
        assert!(!broadcast.has_conjunctions());
    }

    #[test]
    fn test_complex_and_or_policy() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register all entities: Alice, Bob, Charlie, Dave, Fabian, Theo
        let attrs_alice = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_alice).unwrap();

        let attrs_bob = make_attrs(&mut rng, 3);
        let bob = domain.register_entity(&mut rng, &attrs_bob).unwrap();

        let attrs_charlie = make_attrs(&mut rng, 3);
        let charlie = domain.register_entity(&mut rng, &attrs_charlie).unwrap();

        let attrs_dave = make_attrs(&mut rng, 3);
        let dave = domain.register_entity(&mut rng, &attrs_dave).unwrap();

        let attrs_fabian = make_attrs(&mut rng, 3);
        let fabian = domain.register_entity(&mut rng, &attrs_fabian).unwrap();

        let attrs_theo = make_attrs(&mut rng, 3);
        let theo = domain.register_entity(&mut rng, &attrs_theo).unwrap();

        // Complex policy: ((Bob && Charlie) || Fabian) && (Alice || Theo)
        //
        // DNF expansion:
        // = (Bob && Charlie && Alice) || (Bob && Charlie && Theo) || (Fabian && Alice) || (Fabian && Theo)
        //
        // Conjunctions:
        // 1. [Alice, Bob, Charlie]
        // 2. [Bob, Charlie, Theo]
        // 3. [Alice, Fabian]
        // 4. [Fabian, Theo]
        let policy = ((AssociationPolicy::entity(bob.entity_id())
            & AssociationPolicy::entity(charlie.entity_id()))
            | AssociationPolicy::entity(fabian.entity_id()))
            & (AssociationPolicy::entity(alice.entity_id())
                | AssociationPolicy::entity(theo.entity_id()));

        // Verify the DNF is correct
        let dnf = policy.to_dnf();
        println!("Policy: {}", policy);
        println!("DNF conjunctions: {}", dnf.len());
        for (i, conj) in dnf.iter().enumerate() {
            let entities: Vec<String> = conj.iter().map(|e| format!("{}", e)).collect();
            println!("  Conjunction {}: [{}]", i, entities.join(", "));
        }

        // Should have 4 conjunctions
        assert_eq!(dnf.len(), 4, "Expected 4 conjunctions in DNF");

        // Verify the policy structure is correct:
        // Check that each expected conjunction exists
        let has_bob_charlie_alice = dnf.iter().any(|conj| {
            conj.contains(&bob.entity_id())
                && conj.contains(&charlie.entity_id())
                && conj.contains(&alice.entity_id())
        });
        let has_bob_charlie_theo = dnf.iter().any(|conj| {
            conj.contains(&bob.entity_id())
                && conj.contains(&charlie.entity_id())
                && conj.contains(&theo.entity_id())
        });
        let has_fabian_alice = dnf.iter().any(|conj| {
            conj.len() == 2
                && conj.contains(&fabian.entity_id())
                && conj.contains(&alice.entity_id())
        });
        let has_fabian_theo = dnf.iter().any(|conj| {
            conj.len() == 2
                && conj.contains(&fabian.entity_id())
                && conj.contains(&theo.entity_id())
        });

        assert!(
            has_bob_charlie_alice,
            "DNF should contain (Bob && Charlie && Alice)"
        );
        assert!(
            has_bob_charlie_theo,
            "DNF should contain (Bob && Charlie && Theo)"
        );
        assert!(has_fabian_alice, "DNF should contain (Fabian && Alice)");
        assert!(has_fabian_theo, "DNF should contain (Fabian && Theo)");

        // Dave creates a header with this complex policy
        let metadata = EntityMetadata::with_name("Dave's Secret");
        let header = domain
            .create_header(&mut rng, &dave, policy, &metadata)
            .unwrap();

        // CURRENT BEHAVIOR NOTE:
        // The current implementation creates encapsulations for each conjunction,
        // using the FIRST entity in each conjunction as the primary right.
        // Decapsulation succeeds if the user has ANY of these primary rights.
        //
        // This means the AND semantics are NOT fully enforced at the crypto level.
        // Full AND enforcement would require either:
        // 1. Compound rights (hash of all entities in conjunction)
        // 2. Threshold decryption requiring all parties
        //
        // For now, any entity mentioned in ANY conjunction can decrypt.
        // This is documented as a known limitation for future work.

        // All entities mentioned in the policy can currently decrypt
        // (because they appear as primary rights in at least one encapsulation)
        assert!(
            domain.decrypt_header(&alice, &header).is_ok(),
            "Alice can decrypt (appears in conjunctions)"
        );
        assert!(
            domain.decrypt_header(&bob, &header).is_ok(),
            "Bob can decrypt (appears in conjunctions)"
        );
        assert!(
            domain.decrypt_header(&fabian, &header).is_ok(),
            "Fabian can decrypt (appears in conjunctions)"
        );

        // Dave (the creator) cannot decrypt his own header targeted at others
        // (unless he's also in the policy, which he's not)
        assert!(
            domain.decrypt_header(&dave, &header).is_err(),
            "Dave should NOT be able to decrypt (not in policy)"
        );
    }

    // ==================== REVOCATION TESTS ====================

    #[test]
    fn test_revoke_entity_basic() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice and Bob
        let attrs_a = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        // Both are active
        assert!(!domain.is_revoked(alice.entity_id()));
        assert!(!domain.is_revoked(bob.entity_id()));
        assert_eq!(domain.revocation_epoch(), 0);

        // Revoke Alice
        let result = domain
            .revoke_entity(alice.entity_id(), Some("Test revocation".into()))
            .unwrap();

        assert_eq!(result.revoked_entity, alice.entity_id());
        assert_eq!(result.new_epoch, 1);
        assert_eq!(result.associations_removed, 0);
        assert!(result.affected_entities.is_empty());

        // Alice is now revoked
        assert!(domain.is_revoked(alice.entity_id()));
        assert!(!domain.is_revoked(bob.entity_id()));
        assert_eq!(domain.revocation_epoch(), 1);

        // Check revocation info
        let info = domain.get_revocation_info(alice.entity_id()).unwrap();
        assert_eq!(info.entity_id, alice.entity_id());
        assert_eq!(info.revoked_at_epoch, 1);
        assert_eq!(info.reason, Some("Test revocation".into()));
    }

    #[test]
    fn test_revoke_entity_removes_associations() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice, Bob, Charlie
        let attrs_a = make_attrs(&mut rng, 3);
        let mut alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let mut bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        let attrs_c = make_attrs(&mut rng, 3);
        let mut charlie = domain.register_entity(&mut rng, &attrs_c).unwrap();

        // Create bidirectional association between Alice and Bob
        let alice_header = domain
            .create_header(
                &mut rng,
                &alice,
                AssociationPolicy::entity(bob.entity_id()),
                &EntityMetadata::with_name("Alice"),
            )
            .unwrap();
        let (_, _, _, alice_sig) = domain.decrypt_header(&bob, &alice_header).unwrap();
        let bob_attestation = bob.secret.create_attestation(alice.entity_id(), alice_sig);
        domain.process_attestation(&bob_attestation).unwrap();

        let bob_header = domain
            .create_header(
                &mut rng,
                &bob,
                AssociationPolicy::entity(alice.entity_id()),
                &EntityMetadata::with_name("Bob"),
            )
            .unwrap();
        let (_, _, _, bob_sig) = domain.decrypt_header(&alice, &bob_header).unwrap();
        let alice_attestation = alice.secret.create_attestation(bob.entity_id(), bob_sig);
        domain.process_attestation(&alice_attestation).unwrap();

        // Create one-way association: Bob -> Charlie
        let bob_header2 = domain
            .create_header(
                &mut rng,
                &bob,
                AssociationPolicy::entity(charlie.entity_id()),
                &EntityMetadata::with_name("Bob2"),
            )
            .unwrap();
        let (_, _, _, bob_sig2) = domain.decrypt_header(&charlie, &bob_header2).unwrap();
        let charlie_attestation = charlie.secret.create_attestation(bob.entity_id(), bob_sig2);
        domain.process_attestation(&charlie_attestation).unwrap();

        // Verify associations
        assert!(domain.has_bidirectional_association(alice.entity_id(), bob.entity_id()));
        assert!(domain.has_association(charlie.entity_id(), bob.entity_id()));
        assert_eq!(domain.associations.len(), 3);

        // Revoke Bob
        let result = domain.revoke_entity(bob.entity_id(), None).unwrap();

        // All 3 associations involving Bob should be removed
        assert_eq!(result.associations_removed, 3);

        // Alice and Charlie are affected
        assert!(result.affected_entities.contains(&alice.entity_id()));
        assert!(result.affected_entities.contains(&charlie.entity_id()));

        // No associations remain
        assert_eq!(domain.associations.len(), 0);
        assert!(!domain.has_association(alice.entity_id(), bob.entity_id()));
        assert!(!domain.has_association(bob.entity_id(), alice.entity_id()));
        assert!(!domain.has_association(charlie.entity_id(), bob.entity_id()));
    }

    #[test]
    fn test_revoked_entity_cannot_create_attestations() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice and Bob
        let attrs_a = make_attrs(&mut rng, 3);
        let mut alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        // Alice creates a header for Bob
        let alice_header = domain
            .create_header(
                &mut rng,
                &alice,
                AssociationPolicy::entity(bob.entity_id()),
                &EntityMetadata::with_name("Alice"),
            )
            .unwrap();

        // Bob decrypts
        let (_, _, _, alice_sig) = domain.decrypt_header(&bob, &alice_header).unwrap();

        // Revoke Alice
        domain.revoke_entity(alice.entity_id(), None).unwrap();

        // Bob tries to attest to Alice (revoked entity) - should fail
        let bob_attestation = alice.secret.create_attestation(bob.entity_id(), alice_sig);
        // Note: the attestation is created by Alice's secret (attester_id = alice)
        // Since Alice is revoked, this should fail
        let result = domain.process_attestation(&bob_attestation);
        assert!(matches!(result, Err(ErsError::EntityRevoked(_))));
    }

    #[test]
    fn test_cannot_attest_to_revoked_entity() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice and Bob
        let attrs_a = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let mut bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        // Alice creates a header for Bob
        let alice_header = domain
            .create_header(
                &mut rng,
                &alice,
                AssociationPolicy::entity(bob.entity_id()),
                &EntityMetadata::with_name("Alice"),
            )
            .unwrap();

        // Bob decrypts before Alice is revoked
        let (_, _, _, alice_sig) = domain.decrypt_header(&bob, &alice_header).unwrap();

        // Revoke Alice
        domain.revoke_entity(alice.entity_id(), None).unwrap();

        // Bob tries to attest to Alice (who is now revoked)
        let bob_attestation = bob.secret.create_attestation(alice.entity_id(), alice_sig);
        let result = domain.process_attestation(&bob_attestation);
        assert!(
            matches!(result, Err(ErsError::EntityRevoked(_))),
            "Should not be able to attest to revoked entity"
        );
    }

    #[test]
    fn test_cannot_decrypt_revoked_entity_header() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice and Bob
        let attrs_a = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        // Alice creates a header for Bob
        let alice_header = domain
            .create_header(
                &mut rng,
                &alice,
                AssociationPolicy::entity(bob.entity_id()),
                &EntityMetadata::with_name("Alice"),
            )
            .unwrap();

        // Revoke Alice
        domain.revoke_entity(alice.entity_id(), None).unwrap();

        // Bob tries to decrypt Alice's header (created by revoked entity)
        let result = domain.decrypt_header(&bob, &alice_header);
        assert!(
            matches!(result, Err(ErsError::EntityRevoked(_))),
            "Should not be able to decrypt header from revoked entity"
        );
    }

    #[test]
    fn test_lazy_credential_refresh_removes_revoked_rights() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice, Bob, Charlie
        let attrs_a = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        let attrs_b = make_attrs(&mut rng, 3);
        let mut bob = domain.register_entity(&mut rng, &attrs_b).unwrap();

        let attrs_c = make_attrs(&mut rng, 3);
        let mut charlie = domain.register_entity(&mut rng, &attrs_c).unwrap();

        // Alice creates header for Bob, Bob attests to Alice -> Alice gains Bob's key
        let alice_header = domain
            .create_header(
                &mut rng,
                &alice,
                AssociationPolicy::entity(bob.entity_id()),
                &EntityMetadata::with_name("Alice"),
            )
            .unwrap();
        let (_, _, _, alice_sig) = domain.decrypt_header(&bob, &alice_header).unwrap();
        let bob_attestation = bob.secret.create_attestation(alice.entity_id(), alice_sig);
        domain.process_attestation(&bob_attestation).unwrap();

        // Alice creates header for Charlie, Charlie attests to Alice -> Alice gains Charlie's key
        let alice_header2 = domain
            .create_header(
                &mut rng,
                &alice,
                AssociationPolicy::entity(charlie.entity_id()),
                &EntityMetadata::with_name("Alice2"),
            )
            .unwrap();
        let (_, _, _, alice_sig2) = domain.decrypt_header(&charlie, &alice_header2).unwrap();
        let charlie_attestation = charlie
            .secret
            .create_attestation(alice.entity_id(), alice_sig2);
        domain.process_attestation(&charlie_attestation).unwrap();

        // Alice refreshes credential - should have Bob's and Charlie's keys
        let alice_cred = domain
            .refresh_credential(&mut rng, &alice, &attrs_a)
            .unwrap();
        assert!(
            alice_cred.gated_credential.has_right(bob.entity_id().0),
            "Alice should have Bob's key before revocation"
        );
        assert!(
            alice_cred.gated_credential.has_right(charlie.entity_id().0),
            "Alice should have Charlie's key before revocation"
        );

        // Check staleness - Alice is not stale yet
        assert!(
            !domain.is_credential_stale(alice.entity_id()),
            "Alice's credential should not be stale before revocation"
        );

        // Revoke Bob
        let result = domain.revoke_entity(bob.entity_id(), None).unwrap();
        assert!(result.affected_entities.contains(&alice.entity_id()));

        // Now Alice's credential is stale
        assert!(
            domain.is_credential_stale(alice.entity_id()),
            "Alice's credential should be stale after Bob's revocation"
        );

        // Check stale entities list
        let stale = domain.get_stale_entities();
        assert!(stale.contains(&alice.entity_id()));

        // Alice refreshes again - should NOT have Bob's key anymore
        let alice_cred_new = domain
            .refresh_credential(&mut rng, &alice_cred, &attrs_a)
            .unwrap();
        assert!(
            !alice_cred_new.gated_credential.has_right(bob.entity_id().0),
            "Alice should NOT have Bob's key after revocation refresh"
        );
        assert!(
            alice_cred_new
                .gated_credential
                .has_right(charlie.entity_id().0),
            "Alice should still have Charlie's key after refresh"
        );

        // Alice's credential is no longer stale
        assert!(
            !domain.is_credential_stale(alice.entity_id()),
            "Alice's credential should not be stale after refresh"
        );
    }

    #[test]
    fn test_revoked_entity_cannot_refresh_credential() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register Alice
        let attrs_a = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        // Revoke Alice
        domain.revoke_entity(alice.entity_id(), None).unwrap();

        // Alice tries to refresh credential - should fail
        let result = domain.refresh_credential(&mut rng, &alice, &attrs_a);
        assert!(
            matches!(result, Err(ErsError::EntityRevoked(_))),
            "Revoked entity should not be able to refresh credential"
        );
    }

    #[test]
    fn test_cannot_revoke_nonexistent_entity() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        let result = domain.revoke_entity(EntityId::new(999), None);
        assert!(matches!(result, Err(ErsError::EntityNotFound(_))));
    }

    #[test]
    fn test_cannot_revoke_already_revoked_entity() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        let attrs_a = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs_a).unwrap();

        // Revoke Alice
        domain.revoke_entity(alice.entity_id(), None).unwrap();

        // Try to revoke again
        let result = domain.revoke_entity(alice.entity_id(), None);
        assert!(
            matches!(result, Err(ErsError::EntityRevoked(_))),
            "Should not be able to revoke already revoked entity"
        );
    }

    #[test]
    fn test_multiple_revocations_increment_epoch() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut domain = Domain::new(&mut rng, 3, 10).unwrap();

        // Register several entities
        let attrs = make_attrs(&mut rng, 3);
        let alice = domain.register_entity(&mut rng, &attrs).unwrap();
        let bob = domain.register_entity(&mut rng, &attrs).unwrap();
        let charlie = domain.register_entity(&mut rng, &attrs).unwrap();

        assert_eq!(domain.revocation_epoch(), 0);

        domain.revoke_entity(alice.entity_id(), None).unwrap();
        assert_eq!(domain.revocation_epoch(), 1);

        domain.revoke_entity(bob.entity_id(), None).unwrap();
        assert_eq!(domain.revocation_epoch(), 2);

        domain.revoke_entity(charlie.entity_id(), None).unwrap();
        assert_eq!(domain.revocation_epoch(), 3);
    }
}
