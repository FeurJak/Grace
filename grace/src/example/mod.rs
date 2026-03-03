//! Example: Complete Grace Flow with Ephemeral Storage
//!
//! This example demonstrates the full Grace workflow using the high-level
//! `DomainHandle` and `EntityBuilder` APIs with ephemeral (in-memory) storage.
//!
//! # Flow Overview
//!
//! 1. **Domain Setup**: Create a domain with the `DomainBuilder`
//! 2. **Entity Registration**: Register entities (Alice, Bob, Charlie) with credentials
//! 3. **Header Creation**: Entities create headers to advertise themselves
//! 4. **Association Flow**: Entities decrypt headers and create attestations
//! 5. **Credential Refresh**: Entities refresh credentials to gain new rights
//! 6. **Revocation**: Revoke an entity and observe the effects
//!
//! # Running the Example
//!
//! ```ignore
//! use grace::example::run_complete_flow;
//!
//! fn main() {
//!     run_complete_flow().expect("example failed");
//! }
//! ```

use std::sync::Arc;

use rand::SeedableRng;
use rand_core::{CryptoRng, RngCore};

use crate::domain::DomainBuilder;
use crate::entity::EntityBuilder;
use crate::kms::{InsecureMemoryKms, Kms};
use crate::store::MemoryStore;
use grace_common::{Scalar, ScalarExt};
use grace_primitives::{AssociationPolicy, EntityMetadata};

/// Result type for the example.
pub type ExampleResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Generate random attributes for an entity.
fn random_attrs<R: RngCore + CryptoRng>(rng: &mut R, count: usize) -> Vec<Scalar> {
    (0..count).map(|_| Scalar::rand(rng)).collect()
}

/// Run the complete Grace flow example.
///
/// This demonstrates:
/// - Domain creation with DomainBuilder
/// - Entity registration with EntityBuilder
/// - Header creation and decryption
/// - Attestation and association flow
/// - Credential refresh
/// - Entity revocation
pub fn run_complete_flow() -> ExampleResult<()> {
    println!("=== Grace Complete Flow Example ===\n");

    let mut rng = rand::rngs::StdRng::seed_from_u64(42);

    // =========================================================================
    // Step 1: Create Domain with Ephemeral Storage
    // =========================================================================
    println!("Step 1: Creating Domain with Ephemeral Storage");
    println!("------------------------------------------------");

    let store = Arc::new(MemoryStore::new());
    let kms = InsecureMemoryKms::new(&mut rng);
    let (master_key, _) = kms.generate_master_key()?;

    let domain = DomainBuilder::new()
        .with_store(store.clone())
        .with_master_key(master_key)
        .with_id("example-domain")
        .with_num_attrs(2) // 2 attributes per credential
        .with_capacity(10) // Pre-allocate for 10 entities
        .create(&mut rng)?;

    println!("  Domain created with ID: {:?}", domain.id());
    println!("  Has storage: {}", domain.has_storage());
    println!("  Initial entities: {}\n", domain.num_entities()?);

    // =========================================================================
    // Step 2: Register Entities (Alice, Bob, Charlie)
    // =========================================================================
    println!("Step 2: Registering Entities");
    println!("-----------------------------");

    // Register Alice
    let alice_attrs = random_attrs(&mut rng, 2);
    let mut alice = EntityBuilder::new()
        .with_domain(domain.clone())
        .with_attributes(&alice_attrs)
        .register(&mut rng)?;

    println!("  Alice registered: ID={}", alice.id());
    println!("    Has storage: {}", alice.has_storage());
    println!("    Has domain ref: {}", alice.has_domain());

    // Register Bob
    let bob_attrs = random_attrs(&mut rng, 2);
    let mut bob = EntityBuilder::new()
        .with_domain(domain.clone())
        .with_attributes(&bob_attrs)
        .register(&mut rng)?;

    println!("  Bob registered: ID={}", bob.id());

    // Register Charlie
    let charlie_attrs = random_attrs(&mut rng, 2);
    let charlie = EntityBuilder::new()
        .with_domain(domain.clone())
        .with_attributes(&charlie_attrs)
        .register(&mut rng)?;

    println!("  Charlie registered: ID={}", charlie.id());
    println!("  Total entities in domain: {}\n", domain.num_entities()?);

    // =========================================================================
    // Step 3: Alice Creates a Header for Bob
    // =========================================================================
    println!("Step 3: Alice Creates a Header for Bob");
    println!("---------------------------------------");

    let alice_metadata = EntityMetadata::with_name("Alice")
        .with_attribute("role", "developer")
        .with_attribute("department", "engineering");

    // Alice creates a header that only Bob can decrypt
    let alice_header = domain.create_header(
        &mut rng,
        alice.credential(),
        AssociationPolicy::entity(bob.id()),
        &alice_metadata,
    )?;

    println!("  Alice created header targeted at Bob");
    println!("  Policy: {}", alice_header.policy);

    // =========================================================================
    // Step 4: Bob Decrypts Alice's Header
    // =========================================================================
    println!("\nStep 4: Bob Decrypts Alice's Header");
    println!("------------------------------------");

    let (sender_id, metadata, _shared_secret, signature) =
        domain.decrypt_header(bob.credential(), &alice_header)?;

    println!("  Bob successfully decrypted the header!");
    println!("  Sender: {}", sender_id);
    println!("  Sender name: {:?}", metadata.name);
    println!("  Attributes: {:?}", metadata.attributes);

    // Charlie should NOT be able to decrypt
    let charlie_result = domain.decrypt_header(charlie.credential(), &alice_header);
    println!(
        "  Charlie can decrypt: {} (expected: false)",
        charlie_result.is_ok()
    );

    // =========================================================================
    // Step 5: Bob Attests to Alice (Creates Association)
    // =========================================================================
    println!("\nStep 5: Bob Attests to Alice");
    println!("-----------------------------");

    // Bob creates an attestation for Alice using the signature from the header
    let bob_attestation = bob.create_attestation(alice.id(), signature);

    println!(
        "  Bob created attestation for Alice (nonce: {})",
        bob_attestation.nonce
    );

    // Domain processes the attestation
    domain.process_attestation(&bob_attestation)?;

    println!("  Domain processed attestation");
    println!(
        "  Association exists (Bob -> Alice): {}",
        domain.has_association(bob.id(), alice.id())?
    );

    // =========================================================================
    // Step 6: Alice Refreshes Credential to Gain Bob's Key
    // =========================================================================
    println!("\nStep 6: Alice Refreshes Credential");
    println!("-----------------------------------");

    // Before refresh, check Alice's rights
    println!(
        "  Before refresh - Alice has Bob's right: {}",
        alice.credential().gated_credential.has_right(bob.id().0)
    );

    // Refresh Alice's credential
    let new_alice_cred = domain.refresh_credential(&mut rng, alice.credential(), &alice_attrs)?;

    // Update Alice's credential (in a real app, you'd update the Entity)
    println!(
        "  After refresh - Alice has Bob's right: {}",
        new_alice_cred.gated_credential.has_right(bob.id().0)
    );

    // =========================================================================
    // Step 7: Create Bidirectional Association
    // =========================================================================
    println!("\nStep 7: Create Bidirectional Association (Alice <-> Bob)");
    println!("----------------------------------------------------------");

    // Bob creates a header for Alice
    let bob_metadata = EntityMetadata::with_name("Bob").with_attribute("role", "designer");

    let bob_header = domain.create_header(
        &mut rng,
        bob.credential(),
        AssociationPolicy::entity(alice.id()),
        &bob_metadata,
    )?;

    // Alice decrypts and attests
    let (_, _, _, bob_sig) = domain.decrypt_header(alice.credential(), &bob_header)?;
    let alice_attestation = alice.create_attestation(bob.id(), bob_sig);
    domain.process_attestation(&alice_attestation)?;

    println!(
        "  Bidirectional association: {}",
        domain.has_association(alice.id(), bob.id())?
            && domain.has_association(bob.id(), alice.id())?
    );

    // Both refresh to get each other's keys
    let alice_cred = domain.refresh_credential(&mut rng, alice.credential(), &alice_attrs)?;
    let bob_cred = domain.refresh_credential(&mut rng, bob.credential(), &bob_attrs)?;

    println!(
        "  Alice has Bob's key: {}",
        alice_cred.gated_credential.has_right(bob.id().0)
    );
    println!(
        "  Bob has Alice's key: {}",
        bob_cred.gated_credential.has_right(alice.id().0)
    );

    // =========================================================================
    // Step 8: Broadcast Header (Anyone Can Decrypt)
    // =========================================================================
    println!("\nStep 8: Broadcast Header");
    println!("-------------------------");

    let broadcast_metadata = EntityMetadata::with_name("Public Announcement");
    let broadcast_header = domain.create_header(
        &mut rng,
        alice.credential(),
        AssociationPolicy::broadcast(),
        &broadcast_metadata,
    )?;

    println!("  Alice created broadcast header");
    println!(
        "  Bob can decrypt: {}",
        domain
            .decrypt_header(bob.credential(), &broadcast_header)
            .is_ok()
    );
    println!(
        "  Charlie can decrypt: {}",
        domain
            .decrypt_header(charlie.credential(), &broadcast_header)
            .is_ok()
    );

    // =========================================================================
    // Step 9: Multi-Target Header (OR Policy)
    // =========================================================================
    println!("\nStep 9: Multi-Target Header (Bob OR Charlie)");
    println!("---------------------------------------------");

    let multi_header = domain.create_header(
        &mut rng,
        alice.credential(),
        AssociationPolicy::any_of(&[bob.id(), charlie.id()]),
        &EntityMetadata::with_name("Team Message"),
    )?;

    println!("  Alice created header for Bob OR Charlie");
    println!(
        "  Bob can decrypt: {}",
        domain
            .decrypt_header(bob.credential(), &multi_header)
            .is_ok()
    );
    println!(
        "  Charlie can decrypt: {}",
        domain
            .decrypt_header(charlie.credential(), &multi_header)
            .is_ok()
    );

    // =========================================================================
    // Step 10: Revocation
    // =========================================================================
    println!("\nStep 10: Entity Revocation");
    println!("--------------------------");

    println!("  Current revocation epoch: {}", domain.revocation_epoch()?);
    println!("  Bob is revoked: {}", domain.is_revoked(bob.id())?);

    // Revoke Bob
    let revocation_result =
        domain.revoke_entity(bob.id(), Some("Example revocation".to_string()))?;

    println!("  Revoked Bob!");
    println!("  New revocation epoch: {}", revocation_result.new_epoch);
    println!(
        "  Associations removed: {}",
        revocation_result.associations_removed
    );
    println!(
        "  Affected entities: {:?}",
        revocation_result
            .affected_entities
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
    );

    // Verify Bob is revoked
    println!("  Bob is now revoked: {}", domain.is_revoked(bob.id())?);

    // =========================================================================
    // Step 11: Effects of Revocation
    // =========================================================================
    println!("\nStep 11: Effects of Revocation");
    println!("-------------------------------");

    // Bob can no longer attest
    let charlie_header = domain.create_header(
        &mut rng,
        charlie.credential(),
        AssociationPolicy::entity(bob.id()),
        &EntityMetadata::with_name("Charlie"),
    )?;

    // Bob can still technically decrypt (old credential), but...
    let decrypt_result = domain.decrypt_header(bob.credential(), &charlie_header);
    // The decryption might succeed but Bob can't create valid attestations
    println!(
        "  Bob can decrypt Charlie's header: {}",
        decrypt_result.is_ok()
    );

    // Bob cannot create attestations that will be accepted
    if let Ok((_, _, _, sig)) = decrypt_result {
        let bob_att = bob.create_attestation(charlie.id(), sig);
        let att_result = domain.process_attestation(&bob_att);
        println!(
            "  Bob's attestation accepted: {} (expected: false)",
            att_result.is_ok()
        );
    }

    // Alice's credential is now stale (was associated with Bob)
    // If we try to decrypt a header from revoked Bob, it fails
    let old_bob_header = domain.create_header(
        &mut rng,
        bob.credential(),
        AssociationPolicy::entity(alice.id()),
        &EntityMetadata::with_name("Bob (revoked)"),
    );

    if let Ok(header) = old_bob_header {
        let result = domain.decrypt_header(alice.credential(), &header);
        println!(
            "  Alice can decrypt revoked Bob's header: {} (expected: false)",
            result.is_ok()
        );
    }

    // =========================================================================
    // Step 12: Load Entity from Storage
    // =========================================================================
    println!("\nStep 12: Load Entity from Storage");
    println!("----------------------------------");

    // Load Alice from storage using the domain handle
    let loaded_alice = EntityBuilder::new()
        .with_domain(domain.clone())
        .load(alice.id().0)?;

    println!("  Loaded Alice from storage");
    println!("  ID matches: {}", loaded_alice.id() == alice.id());
    println!("  Has domain ref: {}", loaded_alice.has_domain());

    // =========================================================================
    // Step 13: List All Entities in Storage
    // =========================================================================
    println!("\nStep 13: List Entities in Storage");
    println!("----------------------------------");

    let entity_ids = EntityBuilder::new()
        .with_domain(domain.clone())
        .list_entities()?;

    println!("  Entities in storage: {:?}", entity_ids);

    // =========================================================================
    // Summary
    // =========================================================================
    println!("\n=== Example Complete ===");
    println!("Demonstrated:");
    println!("  - Domain creation with DomainBuilder");
    println!("  - Entity registration with EntityBuilder");
    println!("  - Header creation (single, multi-target, broadcast)");
    println!("  - Header decryption and verification");
    println!("  - Attestation and association flow");
    println!("  - Credential refresh to gain rights");
    println!("  - Entity revocation and its effects");
    println!("  - Entity persistence and loading");

    Ok(())
}

/// A simpler example showing just the basics.
pub fn run_basic_example() -> ExampleResult<()> {
    println!("=== Grace Basic Example ===\n");

    let mut rng = rand::rngs::StdRng::seed_from_u64(123);

    // Create an ephemeral domain (no persistence)
    let domain = DomainBuilder::new()
        .ephemeral()
        .with_num_attrs(2)
        .create(&mut rng)?;

    println!("Created ephemeral domain (no storage)");

    // Note: For ephemeral domains, we need to use DomainHandle's register_entity
    // since EntityBuilder.register() requires storage for the domain reference

    // Register entities directly through the domain handle
    let attrs = vec![Scalar::rand(&mut rng), Scalar::rand(&mut rng)];
    let alice = domain.register_entity(&mut rng, &attrs)?;

    let attrs = vec![Scalar::rand(&mut rng), Scalar::rand(&mut rng)];
    let mut bob = domain.register_entity(&mut rng, &attrs)?;

    println!(
        "Registered Alice (ID: {}) and Bob (ID: {})",
        alice.id(),
        bob.id()
    );

    // Alice creates a header for Bob
    let header = domain.create_header(
        &mut rng,
        alice.credential(),
        AssociationPolicy::entity(bob.id()),
        &EntityMetadata::with_name("Alice"),
    )?;

    // Bob decrypts
    let (sender, metadata, _, sig) = domain.decrypt_header(bob.credential(), &header)?;
    println!("Bob decrypted header from {} ({:?})", sender, metadata.name);

    // Bob attests to Alice
    let attestation = bob.create_attestation(alice.id(), sig);
    domain.process_attestation(&attestation)?;
    println!("Bob attested to Alice");

    println!(
        "Association (Bob -> Alice): {}",
        domain.has_association(bob.id(), alice.id())?
    );

    println!("\n=== Basic Example Complete ===");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_complete_flow_example() {
        run_complete_flow().expect("complete flow example failed");
    }

    #[test]
    fn test_basic_example() {
        run_basic_example().expect("basic example failed");
    }
}
