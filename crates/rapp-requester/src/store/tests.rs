// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{DisplayName, EndpointRole, PairRecord, PairingState, ProfileName};

use super::fixtures::{CREATED_AT_MS, PHONE_PLATFORM, phone_name, record};
use super::{MemoryPairingStore, PairingRecord, PairingStore, RecordError, StoreError};
use crate::ids::PairId;

/// A synthetic pair identifier.
const PAIR_ID: [u8; refineid_rapp::PAIR_ID_SIZE] = *b"synthetic-pair-1";
/// The phone's name after its user renamed it.
const RENAMED_PHONE: &str = "Beta Phone";

#[test]
fn records_are_stored_and_removed_with_their_key() {
    let mut store = MemoryPairingStore::new();
    let pair_id = PairId::from_array(PAIR_ID);
    store.insert(record(pair_id)).expect("test fixture");
    assert_eq!(
        store.get(pair_id).expect("test fixture").state(),
        PairingState::PairedDisconnected
    );
    store.remove(pair_id).expect("test fixture");
    assert!(matches!(store.get(pair_id), Err(StoreError::Unknown)));
    assert_eq!(store.remove(pair_id), Err(StoreError::Unknown));
}

#[test]
fn a_custodians_record_is_refused() {
    let local = refineid_rapp::generate_pair_key_material().expect("test fixture");
    let peer = refineid_rapp::generate_pair_key_material().expect("test fixture");
    let profiles = vec![ProfileName::CardStatus];
    let grants_hash = refineid_rapp::compute_grants_hash(&profiles).expect("test fixture");
    let custodian = local
        .with_private_key(|private| {
            PairRecord::new(
                PairId::from_array(PAIR_ID),
                EndpointRole::Proxy,
                *private,
                *local.public_key(),
                *peer.public_key(),
                grants_hash,
                profiles,
                phone_name(),
                CREATED_AT_MS,
            )
        })
        .expect("test fixture");
    assert_eq!(
        PairingRecord::new(custodian, PHONE_PLATFORM.to_owned()).err(),
        Some(RecordError::NotRequester)
    );
}

#[test]
fn a_new_phone_name_replaces_the_stored_one_and_an_equal_one_writes_nothing() {
    let mut store = MemoryPairingStore::new();
    let pair_id = PairId::from_array(PAIR_ID);
    store.insert(record(pair_id)).expect("test fixture");
    assert_eq!(store.rename_peer(pair_id, &phone_name()), Ok(false));
    let renamed = DisplayName::parse(RENAMED_PHONE.to_owned()).expect("test fixture");
    assert_eq!(store.rename_peer(pair_id, &renamed), Ok(true));
    assert_eq!(
        store
            .get(pair_id)
            .expect("test fixture")
            .peer_display_name(),
        &renamed
    );
    assert_eq!(
        store.get(pair_id).expect("test fixture").peer_platform(),
        PHONE_PLATFORM
    );
}

#[test]
fn a_record_refuses_a_name_that_fails_to_store_and_keeps_the_old_one() {
    let mut entry = record(PairId::from_array(PAIR_ID));
    let renamed = DisplayName::parse(RENAMED_PHONE.to_owned()).expect("test fixture");
    assert!(
        entry
            .rename_peer(&renamed, |_| Err(StoreError::WriteRefused))
            .is_err()
    );
    assert_eq!(entry.peer_display_name(), &phone_name());
}

#[test]
fn pairing_record_debug_names_no_key() {
    /// Synthetic starting octet producing 32 distinct key bytes in Debug checks.
    const KEY_SEED_BASE: usize = 0xA5;
    let mut private_bytes = [0u8; refineid_rapp::X25519_KEY_SIZE];
    let mut hex_chunks = Vec::new();
    for (idx, byte) in private_bytes.iter_mut().enumerate() {
        let value = u8::try_from(idx.wrapping_add(KEY_SEED_BASE)).expect("wraps into u8");
        *byte = value;
        hex_chunks.push(format!("{value:02x}"));
    }
    let local = refineid_rapp::generate_pair_key_material().expect("test fixture");
    let peer = refineid_rapp::generate_pair_key_material().expect("test fixture");
    let profiles = vec![ProfileName::CardStatus];
    let grants_hash = refineid_rapp::compute_grants_hash(&profiles).expect("test fixture");
    let pairing = PairRecord::new(
        PairId::from_array(PAIR_ID),
        EndpointRole::Requester,
        private_bytes,
        *local.public_key(),
        *peer.public_key(),
        grants_hash,
        profiles,
        phone_name(),
        CREATED_AT_MS,
    )
    .expect("test fixture");
    let entry = PairingRecord::new(pairing, PHONE_PLATFORM.to_owned()).expect("test fixture");
    let text = format!("{entry:?}");
    let lower = text.to_ascii_lowercase();
    assert!(text.contains("pair_id"));
    assert!(!lower.contains("private"));
    assert!(!lower.contains(&hex_chunks.concat()));
    assert!(
        !lower.contains(&format!("{private_bytes:?}")),
        "Debug output must not expose private key bytes"
    );
}
