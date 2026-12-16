// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Mutex};

use super::{
    CREATED_AT_MS, CUSTODIAN_BYTE, GRANTS_BYTE, PAIR_BYTE, REQUESTER_BYTE, StoringVault, custodian,
    peer_name, requester,
};
use crate::bindings::{
    ROUTER_PREAUTH_BURST, RappAnnouncementCandidate, RappBindingError, RappPairRecord,
    RappPairVault, RappRoute, RappSessionBridge, RappSessionRouter, rapp_pairing_preamble,
    rapp_session_record, rapp_withdrawn_record,
};
use crate::{
    BLE_PROFILE, EndpointRole, GRANTS_HASH_SIZE, GrantsHash, PAIR_ID_SIZE, PairId, PairRecord,
    ProfileName, RoutingPreamble, STREAM_PROFILE, TransportProfile, WITHDRAWAL_HINT_SIZE,
    WITHDRAWN_RECORD_ENTRIES, X25519_KEY_SIZE, encode_pair_record, noise::x25519_public_key,
};

const OTHER_PAIR_BYTE: u8 = 0x55;
const UNIX_TIME_SECONDS: u64 = 1_791_504_899;
const MILLISECONDS_PER_SECOND: u64 = 1_000;
const REVOKED_AT_MS: u64 = UNIX_TIME_SECONDS * MILLISECONDS_PER_SECOND;

#[test]
fn an_unconfirmed_record_from_the_vault_serves_nothing_and_revokes() {
    let own_private = [REQUESTER_BYTE; X25519_KEY_SIZE];
    let unconfirmed = PairRecord::new(
        PairId::from_array([PAIR_BYTE; PAIR_ID_SIZE]),
        EndpointRole::Requester,
        own_private,
        x25519_public_key(&own_private),
        x25519_public_key(&[CUSTODIAN_BYTE; X25519_KEY_SIZE]),
        GrantsHash::from_array([GRANTS_BYTE; GRANTS_HASH_SIZE]),
        vec![ProfileName::Authentication],
        peer_name(EndpointRole::Requester),
        CREATED_AT_MS,
    )
    .expect("record")
    .awaiting_storage_confirmation();
    let vault = Arc::new(StoringVault {
        bytes: encode_pair_record(&unconfirmed)
            .expect("encode")
            .as_bytes()
            .to_vec(),
        revoked: Mutex::new(false),
    });
    let loaded = RappPairRecord::load_from_vault(
        unconfirmed.pair_id().as_bytes().to_vec(),
        Arc::clone(&vault) as Arc<dyn RappPairVault>,
    )
    .expect("an unconfirmed record loads so that it can be revoked");
    assert!(!loaded.metadata().expect("metadata").storage_confirmed);
    assert!(matches!(
        RappSessionBridge::begin_requester(
            Arc::clone(&loaded),
            Arc::clone(&vault) as Arc<dyn RappPairVault>,
            STREAM_PROFILE.to_owned(),
        ),
        Err(RappBindingError::StorageUnconfirmed)
    ));
    assert!(matches!(
        loaded.discovery_hint(UNIX_TIME_SECONDS),
        Err(RappBindingError::StorageUnconfirmed)
    ));
    assert!(matches!(
        loaded.replace_device_only(Arc::clone(&vault) as Arc<dyn RappPairVault>),
        Err(RappBindingError::StorageUnconfirmed)
    ));
    loaded
        .revoke(Arc::clone(&vault) as Arc<dyn RappPairVault>, REVOKED_AT_MS)
        .expect("an unconfirmed record is revoked");
    assert!(*vault.revoked.lock().expect("lock"));
}

#[test]
fn a_session_preamble_routes_to_its_pairing_once() {
    let router = RappSessionRouter::new();
    let preamble = requester()
        .session_preamble(STREAM_PROFILE.to_owned())
        .expect("preamble");
    let stored = vec![custodian(OTHER_PAIR_BYTE), custodian(PAIR_BYTE)];
    assert_eq!(
        router
            .route(STREAM_PROFILE.to_owned(), preamble.clone(), stored.clone())
            .expect("route"),
        RappRoute::Session { index: 1 }
    );
    assert_eq!(
        router
            .route(STREAM_PROFILE.to_owned(), preamble, stored)
            .expect("route"),
        RappRoute::Refuse
    );
}

#[test]
fn each_dial_carries_a_different_preamble() {
    let first = requester()
        .session_preamble(BLE_PROFILE.to_owned())
        .expect("preamble");
    let second = requester()
        .session_preamble(BLE_PROFILE.to_owned())
        .expect("preamble");
    assert!(first != second);
}

#[test]
fn a_preamble_for_another_profile_or_pairing_is_refused() {
    let router = RappSessionRouter::new();
    let preamble = requester()
        .session_preamble(BLE_PROFILE.to_owned())
        .expect("preamble");
    assert_eq!(
        router
            .route(
                STREAM_PROFILE.to_owned(),
                preamble.clone(),
                vec![custodian(PAIR_BYTE)]
            )
            .expect("route"),
        RappRoute::Refuse
    );
    assert_eq!(
        router
            .route(
                BLE_PROFILE.to_owned(),
                preamble,
                vec![custodian(OTHER_PAIR_BYTE)]
            )
            .expect("route"),
        RappRoute::Refuse
    );
}

#[test]
fn a_pairing_preamble_routes_to_the_offer() {
    let router = RappSessionRouter::new();
    let preamble = rapp_pairing_preamble(STREAM_PROFILE.to_owned()).expect("preamble");
    assert_eq!(
        router
            .route(STREAM_PROFILE.to_owned(), preamble, Vec::new())
            .expect("route"),
        RappRoute::Pairing
    );
}

#[test]
fn discovery_records_match_across_the_pairing() {
    let hint = custodian(PAIR_BYTE)
        .discovery_hint(UNIX_TIME_SECONDS)
        .expect("hint");
    let txt = rapp_session_record(vec![RappAnnouncementCandidate {
        hint,
        last_used_ms: CREATED_AT_MS,
    }])
    .expect("record");
    assert!(
        requester()
            .matches_discovery_record(txt.clone(), UNIX_TIME_SECONDS)
            .expect("match")
    );
    assert!(
        !custodian(OTHER_PAIR_BYTE)
            .matches_discovery_record(txt, UNIX_TIME_SECONDS)
            .expect("match")
    );
}

#[test]
fn a_withdrawn_record_announces_at_most_eight_of_many_pairings() {
    const EVICTED_HINT_BYTE_HEX: &str = "00";
    let candidates = (0..=WITHDRAWN_RECORD_ENTRIES)
        .map(|index| RappAnnouncementCandidate {
            hint: vec![u8::try_from(index).expect("small"); WITHDRAWAL_HINT_SIZE],
            last_used_ms: u64::try_from(index).expect("small"),
        })
        .collect::<Vec<_>>();
    let txt = rapp_withdrawn_record(candidates).expect("record");
    let list = &txt.last().expect("hint list").value;
    assert_eq!(list.split(',').count(), WITHDRAWN_RECORD_ENTRIES);
    assert!(!list.contains(&EVICTED_HINT_BYTE_HEX.repeat(WITHDRAWAL_HINT_SIZE)));
}

#[test]
fn router_rate_limits_preauth_burst_silently() {
    const INVALID_PREAMBLE_LEN: usize = 4;

    let router = RappSessionRouter::new();
    let invalid_preamble = vec![0_u8; INVALID_PREAMBLE_LEN];
    for _ in 0..ROUTER_PREAUTH_BURST {
        assert_eq!(
            router
                .route(
                    STREAM_PROFILE.to_owned(),
                    invalid_preamble.clone(),
                    Vec::new()
                )
                .expect("route succeeds"),
            RappRoute::Refuse
        );
    }
    // Even a valid pairing preamble is refused once the burst is exhausted.
    let pairing_preamble = RoutingPreamble::Pairing
        .encode(TransportProfile::Stream)
        .expect("encodes");
    assert_eq!(
        router
            .route(STREAM_PROFILE.to_owned(), pairing_preamble, Vec::new())
            .expect("rate-limited route refuses silently"),
        RappRoute::Refuse
    );
}
