// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::super::txt::AnnouncementCandidate;
use super::{
    DiscoveryKey, DiscoveryRecord, DiscoveryRecordError, PairId, ROUTING_NONCE_SIZE,
    ROUTING_REPLAY_WINDOW, RandomUnavailable, RoutingKey, RoutingReplayCache, SessionRouting,
    TransportProfile, X25519_KEY_SIZE, route_session,
};

const FIRST_PRIVATE: u8 = 0x11;
const SECOND_PRIVATE: u8 = 0x22;
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test pairing fixture.
const PAIR_BYTE: u8 = 0x33;
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test nonce fixture.
const NONCE_BYTE: u8 = 0x44;
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test pairing fixture.
const OTHER_PAIR_BYTE: u8 = 0x55;
const EPOCH: u64 = 1_990_560;
const EPOCH_STEP: u64 = 1;
const FAR_EPOCH_STEP: u64 = 2;

fn public(private: u8) -> [u8; X25519_KEY_SIZE] {
    curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped([private; X25519_KEY_SIZE])
        .to_bytes()
}

fn keys(pair: u8) -> (RoutingKey, RoutingKey) {
    let pair_id = PairId::from_array([pair; super::super::PAIR_ID_SIZE]);
    (
        RoutingKey::from_parts(
            pair_id,
            &[FIRST_PRIVATE; X25519_KEY_SIZE],
            &public(SECOND_PRIVATE),
        )
        .expect("key"),
        RoutingKey::from_parts(
            pair_id,
            &[SECOND_PRIVATE; X25519_KEY_SIZE],
            &public(FIRST_PRIVATE),
        )
        .expect("key"),
    )
}

fn fixed_nonce(bytes: &mut [u8]) -> Result<(), RandomUnavailable> {
    bytes.fill(NONCE_BYTE);
    Ok(())
}

#[test]
fn both_endpoints_key_the_same_tag() {
    let (requester, custodian) = keys(PAIR_BYTE);
    let routing = requester
        .route(TransportProfile::Stream, fixed_nonce)
        .expect("route");
    assert_eq!(
        route_session(&[custodian], TransportProfile::Stream, &routing),
        Some(0)
    );
}

#[test]
fn the_tag_is_bound_to_the_profile() {
    let (requester, custodian) = keys(PAIR_BYTE);
    let routing = requester
        .route(TransportProfile::Stream, fixed_nonce)
        .expect("route");
    assert_eq!(
        route_session(&[custodian], TransportProfile::Ble, &routing),
        None
    );
}

#[test]
fn routing_finds_the_right_pairing_among_several() {
    let (requester, custodian) = keys(PAIR_BYTE);
    let (_, other) = keys(OTHER_PAIR_BYTE);
    let routing = requester
        .route(TransportProfile::Ble, fixed_nonce)
        .expect("route");
    assert_eq!(
        route_session(&[other, custodian], TransportProfile::Ble, &routing),
        Some(1)
    );
}

#[test]
fn routing_value_round_trips_and_rejects_other_lengths() {
    let (requester, _) = keys(PAIR_BYTE);
    let routing = requester
        .route(TransportProfile::Stream, fixed_nonce)
        .expect("route");
    let bytes = routing.to_bytes();
    assert_eq!(SessionRouting::from_bytes(&bytes), Some(routing));
    assert_eq!(SessionRouting::from_bytes(&bytes[1..]), None);
}

#[test]
fn a_replayed_nonce_is_refused() {
    let mut cache = RoutingReplayCache::default();
    let nonce = [NONCE_BYTE; ROUTING_NONCE_SIZE];
    assert!(cache.admit(&nonce));
    assert!(!cache.admit(&nonce));
}

#[test]
fn the_replay_window_forgets_its_oldest_nonce() {
    let mut cache = RoutingReplayCache::default();
    // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test replay-window fixture.
    let first = [0_u8; ROUTING_NONCE_SIZE];
    assert!(cache.admit(&first));
    for value in 1..=ROUTING_REPLAY_WINDOW {
        // codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test replay-window counter buffer.
        let mut nonce = [0_u8; ROUTING_NONCE_SIZE];
        nonce[..size_of::<u64>()]
            .copy_from_slice(&u64::try_from(value).expect("small").to_be_bytes());
        assert!(cache.admit(&nonce));
    }
    assert!(cache.admit(&first));
}

#[test]
fn a_session_record_round_trips_and_matches() {
    let pair_id = PairId::from_array([PAIR_BYTE; super::super::PAIR_ID_SIZE]);
    let custodian = DiscoveryKey::from_parts(
        pair_id,
        &[FIRST_PRIVATE; X25519_KEY_SIZE],
        &public(SECOND_PRIVATE),
    )
    .expect("key");
    let requester = DiscoveryKey::from_parts(
        pair_id,
        &[SECOND_PRIVATE; X25519_KEY_SIZE],
        &public(FIRST_PRIVATE),
    )
    .expect("key");
    let record = DiscoveryRecord::assemble(&[AnnouncementCandidate {
        hint: custodian.hint(EPOCH),
        last_used_ms: EPOCH,
    }]);
    let entries: Vec<(String, String)> = record
        .txt_entries()
        .into_iter()
        .map(|(key, value)| (key.to_uppercase(), value))
        .collect();
    let pairs: Vec<(&str, &str)> = entries
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    let parsed = DiscoveryRecord::parse(&pairs).expect("parse");
    assert!(requester.matches_record(&parsed, EPOCH));
    assert_eq!(
        DiscoveryRecord::parse(&[("v", crate::WIRE_VERSION_TEXT), ("mode", "session")]),
        Ok(DiscoveryRecord::default())
    );
    assert_eq!(
        DiscoveryRecord::parse(&[("v", crate::WIRE_VERSION_TEXT), ("mode", "pairing")]),
        Err(DiscoveryRecordError::WrongHeader)
    );
}

#[test]
fn discovery_hints_match_on_both_endpoints_within_one_epoch() {
    let pair_id = PairId::from_array([PAIR_BYTE; super::super::PAIR_ID_SIZE]);
    let custodian = DiscoveryKey::from_parts(
        pair_id,
        &[FIRST_PRIVATE; X25519_KEY_SIZE],
        &public(SECOND_PRIVATE),
    )
    .expect("key");
    let requester = DiscoveryKey::from_parts(
        pair_id,
        &[SECOND_PRIVATE; X25519_KEY_SIZE],
        &public(FIRST_PRIVATE),
    )
    .expect("key");
    let hint = custodian.hint(EPOCH);
    assert!(requester.matches(&hint, EPOCH));
    assert!(requester.matches(&hint, EPOCH + EPOCH_STEP));
    assert!(!requester.matches(&hint, EPOCH + FAR_EPOCH_STEP));
}
