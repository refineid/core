// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::super::{RandomUnavailable, RoutingKey, X25519_KEY_SIZE};
use super::{
    MAX_ROUTING_PREAMBLE_FRAME, PURPOSE_PAIRING, PURPOSE_SESSION, PreambleError, RoutingPreamble,
    SessionRouting, TransportProfile, WireValue, encode_deterministic_cbor,
};

const PRIVATE_BYTE: u8 = 0x11;
const PEER_BYTE: u8 = 0x22;
// codeql[rust/hard-coded-cryptographic-value]: Deterministic unit-test pairing fixture.
const PAIR_BYTE: u8 = 0x33;
const NONCE_BYTE: u8 = 0x44;

fn routing() -> SessionRouting {
    let peer = curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(
        [PEER_BYTE; X25519_KEY_SIZE],
    )
    .to_bytes();
    RoutingKey::from_parts(
        super::super::PairId::from_array([PAIR_BYTE; super::super::PAIR_ID_SIZE]),
        &[PRIVATE_BYTE; X25519_KEY_SIZE],
        &peer,
    )
    .expect("key")
    .route(
        TransportProfile::Stream,
        |bytes| -> Result<(), RandomUnavailable> {
            bytes.fill(NONCE_BYTE);
            Ok(())
        },
    )
    .expect("route")
}

fn preamble(domain: &str, purpose: &str, routing: Vec<u8>) -> Vec<u8> {
    encode_deterministic_cbor(&WireValue::Array(vec![
        WireValue::Text(domain.to_owned()),
        WireValue::Text(purpose.to_owned()),
        WireValue::Bytes(routing),
    ]))
    .expect("encode")
}

#[test]
fn pairing_preamble_round_trips_on_both_profiles() {
    for profile in [TransportProfile::Ble, TransportProfile::Stream] {
        let encoded = RoutingPreamble::Pairing.encode(profile).expect("encode");
        assert!(encoded.len() <= MAX_ROUTING_PREAMBLE_FRAME);
        assert_eq!(
            RoutingPreamble::decode(profile, &encoded),
            Ok(RoutingPreamble::Pairing)
        );
    }
}

#[test]
fn session_preamble_round_trips_within_the_frame_bound() {
    for profile in [TransportProfile::Ble, TransportProfile::Stream] {
        let encoded = RoutingPreamble::Session(routing())
            .encode(profile)
            .expect("encode");
        assert!(encoded.len() <= MAX_ROUTING_PREAMBLE_FRAME);
        assert_eq!(
            RoutingPreamble::decode(profile, &encoded),
            Ok(RoutingPreamble::Session(routing()))
        );
    }
}

#[test]
fn another_profiles_domain_is_rejected() {
    let encoded = RoutingPreamble::Pairing
        .encode(TransportProfile::Ble)
        .expect("encode");
    assert_eq!(
        RoutingPreamble::decode(TransportProfile::Stream, &encoded),
        Err(PreambleError::Malformed)
    );
}

#[test]
fn pairing_preamble_with_routing_bytes_is_rejected() {
    let encoded = preamble(
        TransportProfile::Stream.preamble_domain(),
        PURPOSE_PAIRING,
        routing().to_bytes().to_vec(),
    );
    assert_eq!(
        RoutingPreamble::decode(TransportProfile::Stream, &encoded),
        Err(PreambleError::Malformed)
    );
}

#[test]
fn session_preamble_with_short_routing_is_rejected() {
    let mut short = routing().to_bytes().to_vec();
    short.pop();
    let encoded = preamble(
        TransportProfile::Stream.preamble_domain(),
        PURPOSE_SESSION,
        short,
    );
    assert_eq!(
        RoutingPreamble::decode(TransportProfile::Stream, &encoded),
        Err(PreambleError::Malformed)
    );
}

#[test]
fn unknown_purpose_is_its_own_rejection() {
    let encoded = preamble(
        TransportProfile::Stream.preamble_domain(),
        "resume",
        Vec::new(),
    );
    assert_eq!(
        RoutingPreamble::decode(TransportProfile::Stream, &encoded),
        Err(PreambleError::UnknownPurpose)
    );
}

#[test]
fn oversized_preamble_is_rejected_before_parsing() {
    let oversized = vec![0_u8; MAX_ROUTING_PREAMBLE_FRAME + 1];
    assert_eq!(
        RoutingPreamble::decode(TransportProfile::Stream, &oversized),
        Err(PreambleError::Oversized)
    );
}
