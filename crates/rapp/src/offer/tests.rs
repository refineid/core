// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use super::{
    BootstrapAnswer, MAX_OFFER_SIZE, PAIRING_BUSY_RETRY_AFTER_MAX_MS,
    PAIRING_BUSY_RETRY_AFTER_MIN_MS, PairingBusy, PairingOffer, PairingOfferDeadline,
    PairingOfferError, RETRY_AFTER_FIELD, SCHEME, version_value,
};
use crate::{
    OFFER_ID_SIZE, OfferId, ProfileName, TransportCandidate, TransportProfile, WIRE_VERSION,
    WireValue, encode_deterministic_cbor,
};

const TEST_OFFER_ID_BYTE: u8 = 0x10;
const FORBIDDEN_PAIRING_SECRET_BYTE: u8 = 0x42;
const PAIRING_SECRET_SIZE: usize = 32;
const IN_RANGE_RETRY_AFTER_MS: u64 = 250;
const DEADLINE_START_MS: u64 = 10_000;
const BEFORE_DEADLINE_START_MS: u64 = 9_999;

fn profiles() -> Vec<ProfileName> {
    ProfileName::ALL.to_vec()
}

fn offer(transports: &[TransportProfile]) -> PairingOffer {
    PairingOffer::create(
        OfferId::from_array([TEST_OFFER_ID_BYTE; OFFER_ID_SIZE]),
        profiles(),
        transports,
    )
    .expect("fixture is valid")
}

#[test]
fn bootstrap_bytes_round_trip_over_each_listed_transport() {
    let offer = offer(&[TransportProfile::Stream, TransportProfile::Ble]);
    let bytes = offer.to_cbor().expect("CBOR encodes");
    for profile in [TransportProfile::Ble, TransportProfile::Stream] {
        assert_eq!(
            BootstrapAnswer::from_bootstrap(&bytes, profile).expect("bootstrap decodes"),
            BootstrapAnswer::Offer(offer.clone())
        );
    }
}

#[test]
fn bootstrap_over_an_unlisted_transport_is_refused() {
    let bytes = offer(&[TransportProfile::Ble])
        .to_cbor()
        .expect("CBOR encodes");
    assert_eq!(
        BootstrapAnswer::from_bootstrap(&bytes, TransportProfile::Stream),
        Err(PairingOfferError::TransportNotOffered)
    );
}

/// A `pairing-busy` map with `retry_after_ms` replaced by `retry_after`,
/// or removed when it is `None`.
fn busy_map(retry_after: Option<WireValue>) -> BTreeMap<String, WireValue> {
    let mut map = BTreeMap::from([
        ("scheme".to_owned(), WireValue::Text(SCHEME.to_owned())),
        ("version".to_owned(), version_value()),
    ]);
    if let Some(value) = retry_after {
        map.insert(RETRY_AFTER_FIELD.to_owned(), value);
    }
    map
}

fn encode(map: BTreeMap<String, WireValue>) -> Vec<u8> {
    encode_deterministic_cbor(&WireValue::Map(map)).expect("CBOR encodes")
}

#[test]
fn a_busy_answer_round_trips_over_either_transport() {
    for retry_after_ms in [
        PAIRING_BUSY_RETRY_AFTER_MIN_MS,
        PAIRING_BUSY_RETRY_AFTER_MAX_MS,
    ] {
        let busy = PairingBusy::new(retry_after_ms).expect("in range");
        let bytes = busy.to_cbor().expect("CBOR encodes");
        assert_eq!(PairingBusy::from_cbor(&bytes), Ok(busy));
        for profile in [TransportProfile::Ble, TransportProfile::Stream] {
            assert_eq!(
                BootstrapAnswer::from_bootstrap(&bytes, profile),
                Ok(BootstrapAnswer::Busy(busy))
            );
        }
    }
}

#[test]
fn a_busy_wait_is_held_to_the_schema_range() {
    assert_eq!(
        PairingBusy::until_admissible(0).retry_after_ms(),
        PAIRING_BUSY_RETRY_AFTER_MIN_MS
    );
    assert_eq!(
        PairingBusy::until_admissible(PAIRING_BUSY_RETRY_AFTER_MAX_MS + 1).retry_after_ms(),
        PAIRING_BUSY_RETRY_AFTER_MAX_MS
    );
    assert_eq!(
        PairingBusy::until_admissible(IN_RANGE_RETRY_AFTER_MS).retry_after_ms(),
        IN_RANGE_RETRY_AFTER_MS
    );
    assert_eq!(
        PairingBusy::new(0),
        Err(PairingOfferError::RetryAfterOutOfRange { got: 0 })
    );
}

#[test]
fn malformed_busy_answers_are_refused() {
    let out_of_range = [
        PAIRING_BUSY_RETRY_AFTER_MIN_MS - 1,
        PAIRING_BUSY_RETRY_AFTER_MAX_MS + 1,
    ];
    for got in out_of_range {
        assert_eq!(
            BootstrapAnswer::from_bootstrap(
                &encode(busy_map(Some(WireValue::Unsigned(got)))),
                TransportProfile::Stream
            ),
            Err(PairingOfferError::RetryAfterOutOfRange { got })
        );
    }
    assert_eq!(
        PairingBusy::from_cbor(&encode(busy_map(None))),
        Err(PairingOfferError::MissingField {
            field: RETRY_AFTER_FIELD
        })
    );
    assert_eq!(
        BootstrapAnswer::from_bootstrap(
            &encode(busy_map(Some(WireValue::Text("soon".to_owned())))),
            TransportProfile::Stream
        ),
        Err(PairingOfferError::WrongType)
    );
    for malformed in [
        vec![WireValue::Unsigned(1)],
        vec![
            WireValue::Unsigned(1),
            WireValue::Text(String::new()),
            WireValue::Unsigned(1),
        ],
        vec![WireValue::Unsigned(u64::MAX); crate::types::WIRE_VERSION_COMPONENTS],
    ] {
        let mut busy = busy_map(Some(WireValue::Unsigned(PAIRING_BUSY_RETRY_AFTER_MIN_MS)));
        busy.insert("version".to_owned(), WireValue::Array(malformed));
        assert_eq!(
            BootstrapAnswer::from_bootstrap(&encode(busy), TransportProfile::Stream),
            Err(PairingOfferError::WrongType)
        );
    }
    let (major, minor, patch) = WIRE_VERSION;
    let mut wrong_version = busy_map(Some(WireValue::Unsigned(PAIRING_BUSY_RETRY_AFTER_MIN_MS)));
    wrong_version.insert(
        "version".to_owned(),
        WireValue::Array(vec![
            WireValue::Unsigned(u64::from(major)),
            WireValue::Unsigned(u64::from(minor)),
            WireValue::Unsigned(u64::from(patch) + 1),
        ]),
    );
    wrong_version.insert("other_field".to_owned(), WireValue::Unsigned(1));
    assert_eq!(
        BootstrapAnswer::from_bootstrap(&encode(wrong_version), TransportProfile::Stream),
        Err(PairingOfferError::UnsupportedVersion)
    );
    let mut wrong_scheme = busy_map(Some(WireValue::Unsigned(PAIRING_BUSY_RETRY_AFTER_MIN_MS)));
    wrong_scheme.insert("scheme".to_owned(), WireValue::Text("rappx".to_owned()));
    assert_eq!(
        BootstrapAnswer::from_bootstrap(&encode(wrong_scheme), TransportProfile::Stream),
        Err(PairingOfferError::WrongScheme)
    );
    let mut extra = busy_map(Some(WireValue::Unsigned(PAIRING_BUSY_RETRY_AFTER_MIN_MS)));
    extra.insert(
        "offer_id".to_owned(),
        WireValue::Bytes(vec![TEST_OFFER_ID_BYTE; OFFER_ID_SIZE]),
    );
    assert_eq!(
        BootstrapAnswer::from_bootstrap(&encode(extra), TransportProfile::Stream),
        Err(PairingOfferError::UnknownField),
        "an offer field in a busy answer is not an offer"
    );
}

#[test]
fn an_offer_carrying_a_wait_is_refused() {
    let mut map = offer(&[TransportProfile::Stream]).to_map();
    map.insert(
        RETRY_AFTER_FIELD.to_owned(),
        WireValue::Unsigned(PAIRING_BUSY_RETRY_AFTER_MIN_MS),
    );
    assert_eq!(
        BootstrapAnswer::from_bootstrap(&encode(map), TransportProfile::Stream),
        Err(PairingOfferError::UnknownField)
    );
}

#[test]
fn entries_are_sorted_by_profile() {
    let offer = offer(&[TransportProfile::Stream, TransportProfile::Ble]);
    assert_eq!(
        offer.transports,
        vec![
            TransportProfile::Ble.offer_entry(),
            TransportProfile::Stream.offer_entry()
        ]
    );
}

#[test]
fn unsorted_or_unregistered_entries_are_refused() {
    let unsorted = PairingOffer::reconstruct(
        OfferId::from_array([1; OFFER_ID_SIZE]),
        vec![crate::CPACE_KC2_SUITE.to_owned()],
        profiles(),
        vec![
            TransportProfile::Stream.offer_entry(),
            TransportProfile::Ble.offer_entry(),
        ],
        crate::OFFER_TTL_MS,
    );
    assert_eq!(unsorted, Err(PairingOfferError::InvalidTransport));
    let mut altered = TransportProfile::Stream.offer_entry();
    altered.candidate_id = "stream-2".to_owned();
    let unregistered = PairingOffer::reconstruct(
        OfferId::from_array([1; OFFER_ID_SIZE]),
        vec![crate::CPACE_KC2_SUITE.to_owned()],
        profiles(),
        vec![altered],
        crate::OFFER_TTL_MS,
    );
    assert_eq!(unregistered, Err(PairingOfferError::InvalidTransport));
    let unknown = PairingOffer::reconstruct(
        OfferId::from_array([1; OFFER_ID_SIZE]),
        vec![crate::CPACE_KC2_SUITE.to_owned()],
        profiles(),
        vec![TransportCandidate {
            profile: "local-quic-v1".to_owned(),
            candidate_id: "candidate".to_owned(),
            parameters: std::collections::BTreeMap::new(),
        }],
        crate::OFFER_TTL_MS,
    );
    assert_eq!(unknown, Err(PairingOfferError::InvalidTransport));
}

#[test]
fn offer_with_pairing_secret_is_strictly_rejected() {
    let mut map = offer(&[TransportProfile::Ble]).to_map();
    map.insert(
        "pairing_secret".to_owned(),
        WireValue::Bytes(vec![FORBIDDEN_PAIRING_SECRET_BYTE; PAIRING_SECRET_SIZE]),
    );
    let forbidden_cbor = encode_deterministic_cbor(&WireValue::Map(map)).expect("CBOR encodes");
    assert_eq!(
        PairingOffer::from_cbor(&forbidden_cbor),
        Err(PairingOfferError::UnknownField)
    );
}

#[test]
fn offer_fits_one_att_value_with_both_transports() {
    let cbor = offer(&[TransportProfile::Ble, TransportProfile::Stream])
        .to_cbor()
        .expect("CBOR encodes");
    assert!(cbor.len() <= MAX_OFFER_SIZE, "{} bytes", cbor.len());
}

#[test]
fn monotonic_deadline_is_live_only_inside_original_interval() {
    let deadline =
        PairingOfferDeadline::from_offer(&offer(&[TransportProfile::Ble]), DEADLINE_START_MS)
            .expect("deadline does not overflow");

    assert!(!deadline.is_live(BEFORE_DEADLINE_START_MS));
    assert!(deadline.is_live(DEADLINE_START_MS));
    assert!(deadline.is_live(DEADLINE_START_MS + crate::OFFER_TTL_MS - 1));
    assert!(!deadline.is_live(DEADLINE_START_MS + crate::OFFER_TTL_MS));
}

#[test]
fn monotonic_deadline_rejects_overflow() {
    assert!(PairingOfferDeadline::from_offer(&offer(&[TransportProfile::Ble]), u64::MAX).is_err());
}

#[test]
fn monotonic_deadline_revalidates_mutated_offer_ttl() {
    let mut mutated = offer(&[TransportProfile::Ble]);
    mutated.offer_ttl_ms = 0;
    assert_eq!(
        PairingOfferDeadline::from_offer(&mutated, DEADLINE_START_MS),
        Err(PairingOfferError::InvalidTtl { got: 0 })
    );
}
