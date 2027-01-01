// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use zeroize::Zeroize;

use super::{
    Envelope, MessageType, SequenceGuard, WireError, WireValue, decode_deterministic_cbor,
    encode_deterministic_cbor,
};
use crate::{SESSION_ID_SIZE, SessionId};

const SAMPLE_LONGER_KEY_VALUE: u64 = 2;
const NONCANONICAL_UINT_ONE_CBOR: &[u8] = &[0x18, 0x01];
const SEQUENCE_TEST_SESSION_ID_BYTE: u8 = 7;
const VERSION_TEST_SESSION_ID_BYTE: u8 = 0x55;
const OFFER_HASH_SIZE: usize = 32;
const OFFER_HASH_FILL: u8 = 0xaa;
const SAMPLE_NEGATIVE_VALUE: i64 = -42;
const SAMPLE_SECRET_BYTES: &[u8] = &[0xde, 0xad, 0xbe, 0xef];
const OPERATION_ID_SIZE: usize = 16;
const OPERATION_ID_FILL: u8 = 0x11;
const OVERLONG_ERROR_NAME_LEN: usize = 65;
const OVERLONG_ERROR_MESSAGE_LEN: usize = 513;

#[test]
fn deterministic_map_round_trips() {
    let mut map = BTreeMap::new();
    map.insert(
        "longer".to_owned(),
        WireValue::Unsigned(SAMPLE_LONGER_KEY_VALUE),
    );
    map.insert("a".to_owned(), WireValue::Unsigned(1));
    let value = WireValue::Map(map);
    let encoded = encode_deterministic_cbor(&value).expect("valid value");
    assert_eq!(decode_deterministic_cbor(&encoded), Ok(value));
}

#[test]
fn noncanonical_integer_is_rejected() {
    assert_eq!(
        decode_deterministic_cbor(NONCANONICAL_UINT_ONE_CBOR),
        Err(WireError::NonCanonical)
    );
}

#[test]
fn a_failed_seal_leaves_the_send_sequence_where_it_was() {
    let session = SessionId::from_array([SEQUENCE_TEST_SESSION_ID_BYTE; SESSION_ID_SIZE]);
    let mut guard = SequenceGuard::new(session);
    let body = || BTreeMap::from([("reason".to_owned(), WireValue::Text("cancelled".to_owned()))]);
    assert_eq!(
        guard.seal_next(MessageType::PairingAbort, body(), |_| {
            Err::<(), _>(WireError::SequenceWrapped)
        }),
        Err(WireError::SequenceWrapped)
    );
    let sealed = guard
        .seal_next(MessageType::PairingAbort, body(), |plaintext| {
            Envelope::decode(plaintext)
        })
        .expect("the next seal succeeds");
    assert_eq!(sealed.sequence, 0);
    let following = guard
        .seal_next(MessageType::PairingAbort, body(), |plaintext| {
            Envelope::decode(plaintext)
        })
        .expect("the following seal succeeds");
    assert_eq!(following.sequence, 1);
}

#[test]
fn sequence_mismatch_is_attributable_after_decryption() {
    let session = SessionId::from_array([SEQUENCE_TEST_SESSION_ID_BYTE; SESSION_ID_SIZE]);
    let mut guard = SequenceGuard::new(session);
    let envelope = Envelope::reconstruct(
        MessageType::PairingAbort,
        session,
        1,
        BTreeMap::from([("reason".to_owned(), WireValue::Text("cancelled".to_owned()))]),
    )
    .expect("valid body");
    assert_eq!(
        guard.accept_incoming(&envelope),
        Err(WireError::WrongSequence {
            expected: 0,
            got: 1,
        })
    );
}

/// Acceptance check (#54): asserts that the wire version in a real channel
/// envelope equals the version bound into the CPace pairing context.
#[test]
fn envelope_wire_version_matches_cpace_pairing_context_version() {
    let envelope = Envelope::reconstruct(
        MessageType::PairingAbort,
        SessionId::from_array([VERSION_TEST_SESSION_ID_BYTE; SESSION_ID_SIZE]),
        0,
        BTreeMap::from([("reason".to_owned(), WireValue::Text("cancelled".to_owned()))]),
    )
    .expect("valid envelope");
    let encoded_envelope = envelope.encode().expect("envelope encodes");
    let map = match decode_deterministic_cbor(&encoded_envelope).expect("valid CBOR") {
        WireValue::Map(map) => Some(map),
        _ => None,
    }
    .expect("expected map");
    let envelope_version = map.get("version").expect("missing version in envelope");

    let context_bytes = crate::cpace::standard_pairing_context_v2(
        &[OFFER_HASH_FILL; OFFER_HASH_SIZE],
        crate::BLE_PROFILE,
        crate::BLE_CANDIDATE_ID,
    )
    .expect("pairing context encodes");
    let context_array = match decode_deterministic_cbor(&context_bytes).expect("valid CBOR") {
        WireValue::Array(array) => Some(array),
        _ => None,
    }
    .expect("expected array");
    let context_version = &context_array[1];

    let (major, minor, patch) = crate::WIRE_VERSION;
    assert_eq!(envelope_version, context_version);
    assert_eq!(
        envelope_version,
        &WireValue::Array(vec![
            WireValue::Unsigned(u64::from(major)),
            WireValue::Unsigned(u64::from(minor)),
            WireValue::Unsigned(u64::from(patch)),
        ])
    );
}

#[test]
fn wire_value_zeroize_clears_nested_scalars_bytes_and_text() {
    let mut nested = WireValue::Map(BTreeMap::from([
        (
            "unsigned".to_owned(),
            WireValue::Unsigned(SAMPLE_LONGER_KEY_VALUE),
        ),
        (
            "negative".to_owned(),
            WireValue::Negative(SAMPLE_NEGATIVE_VALUE),
        ),
        (
            "bytes".to_owned(),
            WireValue::Bytes(SAMPLE_SECRET_BYTES.to_vec()),
        ),
        (
            "text".to_owned(),
            WireValue::Text("secret-field".to_owned()),
        ),
        ("flag".to_owned(), WireValue::Bool(true)),
        (
            "array".to_owned(),
            WireValue::Array(vec![
                WireValue::Bytes(SAMPLE_SECRET_BYTES.to_vec()),
                WireValue::Text("nested-text".to_owned()),
                WireValue::Null,
            ]),
        ),
    ]));

    nested.zeroize();

    assert_eq!(
        nested,
        WireValue::Map(BTreeMap::from([
            ("unsigned".to_owned(), WireValue::Unsigned(0)),
            ("negative".to_owned(), WireValue::Negative(0)),
            ("bytes".to_owned(), WireValue::Bytes(Vec::new())),
            ("text".to_owned(), WireValue::Text(String::new())),
            ("flag".to_owned(), WireValue::Bool(false)),
            (
                "array".to_owned(),
                WireValue::Array(vec![
                    WireValue::Bytes(Vec::new()),
                    WireValue::Text(String::new()),
                    WireValue::Null,
                ]),
            ),
        ]))
    );
}

#[test]
fn schema_discriminants_reject_unknown_values_and_out_of_range_errors() {
    let session = SessionId::from_array([SEQUENCE_TEST_SESSION_ID_BYTE; SESSION_ID_SIZE]);

    assert_eq!(
        Envelope::reconstruct(
            MessageType::SessionClose,
            session,
            0,
            BTreeMap::from([("reason".to_owned(), WireValue::Text("unknown".to_owned()))]),
        ),
        Err(WireError::InvalidValue { field: "reason" })
    );
    assert!(
        Envelope::reconstruct(
            MessageType::SessionClose,
            session,
            0,
            BTreeMap::from([(
                "reason".to_owned(),
                WireValue::Text("pairing_revoked".to_owned()),
            )]),
        )
        .is_ok()
    );

    assert_eq!(
        Envelope::reconstruct(
            MessageType::OperationResult,
            session,
            0,
            BTreeMap::from([
                (
                    "operation_id".to_owned(),
                    WireValue::Bytes(vec![OPERATION_ID_FILL; OPERATION_ID_SIZE]),
                ),
                ("status".to_owned(), WireValue::Text("bogus".to_owned())),
            ]),
        ),
        Err(WireError::InvalidValue { field: "status" })
    );
    assert!(
        Envelope::reconstruct(
            MessageType::OperationResult,
            session,
            0,
            BTreeMap::from([
                (
                    "operation_id".to_owned(),
                    WireValue::Bytes(vec![OPERATION_ID_FILL; OPERATION_ID_SIZE]),
                ),
                ("status".to_owned(), WireValue::Text("completed".to_owned())),
            ]),
        )
        .is_ok()
    );

    assert_eq!(
        Envelope::reconstruct(
            MessageType::Error,
            session,
            0,
            BTreeMap::from([
                ("error_name".to_owned(), WireValue::Text(String::new())),
                ("message".to_owned(), WireValue::Text("detail".to_owned())),
            ]),
        ),
        Err(WireError::InvalidValue {
            field: "error_name",
        })
    );
    assert_eq!(
        Envelope::reconstruct(
            MessageType::Error,
            session,
            0,
            BTreeMap::from([
                (
                    "error_name".to_owned(),
                    WireValue::Text("e".repeat(OVERLONG_ERROR_NAME_LEN)),
                ),
                ("message".to_owned(), WireValue::Text("detail".to_owned())),
            ]),
        ),
        Err(WireError::InvalidValue {
            field: "error_name",
        })
    );
    assert_eq!(
        Envelope::reconstruct(
            MessageType::Error,
            session,
            0,
            BTreeMap::from([
                (
                    "error_name".to_owned(),
                    WireValue::Text("protocol_error".to_owned()),
                ),
                ("message".to_owned(), WireValue::Text(String::new())),
            ]),
        ),
        Err(WireError::InvalidValue { field: "message" })
    );
    assert_eq!(
        Envelope::reconstruct(
            MessageType::Error,
            session,
            0,
            BTreeMap::from([
                (
                    "error_name".to_owned(),
                    WireValue::Text("protocol_error".to_owned()),
                ),
                (
                    "message".to_owned(),
                    WireValue::Text("m".repeat(OVERLONG_ERROR_MESSAGE_LEN)),
                ),
            ]),
        ),
        Err(WireError::InvalidValue { field: "message" })
    );
    assert!(
        Envelope::reconstruct(
            MessageType::Error,
            session,
            0,
            BTreeMap::from([
                (
                    "error_name".to_owned(),
                    WireValue::Text("protocol_error".to_owned()),
                ),
                ("message".to_owned(), WireValue::Text("detail".to_owned())),
            ]),
        )
        .is_ok()
    );
    assert_eq!(MessageType::parse("error"), Ok(MessageType::Error));
}
