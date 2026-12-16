// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use super::{
    Envelope, MessageType, SequenceGuard, WireError, WireValue, decode_deterministic_cbor,
    encode_deterministic_cbor,
};
use crate::SessionId;

#[test]
fn deterministic_map_round_trips() {
    let mut map = BTreeMap::new();
    map.insert("longer".to_owned(), WireValue::Unsigned(2));
    map.insert("a".to_owned(), WireValue::Unsigned(1));
    let value = WireValue::Map(map);
    let encoded = encode_deterministic_cbor(&value).expect("valid value");
    assert_eq!(decode_deterministic_cbor(&encoded), Ok(value));
}

#[test]
fn noncanonical_integer_is_rejected() {
    assert_eq!(
        decode_deterministic_cbor(&[0x18, 0x01]),
        Err(WireError::NonCanonical)
    );
}

#[test]
fn a_failed_seal_leaves_the_send_sequence_where_it_was() {
    let session = SessionId::from_array([7; 16]);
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
    let session = SessionId::from_array([7; 16]);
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
        SessionId::from_array([0x55; 16]),
        0,
        BTreeMap::from([("reason".to_owned(), WireValue::Text("cancelled".to_owned()))]),
    )
    .expect("valid envelope");
    let encoded_envelope = envelope.encode().expect("envelope encodes");
    let WireValue::Map(map) = decode_deterministic_cbor(&encoded_envelope).expect("valid CBOR")
    else {
        panic!("expected map");
    };
    let Some(envelope_version) = map.get("version") else {
        panic!("missing version in envelope");
    };

    let context_bytes = crate::cpace::standard_pairing_context_v2(
        &[0xaa; 32],
        crate::BLE_PROFILE,
        crate::BLE_CANDIDATE_ID,
    )
    .expect("pairing context encodes");
    let WireValue::Array(context_array) =
        decode_deterministic_cbor(&context_bytes).expect("valid CBOR")
    else {
        panic!("expected array");
    };
    let context_version = &context_array[1];

    assert_eq!(envelope_version, context_version);
    assert_eq!(
        envelope_version,
        &WireValue::Array(vec![
            WireValue::Unsigned(u64::from(crate::WIRE_VERSION.0)),
            WireValue::Unsigned(u64::from(crate::WIRE_VERSION.1)),
            WireValue::Unsigned(u64::from(crate::WIRE_VERSION.2)),
        ])
    );
}
