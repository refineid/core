// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Portable conformance scenarios for authenticated session rejection.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

use std::{collections::BTreeMap, fs, path::PathBuf};

use refineid_rapp::{
    CardOperation, Envelope, MessageType, OPERATION_ID_SIZE, OperationId, OperationRequest,
    OperationResultMessage, ProfileName, ProxyDispatch, ProxyOperationEngine, ResultError,
    ResultStatus, SESSION_ID_SIZE, SequenceGuard, SessionId, TypedMessage, WireError, WireValue,
    decode_deterministic_cbor, encode_deterministic_cbor,
};
use serde::Deserialize;

const CORPUS_REL_PATH: &str = "../../Documentation/protocols/vectors/rapp-v26.12.26.json";
const GRANT_TEST_OPERATION_ID_BYTE: u8 = 0x11;
const GRANT_TEST_START_MS: u64 = 1_000;
const GRANT_TEST_LIFETIME_MS: u64 = 5_000;
const VERSION_TEST_SESSION_ID_BYTE: u8 = 0x44;
const HEX_CHARS_PER_BYTE: usize = 2;
const HEX_RADIX: u32 = 16;

#[derive(Deserialize)]
struct Corpus {
    sequence_guard: Vec<SequenceVector>,
    wire_version: Vec<VersionVector>,
    grant_enforcement: Vec<GrantVector>,
}

#[derive(Deserialize)]
struct SequenceVector {
    name: String,
    guard_session_id_hex: String,
    accepted_sequences: Vec<u64>,
    incoming_session_id_hex: String,
    incoming_sequence: u64,
    expected: String,
    expected_next_receive: u64,
}

#[derive(Deserialize)]
struct VersionVector {
    name: String,
    version: Vec<u16>,
    expected: String,
}

#[derive(Deserialize)]
struct GrantVector {
    name: String,
    granted_profiles: Vec<String>,
    requested_profile: String,
    expected: String,
}

fn corpus() -> Corpus {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CORPUS_REL_PATH);
    let raw = fs::read_to_string(path).expect("read versioned RAPP session corpus");
    serde_json::from_str(&raw).expect("versioned RAPP session corpus must parse")
}

#[test]
fn exact_directional_sequence_and_session_binding_match_the_corpus() {
    for vector in corpus().sequence_guard {
        let guard_session = session_id(&vector.guard_session_id_hex);
        let mut guard = SequenceGuard::new(guard_session);
        for sequence in vector.accepted_sequences {
            guard
                .accept_incoming(&envelope(guard_session, sequence))
                .expect("valid accepted prefix");
        }

        let incoming = envelope(
            session_id(&vector.incoming_session_id_hex),
            vector.incoming_sequence,
        );
        match vector.expected.as_str() {
            "accepted" => assert_eq!(guard.accept_incoming(&incoming), Ok(()), "{}", vector.name),
            "wrong_session" => assert_eq!(
                guard.accept_incoming(&incoming),
                Err(WireError::WrongSession),
                "{}",
                vector.name
            ),
            "wrong_sequence" => assert_eq!(
                guard.accept_incoming(&incoming),
                Err(WireError::WrongSequence {
                    expected: vector.expected_next_receive,
                    got: vector.incoming_sequence,
                }),
                "{}",
                vector.name
            ),
            expected => assert_eq!(
                expected, "accepted",
                "{} unknown sequence expectation {expected}",
                vector.name
            ),
        }

        assert_eq!(
            guard.accept_incoming(&envelope(guard_session, vector.expected_next_receive,)),
            Ok(()),
            "{} candidate decision advanced the guard incorrectly",
            vector.name
        );
    }
}

#[test]
fn visible_wire_version_rejects_downgrades_and_unknown_upgrades() {
    for vector in corpus().wire_version {
        let encoded = envelope_with_version(&vector.version);
        match vector.expected.as_str() {
            "accepted" => assert!(Envelope::decode(&encoded).is_ok(), "{}", vector.name),
            "unsupported_version" => assert_eq!(
                Envelope::decode(&encoded),
                Err(WireError::UnsupportedVersion),
                "{}",
                vector.name
            ),
            expected => assert_eq!(
                expected, "accepted",
                "{} unknown version expectation {expected}",
                vector.name
            ),
        }
    }
}

#[test]
fn proxy_rejects_every_operation_outside_the_authenticated_grant_set() {
    for vector in corpus().grant_enforcement {
        let granted_profiles = vector
            .granted_profiles
            .iter()
            .map(|name| ProfileName::parse(name).expect("registered granted profile"))
            .collect();
        let requested_profile =
            ProfileName::parse(&vector.requested_profile).expect("registered requested profile");
        let request = OperationRequest::reconstruct(
            OperationId::from_array([GRANT_TEST_OPERATION_ID_BYTE; OPERATION_ID_SIZE]),
            requested_profile,
            GRANT_TEST_START_MS,
            GRANT_TEST_LIFETIME_MS,
            CardOperation::InspectCard,
        )
        .expect("corpus operation request must be internally valid");
        let mut engine = ProxyOperationEngine::new(granted_profiles);
        let result = engine.receive(TypedMessage::OperationRequest(request));

        match vector.expected.as_str() {
            "accepted" => assert!(
                matches!(result, Ok(ProxyDispatch::InspectPrerequisites(_))),
                "{}",
                vector.name
            ),
            // Section 8.2 item 1: an ungranted profile is answered with a
            // rejected `unauthorized` result.
            "profile_not_granted" => assert!(
                matches!(
                    &result,
                    Ok(ProxyDispatch::Send(TypedMessage::OperationResult(
                        OperationResultMessage {
                            status: ResultStatus::Rejected,
                            error: Some(ResultError::Unauthorized),
                            ..
                        }
                    )))
                ),
                "{}",
                vector.name
            ),
            expected => assert_eq!(
                expected, "accepted",
                "{} unknown grant expectation {expected}",
                vector.name
            ),
        }
    }
}

fn envelope(session_id: SessionId, sequence: u64) -> Envelope {
    Envelope::reconstruct(
        MessageType::PairingAbort,
        session_id,
        sequence,
        BTreeMap::from([("reason".to_owned(), WireValue::Text("cancelled".to_owned()))]),
    )
    .expect("valid sequence-test envelope")
}

fn envelope_with_version(version: &[u16]) -> Vec<u8> {
    let encoded = envelope(
        SessionId::from_array([VERSION_TEST_SESSION_ID_BYTE; SESSION_ID_SIZE]),
        0,
    )
    .encode()
    .expect("valid envelope encodes");
    let mut map = match decode_deterministic_cbor(&encoded).expect("valid envelope CBOR") {
        WireValue::Map(map) => Some(map),
        _ => None,
    }
    .expect("envelope must encode as a map");
    map.insert(
        "version".to_owned(),
        WireValue::Array(
            version
                .iter()
                .copied()
                .map(u64::from)
                .map(WireValue::Unsigned)
                .collect(),
        ),
    );
    encode_deterministic_cbor(&WireValue::Map(map)).expect("mutated envelope encodes")
}

fn session_id(hex: &str) -> SessionId {
    let bytes = hex_bytes(hex);
    SessionId::reconstruct(&bytes).expect("session identifier length")
}

fn hex_bytes(value: &str) -> Vec<u8> {
    assert_eq!(
        value.len() % HEX_CHARS_PER_BYTE,
        0,
        "hex input must have complete bytes"
    );
    (0..value.len())
        .step_by(HEX_CHARS_PER_BYTE)
        .map(|index| {
            u8::from_str_radix(&value[index..index + HEX_CHARS_PER_BYTE], HEX_RADIX)
                .expect("valid hex")
        })
        .collect()
}
