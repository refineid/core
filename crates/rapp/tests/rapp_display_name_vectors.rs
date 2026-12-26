// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Replays the `pairing_hello` and `session_name` vectors (RAPP v26.12.25
//! sections 4.3 items 3 and 4, and 7.1): every accepted envelope decodes
//! to the name it carries and the engine encodes the same bytes, every
//! rejected one is refused, and the pair record keeps or replaces its name
//! as the vector says.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

use core::convert::Infallible;
use std::{fs, path::PathBuf};

use refineid_rapp::{
    DISPLAY_NAME_MAX_BYTES, DisplayName, EndpointRole, Envelope, GRANTS_HASH_SIZE, GrantsHash,
    MessageType, NegotiatedParameters, PAIR_ID_SIZE, PairId, PairRecord, PairingHelloMessage,
    ProfileName, SessionHelloMessage, SessionId, SessionParameters, SessionReadyMessage,
    TransportProfile, TypedMessage, X25519_KEY_SIZE,
};
use serde::Deserialize;

const CORPUS_REL_PATH: &str = "../../Documentation/protocols/vectors/rapp-v26.12.25.json";
const STATE_MACHINE_REL_PATH: &str =
    "../../Documentation/protocols/rapp-state-machine-v26.12.25.yaml";

/// Monotonic instant the messages are read at; no operation is involved.
const RECEIVED_AT_MS: u64 = 1;
/// Fill bytes of the pair record the session vectors update; its keys
/// play no part in the name.
const RECORD_BYTE: u8 = 0x42;
const CREATED_AT_MS: u64 = 1;

#[derive(Deserialize)]
struct Corpus {
    pairing_hello: Vec<PairingHelloVector>,
    session_name: Vec<SessionNameVector>,
}

/// A vector's name: text, or text repeated to reach a length.
#[derive(Deserialize)]
#[serde(untagged)]
enum VectorName {
    Text(String),
    Repeated { text: String, repeat: usize },
}

impl VectorName {
    fn text(&self) -> String {
        match self {
            Self::Text(text) => text.clone(),
            Self::Repeated { text, repeat } => text.repeat(*repeat),
        }
    }
}

#[derive(Deserialize)]
struct PairingHelloVector {
    name: String,
    sender: String,
    transport_profile: String,
    offer_hash_hex: String,
    session_id_hex: String,
    platform: String,
    display_name: Option<VectorName>,
    expected: String,
    requested_profiles: Option<Vec<String>>,
    display_name_utf8_length: Option<usize>,
    envelope_cbor_hex: String,
}

#[derive(Deserialize)]
struct SessionNameVector {
    name: String,
    message: String,
    session_id_hex: String,
    display_name: Option<VectorName>,
    record_name_before: String,
    expected: String,
    transport_profile: Option<String>,
    grants_hash_hex: Option<String>,
    nonce_hex: Option<String>,
    display_name_utf8_length: Option<usize>,
    record_name_after: String,
    record_rewritten: bool,
    envelope_cbor_hex: String,
}

fn corpus() -> Corpus {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CORPUS_REL_PATH);
    let raw = fs::read_to_string(path).expect("read versioned RAPP corpus");
    serde_json::from_str(&raw).expect("versioned RAPP corpus must parse")
}

fn bytes(hex_text: &str) -> Vec<u8> {
    hex::decode(hex_text).expect("vector hex decodes")
}

fn fixed<const N: usize>(hex_text: &str) -> [u8; N] {
    bytes(hex_text)
        .try_into()
        .expect("vector field has its fixed size")
}

fn display_name(text: &str) -> DisplayName {
    DisplayName::parse(text.to_owned()).expect("a valid name")
}

/// The typed message an envelope's bytes decode to, or `None` where the
/// wire or the message layer refuses it.
fn decoded(envelope_hex: &str) -> Option<TypedMessage> {
    let envelope = Envelope::decode(&bytes(envelope_hex)).ok()?;
    TypedMessage::from_envelope(envelope, RECEIVED_AT_MS).ok()
}

fn encoded(message: &TypedMessage, session_id_hex: &str) -> Vec<u8> {
    Envelope::reconstruct(
        message.message_type(),
        SessionId::from_array(fixed(session_id_hex)),
        0,
        message.to_wire_body().expect("the message encodes"),
    )
    .expect("the envelope is valid")
    .encode()
    .expect("the envelope encodes")
}

fn transport(name: &str) -> TransportProfile {
    TransportProfile::parse(name).expect("a registered transport profile")
}

#[test]
fn pairing_hello_names_replay() {
    let vectors = corpus().pairing_hello;
    assert!(!vectors.is_empty());
    for vector in vectors {
        let name_text = vector.display_name.as_ref().map(VectorName::text);
        assert_eq!(
            name_text.as_ref().map(String::len),
            vector.display_name_utf8_length,
            "{}",
            vector.name
        );
        let received = decoded(&vector.envelope_cbor_hex);
        match vector.expected.as_str() {
            "accepted" => {
                let hello = match received {
                    Some(TypedMessage::PairingHello(hello)) => Some(hello),
                    _ => None,
                }
                .expect("an accepted hello did not decode");
                let name_text = name_text.expect("an accepted hello carries a name");
                assert_eq!(hello.display_name.as_str(), name_text, "{}", vector.name);
                assert_eq!(hello.platform.as_str(), vector.platform, "{}", vector.name);
                assert_eq!(
                    hello.requested_profiles.is_some(),
                    vector.sender == "requester",
                    "{}: only a requester's hello requests profiles",
                    vector.name
                );
                let transport = transport(&vector.transport_profile);
                let message = TypedMessage::PairingHello(PairingHelloMessage {
                    parameters: NegotiatedParameters {
                        offer_hash: fixed(&vector.offer_hash_hex),
                        transport_profile: transport.name().to_owned(),
                        candidate_id: transport.candidate_id().to_owned(),
                    },
                    display_name: display_name(&name_text),
                    platform: refineid_rapp::DisplayText::reconstruct(vector.platform.clone())
                        .expect("vector platform is valid display text"),
                    requested_profiles: vector.requested_profiles.as_ref().map(|names| {
                        names
                            .iter()
                            .map(|name| ProfileName::parse(name).expect("a registered profile"))
                            .collect()
                    }),
                });
                assert_eq!(
                    encoded(&message, &vector.session_id_hex),
                    bytes(&vector.envelope_cbor_hex),
                    "{}: the engine encodes the vector's bytes",
                    vector.name
                );
            }
            "rejected" => {
                assert!(
                    !matches!(received, Some(TypedMessage::PairingHello(_))),
                    "{}: a rejected hello decoded",
                    vector.name
                );
                if let Some(text) = name_text {
                    assert!(DisplayName::parse(text).is_err(), "{}", vector.name);
                }
            }
            expected => assert_eq!(
                expected, "accepted",
                "{}: unknown expectation {expected}",
                vector.name
            ),
        }
    }
}

fn record_named(name: &str) -> PairRecord {
    PairRecord::new(
        PairId::from_array([RECORD_BYTE; PAIR_ID_SIZE]),
        EndpointRole::Proxy,
        [RECORD_BYTE; X25519_KEY_SIZE],
        [RECORD_BYTE; X25519_KEY_SIZE],
        [RECORD_BYTE; X25519_KEY_SIZE],
        GrantsHash::from_array([RECORD_BYTE; GRANTS_HASH_SIZE]),
        vec![ProfileName::CardStatus],
        display_name(name),
        CREATED_AT_MS,
    )
    .expect("a valid record")
}

#[test]
fn session_names_replay_and_update_the_record() {
    let vectors = corpus().session_name;
    assert!(!vectors.is_empty());
    for vector in vectors {
        let name_text = vector.display_name.as_ref().map(VectorName::text);
        assert_eq!(
            name_text.as_ref().map(String::len),
            vector.display_name_utf8_length,
            "{}",
            vector.name
        );
        let received = decoded(&vector.envelope_cbor_hex);
        let mut record = record_named(&vector.record_name_before);
        let mut stores = 0;
        match vector.expected.as_str() {
            "accepted" => {
                let (name, message) = match (vector.message.as_str(), received) {
                    ("session.ready", Some(TypedMessage::SessionReady(ready))) => {
                        let transport = transport(
                            vector
                                .transport_profile
                                .as_deref()
                                .expect("a ready names its transport"),
                        );
                        let message = TypedMessage::SessionReady(SessionReadyMessage {
                            parameters: SessionParameters {
                                transport_profile: transport.name().to_owned(),
                                candidate_id: transport.candidate_id().to_owned(),
                                grants_hash: GrantsHash::from_array(fixed(
                                    vector.grants_hash_hex.as_deref().expect("grants hash"),
                                )),
                            },
                            nonce: fixed(vector.nonce_hex.as_deref().expect("nonce")),
                            display_name: ready.display_name.clone(),
                        });
                        Some((ready.display_name, message))
                    }
                    ("session.hello", Some(TypedMessage::SessionHello(hello))) => {
                        let message = TypedMessage::SessionHello(SessionHelloMessage {
                            display_name: hello.display_name.clone(),
                        });
                        Some((hello.display_name, message))
                    }
                    _ => None,
                }
                .expect("accepted session vector decoded as expected message");
                assert_eq!(Some(name.as_str()), name_text.as_deref(), "{}", vector.name);
                assert_eq!(
                    encoded(&message, &vector.session_id_hex),
                    bytes(&vector.envelope_cbor_hex),
                    "{}: the engine encodes the vector's bytes",
                    vector.name
                );
                let rewritten = record
                    .record_peer_display_name(&name, |_| {
                        stores += 1;
                        Ok::<(), Infallible>(())
                    })
                    .expect("the store accepts");
                assert_eq!(rewritten, vector.record_rewritten, "{}", vector.name);
            }
            "rejected" => {
                let message_type = match vector.message.as_str() {
                    "session.ready" => Some(MessageType::SessionReady),
                    "session.hello" => Some(MessageType::SessionHello),
                    _ => None,
                }
                .expect("known session message");
                assert!(
                    received
                        .as_ref()
                        .is_none_or(|message| message.message_type() != message_type),
                    "{}: a rejected name decoded",
                    vector.name
                );
                assert!(!vector.record_rewritten, "{}", vector.name);
            }
            expected => assert_eq!(
                expected, "accepted",
                "{}: unknown expectation {expected}",
                vector.name
            ),
        }
        assert_eq!(
            record.peer_display_name().as_str(),
            vector.record_name_after,
            "{}",
            vector.name
        );
        assert_eq!(
            stores,
            usize::from(vector.record_rewritten),
            "{}: a store happens exactly when the name changes",
            vector.name
        );
    }
}

#[test]
fn the_name_bound_is_the_formal_constant() {
    let model =
        fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(STATE_MACHINE_REL_PATH))
            .expect("read formal state machine model");
    let line = model
        .lines()
        .find_map(|line| line.trim().strip_prefix("display_name_max_bytes:"))
        .expect("the model states the bound");
    assert_eq!(
        line.trim().parse::<usize>().expect("a number"),
        DISPLAY_NAME_MAX_BYTES
    );
}

#[test]
fn pairing_hello_with_a_control_display_name_is_invalid() {
    use refineid_rapp::{MessageError, SESSION_ID_SIZE, WireValue};

    const OFFER_HASH_LEN: usize = 32;
    let transport = TransportProfile::Stream;
    let (major, minor, patch) = refineid_rapp::WIRE_VERSION;
    let mut parameters = std::collections::BTreeMap::new();
    parameters.insert(
        "version".into(),
        WireValue::Array(vec![
            WireValue::Unsigned(u64::from(major)),
            WireValue::Unsigned(u64::from(minor)),
            WireValue::Unsigned(u64::from(patch)),
        ]),
    );
    parameters.insert(
        "suite".into(),
        WireValue::Text(refineid_rapp::MANDATORY_PAIRING_SUITE.into()),
    );
    parameters.insert(
        "offer_hash".into(),
        WireValue::Bytes(vec![0_u8; OFFER_HASH_LEN]),
    );
    parameters.insert(
        "transport_profile".into(),
        WireValue::Text(transport.name().to_owned()),
    );
    parameters.insert(
        "candidate_id".into(),
        WireValue::Text(transport.candidate_id().to_owned()),
    );
    let mut body = std::collections::BTreeMap::new();
    body.insert("parameters".into(), WireValue::Map(parameters));
    body.insert(
        "display_name".into(),
        WireValue::Text("Laptop\nFake Phone".to_owned()),
    );
    body.insert("platform".into(), WireValue::Text("macOS".to_owned()));
    let envelope = Envelope::reconstruct(
        MessageType::PairingHello,
        SessionId::from_array([0_u8; SESSION_ID_SIZE]),
        1,
        body,
    )
    .expect("envelope constructs");
    assert_eq!(
        TypedMessage::from_envelope(envelope, 0),
        Err(MessageError::InvalidField("display_name"))
    );
}
