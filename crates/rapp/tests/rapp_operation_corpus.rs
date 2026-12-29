// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Byte-exact replay of the RAPP v26.12.29 operation-message corpus.
//!
//! Every body decodes into its typed message and re-encodes to the identical
//! bytes, so an independently written peer and this crate put the same bytes
//! on the wire. Every rejected body is refused.

#![expect(
    clippy::expect_used,
    reason = "integration test helpers panic on setup failure"
)]

mod rapp_operation_corpus_messages;

use std::{collections::BTreeMap, fs, path::PathBuf};

use refineid_rapp::{
    CardOperation, CardPresence, CardReader, CardStatusMessage, CertificateFingerprint,
    CertificateKind, Envelope, MessageType, OperationId, OperationRequest, PairId, ProgressEvent,
    ProtocolErrorMessage, ResultError, ResultStatus, SESSION_ID_SIZE, SessionId, TypedMessage,
    WireValue, decode_deterministic_cbor, encode_deterministic_cbor,
};
use serde::Deserialize;

const CORPUS_REL_PATH: &str = "../../Documentation/protocols/vectors/rapp-operation-v26.12.29.json";
const SESSION_ID: SessionId = SessionId::from_array([0xbb; SESSION_ID_SIZE]);

#[derive(Deserialize)]
struct Corpus {
    format: String,
    protocol_document_version: String,
    fixed_inputs: FixedInputs,
    vectors: Vec<Vector>,
    rejected: Vec<Vector>,
    refused: Vec<RefusedVector>,
    rejected_by_frame_bound: Vec<FrameBoundVector>,
}

/// A well-formed request the custodian answers with a rejected result.
#[derive(Deserialize)]
struct RefusedVector {
    name: String,
    message_type: String,
    body_hex: String,
    error: String,
}

#[derive(Deserialize)]
struct FixedInputs {
    operation_id_request: String,
    operation_id_result: String,
    operation_id_error: String,
    pair_id: String,
    certificate_der: String,
    digest_sha256: String,
    local_start_ms: u64,
    expires_after_ms: u64,
    package_name: String,
    package_files: Vec<String>,
    offer_hash: String,
    grants_hash: String,
    session_nonce: String,
    liveness_challenge: String,
    display_name: String,
    platform: String,
    abort_reason: String,
    granted_profiles: Vec<String>,
}

/// A `sign_document` of a package too large to keep as bytes: the rule
/// that rebuilds it, and what the rebuilt request must measure.
#[derive(Deserialize)]
struct FrameBoundVector {
    name: String,
    message_type: String,
    document_name: String,
    entry_bytes: usize,
    entry_index_digits: usize,
    frame_plaintext_limit: usize,
    smallest_refused_count: usize,
    admitted_envelope_length: usize,
    refused_envelope_length: usize,
    refused_body_sha256_hex: String,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    message_type: String,
    body_hex: String,
}

fn corpus() -> Corpus {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CORPUS_REL_PATH);
    let raw = fs::read_to_string(path).expect("read the checked-in operation corpus");
    serde_json::from_str(&raw).expect("the checked-in operation corpus must be valid JSON")
}

fn message_type(name: &str) -> MessageType {
    match name {
        "OperationRequest" => Some(MessageType::OperationRequest),
        "OperationResult" => Some(MessageType::OperationResult),
        "OperationProgress" => Some(MessageType::OperationProgress),
        "PairingStored" => Some(MessageType::PairingStored),
        "PairingHello" => Some(MessageType::PairingHello),
        "PairingConfirm" => Some(MessageType::PairingConfirm),
        "PairingAbort" => Some(MessageType::PairingAbort),
        "SessionReady" => Some(MessageType::SessionReady),
        "SessionHello" => Some(MessageType::SessionHello),
        "LivenessPing" => Some(MessageType::LivenessPing),
        "LivenessPong" => Some(MessageType::LivenessPong),
        "CardStatus" => Some(MessageType::CardStatus),
        "Error" => Some(MessageType::Error),
        _ => None,
    }
    .expect("registered corpus message type")
}

fn body(hex_body: &str) -> BTreeMap<String, WireValue> {
    match decode_deterministic_cbor(&hex::decode(hex_body).expect("valid hex"))
        .expect("corpus body is deterministic CBOR")
    {
        WireValue::Map(map) => Some(map),
        _ => None,
    }
    .expect("corpus body must be a map")
}

/// Decodes one vector into its typed message exactly as a receiver would.
fn decode(vector: &Vector, inputs: &FixedInputs) -> Result<TypedMessage, String> {
    let envelope = Envelope::reconstruct(
        message_type(&vector.message_type),
        SESSION_ID,
        0,
        body(&vector.body_hex),
    )
    .map_err(|error| format!("{error:?}"))?;
    TypedMessage::from_envelope(envelope, inputs.local_start_ms)
        .map_err(|error| format!("{error:?}"))
}

fn find(corpus: &Corpus, name: &str) -> TypedMessage {
    let vector = corpus
        .vectors
        .iter()
        .find(|vector| vector.name == name)
        .expect("corpus contains named vector");
    decode(vector, &corpus.fixed_inputs).expect("corpus vector decodes")
}

fn identifier(hex_text: &str) -> OperationId {
    OperationId::reconstruct(&hex::decode(hex_text).expect("valid hex")).expect("id length")
}

fn expect_result(message: TypedMessage) -> refineid_rapp::OperationResultMessage {
    match message {
        TypedMessage::OperationResult(result) => Some(result),
        _ => None,
    }
    .expect("expected OperationResult")
}

fn expect_request(message: TypedMessage) -> OperationRequest {
    match message {
        TypedMessage::OperationRequest(request) => Some(request),
        _ => None,
    }
    .expect("expected OperationRequest")
}

fn expect_pairing_hello(message: TypedMessage) -> refineid_rapp::PairingHelloMessage {
    match message {
        TypedMessage::PairingHello(hello) => Some(hello),
        _ => None,
    }
    .expect("expected PairingHello")
}

#[test]
fn corpus_names_this_protocol_version() {
    let corpus = corpus();
    assert_eq!(corpus.format, "fi.refineid.rapp.operation-vectors");
    assert_eq!(corpus.protocol_document_version, "26.12.29");
}

#[test]
fn every_body_decodes_and_re_encodes_byte_for_byte() {
    let corpus = corpus();
    for vector in &corpus.vectors {
        let message = decode(vector, &corpus.fixed_inputs).expect("corpus vector decodes");
        let encoded = encode_deterministic_cbor(&WireValue::Map(
            message.to_wire_body().expect("corpus vector encodes"),
        ))
        .expect("typed body encodes");
        assert_eq!(hex::encode(encoded), vector.body_hex, "{}", vector.name);
    }
}

#[test]
fn every_rejected_body_is_refused() {
    let corpus = corpus();
    for vector in &corpus.rejected {
        assert!(
            decode(vector, &corpus.fixed_inputs).is_err(),
            "{} was accepted",
            vector.name
        );
    }
}

#[test]
fn web_eid_keeps_a_distinct_consequential_action() {
    let corpus = corpus();
    let web = expect_request(find(&corpus, "request-web-eid-authenticate"));
    let tls = expect_request(find(&corpus, "request-browser-authenticate"));
    assert_eq!(web.profile, tls.profile);
    assert!(matches!(
        web.operation,
        CardOperation::WebEidAuthenticate { .. }
    ));
    assert!(web.operation.is_consequential());
    assert!(matches!(
        tls.operation,
        CardOperation::BrowserAuthenticate { .. }
    ));
}

#[test]
fn completed_responses_read_as_the_operation_they_answer() {
    let corpus = corpus();
    for (name, operation) in [
        ("result-completed-inspection", CardOperation::InspectCard),
        ("result-completed-identity", CardOperation::ReadIdentity),
        (
            "result-completed-certificate",
            CardOperation::ReadCertificate {
                kind: CertificateKind::Authentication,
            },
        ),
    ] {
        let result = expect_result(find(&corpus, name));
        result
            .response
            .as_ref()
            .expect("result carries a response")
            .typed_for(&operation)
            .expect("result answers its operation");
    }
}

#[test]
fn results_and_errors_decode_to_their_meaning() {
    let corpus = corpus();
    for (name, status, error) in [
        (
            "result-rejected-user-cancelled",
            ResultStatus::Rejected,
            ResultError::UserCancelled,
        ),
        (
            "result-cancelled-operation-expired",
            ResultStatus::Cancelled,
            ResultError::OperationExpired,
        ),
        (
            "result-rejected-card-error",
            ResultStatus::Rejected,
            ResultError::CardError,
        ),
        (
            "result-rejected-retry-floor",
            ResultStatus::Rejected,
            ResultError::RetryFloor,
        ),
        (
            "result-rejected-invalid-lifetime",
            ResultStatus::Rejected,
            ResultError::InvalidLifetime,
        ),
    ] {
        let result = expect_result(find(&corpus, name));
        assert_eq!(result.status, status, "{name}");
        assert_eq!(result.error, Some(error), "{name}");
    }
    let operation_id = identifier(&corpus.fixed_inputs.operation_id_error);
    assert_eq!(
        find(&corpus, "error-busy"),
        TypedMessage::Error(ProtocolErrorMessage::busy(operation_id))
    );
    assert_eq!(
        find(&corpus, "error-duplicate-operation"),
        TypedMessage::Error(ProtocolErrorMessage::duplicate(operation_id))
    );
    assert_eq!(
        find(&corpus, "error-operation-failed-bare"),
        TypedMessage::Error(ProtocolErrorMessage {
            error: ResultError::OperationFailed,
            operation_id: None,
        })
    );
}

#[test]
fn card_status_carries_the_certificate_fingerprint_and_the_reader() {
    let corpus = corpus();
    let certificate = hex::decode(&corpus.fixed_inputs.certificate_der).expect("valid hex");
    use refineid_rapp::RappSigningAvailability as Signing;
    let fingerprint = CertificateFingerprint::of_certificate(&certificate);
    let present = |status| {
        CardPresence::Present(
            fingerprint,
            status,
            refineid_rapp::RappCardTravel::Unavailable,
        )
    };
    for (name, card, reader) in [
        (
            "card-status-present-reader-attached",
            present(Signing::Available),
            CardReader::Attached,
        ),
        (
            "card-status-present-no-reader",
            present(Signing::Unavailable),
            CardReader::Absent,
        ),
        (
            "card-status-on-demand",
            present(Signing::OnDemand),
            CardReader::Absent,
        ),
        (
            "card-status-pin2-change-required",
            present(Signing::Pin2ChangeRequired),
            CardReader::Attached,
        ),
        (
            "card-status-absent-reader-attached",
            CardPresence::Absent,
            CardReader::Attached,
        ),
        (
            "card-status-absent-no-reader",
            CardPresence::Absent,
            CardReader::Absent,
        ),
    ] {
        assert_eq!(
            find(&corpus, name),
            TypedMessage::CardStatus(CardStatusMessage {
                card,
                reader,
                travel: false
            }),
            "{name}"
        );
    }
}

#[test]
fn storage_and_progress_decode_to_their_meaning() {
    let corpus = corpus();
    let stored = match find(&corpus, "pairing-stored") {
        TypedMessage::PairingStored(stored) => Some(stored),
        _ => None,
    }
    .expect("pairing-stored is a storage confirmation");
    assert_eq!(
        stored.pair_id,
        PairId::reconstruct(&hex::decode(&corpus.fixed_inputs.pair_id).expect("valid hex"))
            .expect("pair id length")
    );
    let operation_id = identifier(&corpus.fixed_inputs.operation_id_result);
    for (name, event) in [
        ("progress-queued", ProgressEvent::Queued),
        ("progress-consent-shown", ProgressEvent::ConsentShown),
        ("progress-waiting-for-card", ProgressEvent::WaitingForCard),
        ("progress-card-wait-ended", ProgressEvent::CardWaitEnded),
    ] {
        let progress = match find(&corpus, name) {
            TypedMessage::OperationProgress(progress) => Some(progress),
            _ => None,
        }
        .expect("entry is a progress update");
        assert_eq!(progress.event, event, "{name}");
        assert_eq!(progress.operation_id, operation_id, "{name}");
    }
}
