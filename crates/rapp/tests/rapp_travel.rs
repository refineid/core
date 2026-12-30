// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared RAPP §9.4 plaintext traces. A fresh channel per case.

#![expect(clippy::expect_used, reason = "invalid fixtures fail the corpus test")]

use refineid_rapp::{
    CardOperation, CardOperationResult, Envelope, OperationRequest, OperationResultMessage,
    RequesterDispatch, RequesterOperationEngine, ResultStatus, SequenceGuard, SessionId,
    TravelRequest, TypedMessage,
};
use serde::Deserialize;

const VECTORS: &str = "../../Documentation/protocols/vectors/rapp-travel-v26.12.29.json";
const START_MS: u64 = 1000;

#[derive(Deserialize)]
struct Trace {
    name: String,
    frames: Vec<String>,
    request: Option<String>,
    outcome: String,
}

#[derive(Deserialize)]
struct Corpus {
    session_id: String,
    request: String,
    cases: Vec<Trace>,
}

fn evaluate(id: SessionId, request: &OperationRequest, trace: &Trace) -> Result<&'static str, ()> {
    let mut guard = SequenceGuard::new(id);
    let mut engine = RequesterOperationEngine::new();
    let mut terminal = None;
    for (index, hex) in trace.frames.iter().enumerate() {
        assert!(terminal.is_none());
        let bytes = hex::decode(hex).expect("fixture hex");
        let envelope = Envelope::decode(&bytes).map_err(|_| ())?;
        guard.accept_incoming(&envelope).map_err(|_| ())?;
        if index == 0 {
            assert_eq!(
                envelope.message_type,
                refineid_rapp::MessageType::SessionReady
            );
            continue;
        }
        let message = TypedMessage::from_envelope(envelope.clone(), START_MS).map_err(|_| ())?;
        assert_eq!(message.message_type(), envelope.message_type);
        assert_eq!(message.to_wire_body().expect("encode"), envelope.body);
        match engine.receive(START_MS, message).map_err(|_| ())? {
            RequesterDispatch::CardStatus(status) if index == 1 => {
                let started = engine.begin(request.clone());
                if matches!(trace.outcome.as_str(), "unsupported" | "card_error") {
                    let CardOperation::ReadTravelDocument(scan) = request.operation else {
                        return Err(());
                    };
                    assert!(started.is_err(), "{}", trace.name);
                    return match scan.unavailable(Some(status)) {
                        Some(refineid_rapp::ProxyFailure::CardError) => Ok("card_error"),
                        Some(refineid_rapp::ProxyFailure::RequestInvalidOrUnsupported) => {
                            Ok("unsupported")
                        }
                        _ => Err(()),
                    };
                }
                assert_eq!(
                    started.expect("available"),
                    TypedMessage::OperationRequest(request.clone())
                );
            }
            RequesterDispatch::CardStatus(_)
            | RequesterDispatch::Progress { .. }
            | RequesterDispatch::Buffered => (),
            RequesterDispatch::TravelInterrupted(id) => {
                assert_eq!(id, request.operation_id);
                terminal = Some("interrupted");
            }
            RequesterDispatch::Completed {
                result: CardOperationResult::TravelDocument(doc),
                ..
            } => {
                let fields = doc.fields();
                let CardOperation::ReadTravelDocument(scan) = request.operation else {
                    return Err(());
                };
                assert_eq!(
                    fields.portrait.is_some(),
                    scan.fields() & TravelRequest::PORTRAIT != 0
                );
                assert_eq!(
                    fields.signature.is_some(),
                    matches!(trace.name.as_str(), "both-images" | "all-fields")
                );
                let available = match trace.name.as_str() {
                    "text-only" => Some(true),
                    "text-only-no-signature" => Some(false),
                    _ => None,
                };
                assert_eq!(fields.signature_available, available);
                if scan.fields() & TravelRequest::SURNAME != 0 {
                    let optional = trace.name != "no-optional-values";
                    assert_eq!(fields.surname.as_deref(), Some("SAMPLE"));
                    assert_eq!(
                        fields.given_names.as_deref(),
                        optional.then_some("ALPHA BETA")
                    );
                    assert_eq!(fields.date_of_birth.as_deref(), Some("2000-02-29"));
                    assert_eq!(fields.sex.as_deref(), Some("X"));
                    assert_eq!(
                        fields.personal_number.as_deref(),
                        optional.then_some("A1+2-3")
                    );
                    assert_eq!(fields.nationality.as_deref(), Some("UTO"));
                    assert_eq!(fields.issuing_country.as_deref(), Some("UTO"));
                    assert_eq!(fields.document_type.as_deref(), Some("TD3"));
                    assert_eq!(fields.document_number.as_deref(), Some("TEST123"));
                    assert_eq!(fields.date_of_expiry.as_deref(), Some("2032-12-31"));
                }
                let answer = OperationResultMessage::completed(
                    request.operation_id,
                    &CardOperationResult::TravelDocument(doc),
                );
                assert_eq!(answer.to_wire_body().expect("manifest"), envelope.body);
                terminal = Some("completed");
            }
            RequesterDispatch::Ended {
                status: ResultStatus::Rejected,
                ..
            } => terminal = Some("rejected"),
            RequesterDispatch::Ended {
                status: ResultStatus::Cancelled,
                ..
            } => terminal = Some("cancelled"),
            _ => return Err(()),
        }
    }
    assert_eq!(
        engine.session_closed(),
        terminal.is_none().then_some(request.operation_id)
    );
    Ok(terminal.unwrap_or("disconnect"))
}

#[test]
fn shared_travel_traces() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTORS);
    let corpus: Corpus =
        serde_json::from_reader(std::fs::File::open(path).expect("shared vectors"))
            .expect("travel corpus");
    let id = SessionId::reconstruct(&hex::decode(corpus.session_id).expect("session id"))
        .expect("session");
    assert!(!corpus.cases.is_empty());
    for trace in corpus.cases {
        let bytes =
            hex::decode(trace.request.as_ref().unwrap_or(&corpus.request)).expect("request");
        let envelope = Envelope::decode(&bytes).expect("request envelope");
        assert_eq!(envelope.session_id, id);
        let request = OperationRequest::from_wire_body(envelope.body.clone(), START_MS)
            .expect("travel selection");
        assert!(matches!(
            request.operation,
            CardOperation::ReadTravelDocument(_)
        ));
        assert_eq!(request.to_wire_body().expect("request body"), envelope.body);
        assert_eq!(
            evaluate(id, &request, &trace).unwrap_or("violation"),
            trace.outcome,
            "{}",
            trace.name
        );
    }
}

#[test]
fn travel_selection_defines_twelve_independent_bits() {
    use refineid_rapp::TravelRequest as Field;

    let mut bit = 1_u16;
    for field in [
        Field::PORTRAIT,
        Field::SIGNATURE,
        Field::SURNAME,
        Field::GIVEN_NAMES,
        Field::DATE_OF_BIRTH,
        Field::SEX,
        Field::PERSONAL_NUMBER,
        Field::NATIONALITY,
        Field::ISSUING_COUNTRY,
        Field::DOCUMENT_TYPE,
        Field::DOCUMENT_NUMBER,
        Field::DATE_OF_EXPIRY,
    ] {
        assert_eq!(field, bit);
        let request = Field::reconstruct(field, None).expect("single field");
        assert_eq!(request.fields(), bit);
        bit <<= 1;
    }
    assert_eq!(Field::ALL, bit - 1);
    // RAPP §9.4 complete text-only selection.
    const DETAILS: u16 = 4092;
    assert_eq!(Field::DETAILS, DETAILS);
    for invalid in [0, bit, bit | Field::SURNAME, u16::MAX] {
        assert!(Field::reconstruct(invalid, None).is_err());
    }
}

#[test]
fn travel_selection_accepts_exactly_the_nonempty_subsets_of_section_9_4() {
    use refineid_rapp::{RappTravelField as Field, TravelRequest};
    // Wire order from RAPP §9.4, independent of the enum discriminants.
    let fields = [
        Field::Portrait,
        Field::Signature,
        Field::Surname,
        Field::GivenNames,
        Field::DateOfBirth,
        Field::Sex,
        Field::PersonalNumber,
        Field::Nationality,
        Field::IssuingCountry,
        Field::DocumentType,
        Field::DocumentNumber,
        Field::DateOfExpiry,
    ];
    let first_unknown = 1_u16 << fields.len();
    for bits in 0..=u16::MAX {
        let request = TravelRequest::reconstruct(bits, None);
        if !(1..first_unknown).contains(&bits) {
            assert!(request.is_err());
            continue;
        }
        let request = request.expect("valid field subset");
        assert_eq!(request.fields(), bits);
        for (index, field) in fields.iter().enumerate() {
            assert_eq!(request.wants(*field), bits & (1 << index) != 0);
        }
    }
}
