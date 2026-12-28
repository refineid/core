// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared RAPP §9.4 plaintext traces. A fresh channel per case.

#![expect(clippy::expect_used, reason = "invalid fixtures fail the corpus test")]

use refineid_rapp::{
    CardOperation, CardOperationResult, Envelope, OperationRequest, RequesterDispatch,
    RequesterOperationEngine, ResultStatus, SequenceGuard, SessionId, TypedMessage,
};
use serde::Deserialize;

const VECTORS: &str = "../../Documentation/protocols/vectors/rapp-travel-v26.12.28.json";
const START_MS: u64 = 1000;

#[derive(Deserialize)]
struct Trace {
    name: String,
    frames: Vec<String>,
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
                if !status.travel {
                    assert!(started.is_err());
                    return Ok("unsupported");
                }
                assert_eq!(
                    started.expect("available"),
                    TypedMessage::OperationRequest(request.clone())
                );
            }
            RequesterDispatch::Progress { .. } | RequesterDispatch::Buffered => (),
            RequesterDispatch::Completed {
                result: CardOperationResult::TravelDocument(doc),
                ..
            } => {
                assert!(doc.fields().portrait.is_some());
                assert_eq!(
                    doc.fields().signature.is_some(),
                    trace.name == "both-images"
                );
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
    let bytes = hex::decode(corpus.request).expect("request");
    let envelope = Envelope::decode(&bytes).expect("request envelope");
    assert_eq!(envelope.session_id, id);
    let request = OperationRequest::from_wire_body(envelope.body.clone(), START_MS)
        .expect("travel selection");
    assert!(matches!(
        request.operation,
        CardOperation::ReadTravelDocument(_)
    ));
    assert_eq!(request.to_wire_body().expect("request body"), envelope.body);
    assert!(!corpus.cases.is_empty());
    for trace in corpus.cases {
        assert_eq!(
            evaluate(id, &request, &trace).unwrap_or("violation"),
            trace.outcome,
            "{}",
            trace.name
        );
    }
}
