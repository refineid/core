// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{
    CardOperation, CardOperationResult, Envelope, MessageType, OperationRequest, ProfileName,
    ProxyDispatch, ProxyOperationEngine, RequesterCard, RequesterDispatch, RequesterEngineError,
    RequesterOperationEngine, ResultError, ResultStatus, ScsForm, ScsRequest, TypedMessage,
};
use sha2::{Digest, Sha256, Sha512};

use super::super::{SESSION_ID, corpus, expect_request, expect_result, find};

/// RAPP §9.5 upper bounds on each compact field and the nonce.
const EVIDENCE_LIMIT: usize = 16_384;
const NONCE_LIMIT: usize = 1_024;
/// RAPP §9.5 lifetime from admission of begin.
const AGREEMENT_MS: u64 = 60_000;

fn scs(request: &OperationRequest) -> &ScsRequest {
    match &request.operation {
        CardOperation::ScsSign(scs) => Some(scs),
        _ => None,
    }
    .expect("SCS action")
}

#[test]
fn each_scs_form_keeps_its_own_grant_and_is_refused_before_generic_card_work() {
    use ProfileName::{Authentication, DocumentSigning};

    let corpus = corpus();
    for (name, profile) in [
        ("request-scs-challenge", Authentication),
        ("request-scs-document", DocumentSigning),
        ("request-scs-begin-authentication", Authentication),
        ("request-scs-begin-signature", DocumentSigning),
        ("request-scs-begin-rsa", Authentication),
        ("request-scs-execute-challenge", Authentication),
        ("request-scs-execute-document", DocumentSigning),
        ("request-scs-execute-cms", DocumentSigning),
    ] {
        let request = expect_request(find(&corpus, name));
        assert_eq!(request.operation.required_profile(), profile, "{name}");
        assert_eq!(request.operation.action_name(), "scs_sign");
        assert!(request.operation.is_consequential());
        assert_eq!(request.operation.batch_total(), None);
        assert_eq!(format!("{:?}", scs(&request)), "ScsRequest([redacted])");
        assert!(RequesterCard::default().begin(&request).is_none());
        let mut engine = RequesterOperationEngine::new();
        assert!(matches!(
            engine.begin(request.clone()),
            Err(RequesterEngineError::InvalidLocalRequest(_))
        ));
        engine
            .receive(
                request.local_start_ms,
                find(&corpus, "card-status-present-reader-attached"),
            )
            .expect("offer");
        assert!(matches!(
            engine.begin(request.clone()),
            Err(RequesterEngineError::InvalidLocalRequest(_))
        ));
        assert_eq!(engine.session_closed(), None);
        #[cfg(feature = "bindings")]
        assert!(
            refineid_rapp::operation_bridge::RappOperationDescriptor::try_from(&request.operation)
                .is_err()
        );
        for (grants, expected) in [
            (vec![profile], ResultError::UnsupportedParameter),
            (vec![ProfileName::CardStatus], ResultError::Unauthorized),
        ] {
            let mut proxy = ProxyOperationEngine::new(grants);
            let dispatch = proxy
                .receive(TypedMessage::OperationRequest(request.clone()))
                .expect("valid request");
            assert!(
                matches!(dispatch, ProxyDispatch::Send(TypedMessage::OperationResult(result))
                if result.operation_id == request.operation_id && result.status == ResultStatus::Rejected
                && result.error == Some(expected)),
                "{name}"
            );
            assert_eq!(proxy.session_closed(), None);
        }
    }
}

#[test]
fn scs_checks_signature_width_and_cannot_release_an_unbound_result() {
    let corpus = corpus();
    let request = expect_request(find(&corpus, "request-scs-begin-authentication"));
    let other = expect_request(find(&corpus, "request-scs-begin-signature"));
    let mut result = expect_result(find(&corpus, "result-completed-signature"));
    let deadline = request.local_start_ms + AGREEMENT_MS;
    assert_eq!(request.local_deadline_ms(u64::MAX), Ok(deadline));
    assert!(
        result
            .validate_for(result.operation_id, &other.operation)
            .is_err()
    );
    assert!(
        result
            .validate_for(request.operation_id, &request.operation)
            .is_err()
    );
    result.operation_id = request.operation_id;
    result
        .validate_for(request.operation_id, &request.operation)
        .expect("P-256 signature");
    assert!(matches!(
        result
            .response
            .as_ref()
            .expect("response")
            .typed_for(&request.operation),
        Ok(CardOperationResult::Signature(_))
    ));
    let mut engine = RequesterOperationEngine::new();
    assert!(engine.begin(request.clone()).is_err());
    engine
        .receive(
            request.local_start_ms,
            find(&corpus, "card-status-absent-reader-attached"),
        )
        .expect("withdrawal");
    assert_eq!(
        engine.receive(deadline, TypedMessage::OperationResult(result)),
        Ok(RequesterDispatch::Ignored(request.operation_id))
    );
}

#[test]
fn both_begin_fields_fit_one_frame_at_their_independent_limits() {
    let corpus = corpus();
    let mut request = expect_request(find(&corpus, "request-scs-begin-authentication"));
    let mut fields = scs(&request).fields().clone();
    let mut service = b"e30.e30.".to_vec();
    service.resize(EVIDENCE_LIMIT, b'-');
    let mut input = b"e30.".to_vec();
    input.resize(EVIDENCE_LIMIT, b'_');
    let mut begin = |service_request, signing_input| {
        fields.digest = Sha256::digest(&signing_input).to_vec();
        fields.form = ScsForm::Begin {
            service_request,
            signing_input,
        };
        ScsRequest::reconstruct(fields.clone())
    };
    request.operation =
        CardOperation::ScsSign(begin(service.clone(), input.clone()).expect("at limits"));
    let envelope = Envelope::reconstruct(
        MessageType::OperationRequest,
        SESSION_ID,
        u64::MAX,
        request.to_wire_body().expect("body"),
    )
    .expect("valid envelope");
    let encoded = envelope.encode().expect("fits one frame");
    assert_eq!(Envelope::decode(&encoded), Ok(envelope));
    let mut oversized = service.clone();
    oversized.extend_from_slice(b"AAAA");
    assert!(begin(oversized, input.clone()).is_err());
    input.extend_from_slice(b"AAAA");
    assert!(begin(service, input).is_err());
}

#[test]
fn challenge_nonce_limit_is_inclusive() {
    let corpus = corpus();
    let request = expect_request(find(&corpus, "request-scs-challenge"));
    for size in [NONCE_LIMIT, NONCE_LIMIT + 1] {
        let mut fields = scs(&request).fields().clone();
        let nonce = vec![b'~'; size];
        fields.digest = Sha512::new()
            .chain_update(fields.origin.as_str())
            .chain_update(b";")
            .chain_update(&nonce)
            .finalize()
            .to_vec();
        fields.form = ScsForm::Challenge { nonce };
        assert_eq!(ScsRequest::reconstruct(fields).is_ok(), size == NONCE_LIMIT);
    }
}
