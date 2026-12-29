// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

mod scs;

use std::collections::BTreeMap;

use refineid_rapp::{
    CardKeyProfile, CardOperation, CardOperationError, CardOperationResult, ContainedFiles,
    Envelope, GrantsHash, MessageType, OperationRequest, OperationRequestRefusal, ProfileName,
    RequestError, ResultError, SESSION_ID_SIZE, SessionId, SignatureAlgorithm, TransportProfile,
    TypedMessage, WireError, WireValue, encode_deterministic_cbor,
};
use sha2::{Digest, Sha256};

use super::{
    Corpus, FrameBoundVector, Vector, corpus, decode, expect_pairing_hello, expect_request,
    expect_result, find, identifier, message_type,
};

/// The letter that pads a frame-bound entry to its length.
const ENTRY_PADDING: char = 'x';

#[test]
fn a_batch_carries_its_documents_and_signatures_in_order() {
    let corpus = corpus();
    let request = expect_request(find(&corpus, "request-batch-sign-documents"));
    let (document_names, key_profile, algorithm, digests) = match &request.operation {
        CardOperation::BatchSignDocuments {
            document_names,
            key_profile,
            algorithm,
            digests,
        } => Some((document_names, key_profile, algorithm, digests)),
        _ => None,
    }
    .expect("the batch request names a batch");
    assert_eq!(
        document_names
            .iter()
            .map(refineid_rapp::DisplayText::as_str)
            .collect::<Vec<_>>(),
        vec!["Contract.pdf", "Annex.pdf"]
    );
    assert_eq!(*key_profile, CardKeyProfile::EcdsaP256);
    assert_eq!(*algorithm, SignatureAlgorithm::EcdsaSha256);
    assert_eq!(digests.len(), document_names.len());

    let completed = expect_result(find(&corpus, "result-completed-batch-signatures"));
    completed
        .validate_for(completed.operation_id, &request.operation)
        .expect("the completed batch answers the batch");
    let signatures = match completed
        .response
        .as_ref()
        .expect("a completed batch carries signatures")
        .typed_for(&request.operation)
    {
        Ok(CardOperationResult::Signatures(signatures)) => Some(signatures),
        _ => None,
    }
    .expect("the completed batch reads as signatures");
    assert_eq!(signatures.len(), digests.len());
}

#[test]
fn a_package_carries_its_name_and_every_file_in_order() {
    let corpus = corpus();
    let request = expect_request(find(&corpus, "request-sign-document-package"));
    let (document_name, files, key_profile, algorithm) = match &request.operation {
        CardOperation::SignDocument {
            document_name,
            contained_files: Some(files),
            key_profile,
            algorithm,
            ..
        } => Some((document_name, files, key_profile, algorithm)),
        _ => None,
    }
    .expect("the package request names a package");
    assert_eq!(document_name.as_str(), corpus.fixed_inputs.package_name);
    assert_eq!(files.names(), corpus.fixed_inputs.package_files.as_slice());
    assert_eq!(*key_profile, CardKeyProfile::Rsa2048);
    assert_eq!(*algorithm, SignatureAlgorithm::RsaPkcs1Sha256);

    let single = expect_request(find(&corpus, "request-sign-document"));
    assert!(matches!(
        single.operation,
        CardOperation::SignDocument {
            contained_files: None,
            ..
        }
    ));
}

/// Entry `index` of a frame-bound vector, by its rule.
fn frame_bound_entry(vector: &FrameBoundVector, index: usize) -> String {
    let mut entry = format!("{index:0width$}", width = vector.entry_index_digits);
    while entry.len() < vector.entry_bytes {
        entry.push(ENTRY_PADDING);
    }
    entry
}

/// The package request of a frame-bound vector with `count` entries, built
/// without the admission check so that the refused one can be measured.
fn frame_bound_request(
    corpus: &Corpus,
    vector: &FrameBoundVector,
    count: usize,
) -> OperationRequest {
    let inputs = &corpus.fixed_inputs;
    OperationRequest {
        operation_id: identifier(&inputs.operation_id_request),
        profile: ProfileName::DocumentSigning,
        local_start_ms: inputs.local_start_ms,
        expires_after_ms: inputs.expires_after_ms,
        operation: CardOperation::SignDocument {
            document_name: refineid_rapp::DisplayText::reconstruct(vector.document_name.clone())
                .expect("corpus document name is valid display text"),
            contained_files: Some(
                ContainedFiles::reconstruct(
                    (0..count)
                        .map(|index| frame_bound_entry(vector, index))
                        .collect(),
                )
                .expect("the entries are usable names"),
            ),
            key_profile: CardKeyProfile::Rsa2048,
            algorithm: SignatureAlgorithm::RsaPkcs1Sha256,
            digest: hex::decode(&inputs.digest_sha256).expect("valid hex"),
        },
    }
}

/// The `operation.request` body of `request` as the wire carries it.
fn wire_body(request: &OperationRequest) -> BTreeMap<String, WireValue> {
    let (action, context, payload) = request.wire_parts();
    let mut body = BTreeMap::new();
    body.insert(
        "operation_id".into(),
        WireValue::Bytes(request.operation_id.as_bytes().to_vec()),
    );
    body.insert(
        "profile".into(),
        WireValue::Text(request.profile.as_str().to_owned()),
    );
    body.insert("action".into(), WireValue::Text(action.to_owned()));
    body.insert(
        "expires_after_ms".into(),
        WireValue::Unsigned(request.expires_after_ms),
    );
    body.insert("context".into(), WireValue::Map(context));
    body.insert("payload".into(), WireValue::Map(payload));
    body
}

/// The envelope of `body` at the widest sequence with a zero session.
fn widest_envelope(body: BTreeMap<String, WireValue>) -> Result<Vec<u8>, WireError> {
    Envelope::reconstruct(
        MessageType::OperationRequest,
        SessionId::from_array([u8::MIN; SESSION_ID_SIZE]),
        u64::MAX,
        body,
    )?
    .encode()
}

#[test]
fn the_smallest_package_over_one_frame_is_refused_and_one_fewer_admitted() {
    let corpus = corpus();
    assert_eq!(corpus.rejected_by_frame_bound.len(), 1);
    for vector in &corpus.rejected_by_frame_bound {
        assert_eq!(vector.name, "request-sign-document-package-over-one-frame");
        assert_eq!(
            message_type(&vector.message_type),
            MessageType::OperationRequest
        );
        assert_eq!(
            vector.frame_plaintext_limit,
            refineid_rapp::MAX_FRAME_PLAINTEXT
        );

        let refused = frame_bound_request(&corpus, vector, vector.smallest_refused_count);
        let body = wire_body(&refused);
        let digest = Sha256::digest(
            encode_deterministic_cbor(&WireValue::Map(body.clone())).expect("the body encodes"),
        );
        assert_eq!(hex::encode(digest), vector.refused_body_sha256_hex);
        assert_eq!(
            widest_envelope(body.clone()),
            Err(WireError::OversizedPlaintext {
                got: vector.refused_envelope_length
            })
        );
        assert_eq!(
            refused.validate(),
            Err(CardOperationError::PackageTooLarge),
            "the requester refuses the package before sending"
        );
        assert_eq!(
            OperationRequest::from_wire_body(body, corpus.fixed_inputs.local_start_ms),
            Err(RequestError::Refused(OperationRequestRefusal {
                operation_id: refused.operation_id,
                error: ResultError::UnsupportedParameter,
            })),
            "the custodian refuses it at admission"
        );

        let admitted = frame_bound_request(&corpus, vector, vector.smallest_refused_count - 1);
        let body = wire_body(&admitted);
        assert_eq!(
            widest_envelope(body.clone()).map(|bytes| bytes.len()),
            Ok(vector.admitted_envelope_length)
        );
        assert_eq!(admitted.validate(), Ok(()));
        assert_eq!(
            OperationRequest::from_wire_body(body, corpus.fixed_inputs.local_start_ms)
                .map(|request| request.operation),
            Ok(admitted.operation)
        );
    }
}

#[test]
fn every_refused_request_is_answered_with_its_rejection() {
    let corpus = corpus();
    assert!(!corpus.refused.is_empty());
    let request_id = identifier(&corpus.fixed_inputs.operation_id_request);
    for refused in &corpus.refused {
        assert_eq!(refused.error, "unsupported_parameter", "{}", refused.name);
        let vector = Vector {
            name: refused.name.clone(),
            message_type: refused.message_type.clone(),
            body_hex: refused.body_hex.clone(),
        };
        assert_eq!(
            decode(&vector, &corpus.fixed_inputs),
            Ok(TypedMessage::OperationRequestRefused(
                OperationRequestRefusal {
                    operation_id: request_id,
                    error: ResultError::UnsupportedParameter,
                }
            )),
            "{}",
            refused.name
        );
    }
}

#[test]
fn pairing_and_session_bodies_decode_to_their_fixed_inputs() {
    let corpus = corpus();
    let expected_profiles: Vec<ProfileName> = corpus
        .fixed_inputs
        .granted_profiles
        .iter()
        .map(|name| ProfileName::parse(name).expect("registered profile"))
        .collect();

    let custodian_hello = expect_pairing_hello(find(&corpus, "pairing-hello-custodian"));
    assert_eq!(
        hex::encode(custodian_hello.parameters.offer_hash),
        corpus.fixed_inputs.offer_hash
    );
    assert_eq!(
        custodian_hello.parameters.transport_profile,
        TransportProfile::Stream.name()
    );
    assert_eq!(
        custodian_hello.display_name.as_str(),
        corpus.fixed_inputs.display_name
    );
    assert_eq!(
        custodian_hello.platform.as_str(),
        corpus.fixed_inputs.platform
    );
    assert_eq!(custodian_hello.requested_profiles, None);

    let requester_hello = expect_pairing_hello(find(&corpus, "pairing-hello-requester"));
    assert_eq!(
        requester_hello.parameters.transport_profile,
        TransportProfile::Ble.name()
    );
    assert_eq!(
        requester_hello.requested_profiles,
        Some(expected_profiles.clone())
    );

    let confirm = match find(&corpus, "pairing-confirm") {
        TypedMessage::PairingConfirm(confirm) => Some(confirm),
        _ => None,
    }
    .expect("pairing-confirm must decode as PairingConfirm");
    assert_eq!(confirm.granted_profiles, expected_profiles);

    let abort = match find(&corpus, "pairing-abort") {
        TypedMessage::PairingAbort(abort) => Some(abort),
        _ => None,
    }
    .expect("pairing-abort must decode as PairingAbort");
    assert_eq!(abort.reason.as_str(), corpus.fixed_inputs.abort_reason);

    let ready = match find(&corpus, "session-ready") {
        TypedMessage::SessionReady(ready) => Some(ready),
        _ => None,
    }
    .expect("session-ready must decode as SessionReady");
    assert_eq!(
        ready.parameters.grants_hash,
        GrantsHash::reconstruct(&hex::decode(&corpus.fixed_inputs.grants_hash).expect("hex"))
            .expect("grants hash")
    );
    assert_eq!(hex::encode(ready.nonce), corpus.fixed_inputs.session_nonce);
    assert_eq!(
        ready.display_name.as_str(),
        corpus.fixed_inputs.display_name
    );

    let hello = match find(&corpus, "session-hello") {
        TypedMessage::SessionHello(hello) => Some(hello),
        _ => None,
    }
    .expect("session-hello must decode as SessionHello");
    assert_eq!(
        hello.display_name.as_str(),
        corpus.fixed_inputs.display_name
    );

    let ping = match find(&corpus, "liveness-ping") {
        TypedMessage::LivenessPing(ping) => Some(ping),
        _ => None,
    }
    .expect("liveness-ping must decode as LivenessPing");
    assert_eq!(
        hex::encode(ping.challenge.as_bytes()),
        corpus.fixed_inputs.liveness_challenge
    );

    let pong = match find(&corpus, "liveness-pong") {
        TypedMessage::LivenessPong(pong) => Some(pong),
        _ => None,
    }
    .expect("liveness-pong must decode as LivenessPong");
    assert_eq!(
        hex::encode(pong.challenge.as_bytes()),
        corpus.fixed_inputs.liveness_challenge
    );
}
