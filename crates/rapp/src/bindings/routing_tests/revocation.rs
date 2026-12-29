// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CREATED_AT_MS, CUSTODIAN_BYTE, CUSTODIAN_NAME, DIGEST_BYTE, LIFETIME_MS, NONCE_BYTE, NOW_MS,
    PAIR_BYTE, REQUESTER_BYTE, REQUESTER_NAME, SHA256_DIGEST_SIZE, assert_echoed, authenticating,
    custodian_record, established_with, frame, granted_custodian_record, granted_requester_record,
    nonce, operation_id, record, vault,
};
use crate::bindings::RappBindingError;
use crate::operation_bridge::{
    RappBridgeAction, RappBridgeActionKind, RappCardKeyProfile, RappCardReader, RappCloseReason,
    RappOperationBridge, RappSignatureAlgorithm,
};
use crate::{EndpointRole, LIVENESS_CHALLENGE_SIZE};

const DOCUMENT_NAME: &str = "contract.pdf";
/// Opaque signature bytes; the custodian relays what the card makes.
const SIGNATURE_BYTE: u8 = 0x5e;
/// ECDSA P-256 `r || s` on the wire (RAPP section 9.2).
const ECDSA_P256_SIGNATURE_SIZE: usize = 64;

/// The custodian admitted a document signature and awaits the
/// holder's PIN 2.
fn awaiting_signature_approval(requester: &RappOperationBridge, custodian: &RappOperationBridge) {
    let request = frame(
        requester
            .begin_sign_document(
                operation_id(),
                DOCUMENT_NAME.to_owned(),
                None,
                RappCardKeyProfile::EcdsaP256,
                RappSignatureAlgorithm::EcdsaSha256,
                vec![DIGEST_BYTE; SHA256_DIGEST_SIZE],
                NOW_MS,
                LIFETIME_MS,
            )
            .expect("requester asks"),
    );
    assert_eq!(
        custodian
            .receive_frame(request, NOW_MS)
            .expect("custodian admits")
            .kind,
        RappBridgeActionKind::InspectPrerequisites
    );
    assert_eq!(
        custodian
            .prerequisites_complete(operation_id(), NOW_MS)
            .expect("the signature has the card")
            .kind,
        RappBridgeActionKind::AwaitUserApproval
    );
}

/// `action` is the sealed `pairing_revoked` close, and the peer
/// reads it as the end of the session.
fn assert_pairing_revoked_close(action: RappBridgeAction, peer: &RappOperationBridge) {
    assert_eq!(action.close_reason, Some(RappCloseReason::PairingRevoked));
    assert!(action.close_session_after_send);
    let closed = peer
        .receive_frame(frame(action), NOW_MS)
        .expect("the peer reads the close");
    assert_echoed(&closed);
    assert_eq!(closed.close_reason, Some(RappCloseReason::PairingRevoked));
}

fn challenge() -> Vec<u8> {
    vec![NONCE_BYTE; LIVENESS_CHALLENGE_SIZE]
}

#[test]
fn a_revoke_between_ready_and_established_establishes_nothing() {
    let requester_record = record(
        REQUESTER_BYTE,
        CUSTODIAN_BYTE,
        PAIR_BYTE,
        EndpointRole::Requester,
    );
    let (requester, custodian) = authenticating(&requester_record, &custodian_record());
    let ready = custodian
        .send_ready(nonce(), CUSTODIAN_NAME.to_owned())
        .expect("custodian sends ready");
    requester
        .receive_ready(ready, NOW_MS, REQUESTER_NAME.to_owned())
        .expect("the hello leaves while the record serves");
    requester_record
        .revoke(vault(), CREATED_AT_MS)
        .expect("revoke");
    assert!(
        matches!(
            requester.enter_established(),
            Err(RappBindingError::WrongPhase)
        ),
        "a record revoked after its hello never establishes the session"
    );
}

#[test]
fn an_approval_after_revoke_closes_with_pairing_revoked() {
    let custodian_record = granted_custodian_record();
    let (requester, custodian) = established_with(&granted_requester_record(), &custodian_record);
    awaiting_signature_approval(&requester, &custodian);
    custodian_record
        .revoke(vault(), CREATED_AT_MS)
        .expect("revoke");
    let action = custodian
        .approve(operation_id(), NOW_MS)
        .expect("the approval is answered");
    assert_eq!(action.operation_id, Some(operation_id()));
    assert!(!action.card_exchange_continues);
    assert_pairing_revoked_close(action, &requester);
    assert_eq!(
        custodian
            .poll_liveness(NOW_MS, challenge())
            .expect("the session waits for the echo")
            .kind,
        RappBridgeActionKind::NoAction
    );
    custodian.close_session().expect("the wait ends");
    assert_eq!(
        custodian
            .poll_liveness(NOW_MS, challenge())
            .expect("the session stays closed")
            .kind,
        RappBridgeActionKind::SessionClosed
    );
}

#[test]
fn a_request_on_a_revoked_pairing_is_answered_with_the_close() {
    let custodian_record = granted_custodian_record();
    let (requester, custodian) = established_with(&granted_requester_record(), &custodian_record);
    let request = frame(
        requester
            .begin_read_certificate(operation_id(), false, NOW_MS, LIFETIME_MS)
            .expect("requester asks"),
    );
    custodian_record
        .revoke(vault(), CREATED_AT_MS)
        .expect("revoke");
    let action = custodian
        .receive_frame(request, NOW_MS)
        .expect("the request is answered");
    assert_eq!(action.kind, RappBridgeActionKind::SendFrame);
    assert_pairing_revoked_close(action, &requester);
}

#[test]
fn a_batch_signature_on_a_revoked_pairing_is_not_recorded() {
    let custodian_record = granted_custodian_record();
    let (requester, custodian) = established_with(&granted_requester_record(), &custodian_record);
    let request = frame(
        requester
            .begin_batch_sign_documents(
                operation_id(),
                vec![DOCUMENT_NAME.to_owned()],
                RappCardKeyProfile::EcdsaP256,
                RappSignatureAlgorithm::EcdsaSha256,
                vec![vec![DIGEST_BYTE; SHA256_DIGEST_SIZE]],
                NOW_MS,
                LIFETIME_MS,
            )
            .expect("requester asks"),
    );
    custodian
        .receive_frame(request, NOW_MS)
        .expect("custodian admits");
    custodian
        .prerequisites_complete(operation_id(), NOW_MS)
        .expect("the batch has the card");
    assert_eq!(
        custodian
            .approve(operation_id(), NOW_MS)
            .expect("approval")
            .kind,
        RappBridgeActionKind::ExecuteCardCommand
    );
    custodian_record
        .revoke(vault(), CREATED_AT_MS)
        .expect("revoke");
    assert!(matches!(
        custodian.record_batch_signature(
            operation_id(),
            vec![SIGNATURE_BYTE; ECDSA_P256_SIGNATURE_SIZE]
        ),
        Err(RappBindingError::WrongPhase)
    ));
    let action = custodian
        .poll_liveness(NOW_MS, challenge())
        .expect("the liveness poll is answered");
    assert_eq!(action.operation_id, Some(operation_id()));
    assert!(action.card_exchange_continues);
    assert_pairing_revoked_close(action, &requester);
}

#[test]
fn a_denial_after_revoke_closes_with_pairing_revoked() {
    let custodian_record = granted_custodian_record();
    let (requester, custodian) = established_with(&granted_requester_record(), &custodian_record);
    awaiting_signature_approval(&requester, &custodian);
    custodian_record
        .revoke(vault(), CREATED_AT_MS)
        .expect("revoke");
    let action = custodian
        .deny(operation_id())
        .expect("the denial is answered");
    assert_eq!(action.operation_id, Some(operation_id()));
    assert!(action.terminal_reason.is_none());
    assert_pairing_revoked_close(action, &requester);
}

#[test]
fn finished_prerequisites_after_revoke_close_with_pairing_revoked() {
    let custodian_record = granted_custodian_record();
    let (requester, custodian) = established_with(&granted_requester_record(), &custodian_record);
    let request = frame(
        requester
            .begin_read_certificate(operation_id(), false, NOW_MS, LIFETIME_MS)
            .expect("requester asks"),
    );
    assert_eq!(
        custodian
            .receive_frame(request, NOW_MS)
            .expect("custodian admits")
            .kind,
        RappBridgeActionKind::InspectPrerequisites
    );
    custodian_record
        .revoke(vault(), CREATED_AT_MS)
        .expect("revoke");
    let action = custodian
        .prerequisites_complete(operation_id(), NOW_MS)
        .expect("the prerequisites are answered");
    assert_eq!(action.kind, RappBridgeActionKind::SendFrame);
    assert!(!action.card_exchange_continues);
    assert_pairing_revoked_close(action, &requester);
}

#[test]
fn a_requester_receiving_on_a_revoked_pairing_closes_with_pairing_revoked() {
    let requester_record = granted_requester_record();
    let (requester, custodian) = established_with(&requester_record, &granted_custodian_record());
    let status = frame(
        custodian
            .report_card_status(
                None,
                RappCardReader::Absent,
                crate::RappSigningAvailability::Unavailable,
                false,
                crate::RappCardTravel::Unavailable,
            )
            .expect("custodian reports its card"),
    );
    requester_record
        .revoke(vault(), CREATED_AT_MS)
        .expect("revoke");
    let action = requester
        .receive_frame(status, NOW_MS)
        .expect("the frame is answered");
    assert_eq!(action.kind, RappBridgeActionKind::SendFrame);
    assert_pairing_revoked_close(action, &custodian);
}

#[test]
fn a_requester_cannot_begin_an_operation_on_a_revoked_pairing() {
    let requester_record = granted_requester_record();
    let (requester, custodian) = established_with(&requester_record, &granted_custodian_record());
    requester_record
        .revoke(vault(), CREATED_AT_MS)
        .expect("revoke");
    let action = requester
        .begin_inspect_card(operation_id(), NOW_MS, LIFETIME_MS)
        .expect("the request is answered");
    assert_eq!(action.kind, RappBridgeActionKind::SendFrame);
    assert_eq!(action.operation_id, None);
    assert_pairing_revoked_close(action, &custodian);
}
