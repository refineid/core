// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CardStatusMessage, MAX_SEEN_OPERATION_IDS, OperationId, OperationRequest,
    OperationResultMessage, ProfileName, ProtocolErrorMessage, ProxyDispatch, ProxyEngineError,
    ProxyFailure, ProxyOperationEngine, ProxySessionCloseAction, ProxyViolation, ResultStatus,
    TypedMessage, UserApproval,
};
use crate::{
    CardOperation, CardPresence, CardReader, OPERATION_ID_SIZE, OperationRequestRefusal,
    ResultError,
};

const START_MS: u64 = 1_000;
const LIFETIME_MS: u64 = 5_000;
const MAXIMUM_LIFETIME_MS: u64 = 300_000;
const SECOND_REQUEST_ID_BYTE: u8 = 2;
const REFUSED_REQUEST_ID_BYTE: u8 = 3;

fn inspection_request(byte: u8) -> OperationRequest {
    inspection_request_for(OperationId::from_array([byte; OPERATION_ID_SIZE]))
}

fn inspection_request_for(operation_id: OperationId) -> OperationRequest {
    OperationRequest::reconstruct(
        operation_id,
        ProfileName::CardStatus,
        START_MS,
        LIFETIME_MS,
        CardOperation::InspectCard,
    )
    .expect("registered card-status request")
}

/// The `index`-th of a run of distinct identifiers.
fn numbered_operation_id(index: usize) -> OperationId {
    let mut bytes = [0; OPERATION_ID_SIZE];
    bytes[..size_of::<usize>()].copy_from_slice(&index.to_be_bytes());
    OperationId::from_array(bytes)
}

/// An engine that has refused `MAX_SEEN_OPERATION_IDS` distinct requests
/// as unauthorized, so its memory of identifiers is full.
fn engine_with_full_memory() -> ProxyOperationEngine {
    let mut engine = ProxyOperationEngine::new(Vec::new());
    for index in 0..MAX_SEEN_OPERATION_IDS {
        let result = sent_result(
            engine
                .receive(TypedMessage::OperationRequest(inspection_request_for(
                    numbered_operation_id(index),
                )))
                .expect("refused, not a violation"),
        );
        assert_eq!(result.error, Some(ResultError::Unauthorized));
    }
    engine
}

fn sent_error(dispatch: ProxyDispatch) -> ProtocolErrorMessage {
    match dispatch {
        ProxyDispatch::Send(TypedMessage::Error(error)) => Some(error),
        _ => None,
    }
    .expect("expected an error")
}

fn sent_result(dispatch: ProxyDispatch) -> OperationResultMessage {
    match dispatch {
        ProxyDispatch::Send(TypedMessage::OperationResult(result)) => Some(result),
        _ => None,
    }
    .expect("expected a result")
}

#[test]
fn an_ungranted_profile_is_answered_unauthorized() {
    let mut engine = ProxyOperationEngine::new(vec![ProfileName::Authentication]);
    let request = inspection_request(1);
    let result = sent_result(
        engine
            .receive(TypedMessage::OperationRequest(request))
            .expect("dispatch"),
    );
    assert_eq!(result.error, Some(ResultError::Unauthorized));
}

#[test]
fn a_second_request_while_one_is_live_is_busy() {
    let mut engine = ProxyOperationEngine::new(vec![ProfileName::CardStatus]);
    assert!(matches!(
        engine.receive(TypedMessage::OperationRequest(inspection_request(1))),
        Ok(ProxyDispatch::InspectPrerequisites(_))
    ));
    let second = inspection_request(SECOND_REQUEST_ID_BYTE);
    assert_eq!(
        sent_error(
            engine
                .receive(TypedMessage::OperationRequest(second.clone()))
                .expect("dispatch")
        ),
        ProtocolErrorMessage::busy(second.operation_id)
    );
}

#[test]
fn an_identifier_is_used_once_per_session() {
    let mut engine = ProxyOperationEngine::new(vec![ProfileName::CardStatus]);
    let request = inspection_request(1);
    engine
        .receive(TypedMessage::OperationRequest(request.clone()))
        .expect("admitted");
    engine
        .finish_failure(request.operation_id, ProxyFailure::UserDenied)
        .expect("ended");
    assert_eq!(
        sent_error(
            engine
                .receive(TypedMessage::OperationRequest(request.clone()))
                .expect("dispatch")
        ),
        ProtocolErrorMessage::duplicate(request.operation_id)
    );
}

#[test]
fn the_seen_set_is_bounded() {
    let mut engine = engine_with_full_memory();
    assert_eq!(
        engine
            .receive(TypedMessage::OperationRequest(inspection_request_for(
                numbered_operation_id(MAX_SEEN_OPERATION_IDS),
            )))
            .expect_err("violation"),
        ProxyEngineError::AuthenticatedProtocolViolation(ProxyViolation::OperationMemoryExhausted)
    );
}

#[test]
fn a_refusal_relay_past_the_bound_is_a_violation() {
    let mut engine = engine_with_full_memory();
    assert_eq!(
        engine
            .receive(TypedMessage::OperationRequestRefused(
                OperationRequestRefusal {
                    operation_id: numbered_operation_id(MAX_SEEN_OPERATION_IDS),
                    error: ResultError::InvalidLifetime,
                },
            ))
            .expect_err("violation"),
        ProxyEngineError::AuthenticatedProtocolViolation(ProxyViolation::OperationMemoryExhausted)
    );
}

#[test]
fn a_duplicate_is_still_reported_at_the_bound() {
    let mut engine = engine_with_full_memory();
    let seen = numbered_operation_id(MAX_SEEN_OPERATION_IDS - 1);
    assert_eq!(
        sent_error(
            engine
                .receive(TypedMessage::OperationRequest(inspection_request_for(seen)))
                .expect("dispatch")
        ),
        ProtocolErrorMessage::duplicate(seen)
    );
}

#[test]
fn session_close_resets_the_seen_bound() {
    let mut engine = engine_with_full_memory();
    assert_eq!(engine.session_closed(), None);
    let result = sent_result(
        engine
            .receive(TypedMessage::OperationRequest(inspection_request_for(
                numbered_operation_id(MAX_SEEN_OPERATION_IDS),
            )))
            .expect("admitted to the duplicate check"),
    );
    assert_eq!(result.error, Some(ResultError::Unauthorized));
}

#[test]
fn a_refused_request_is_answered_with_its_error() {
    let mut engine = ProxyOperationEngine::new(vec![ProfileName::CardStatus]);
    let operation_id = OperationId::from_array([REFUSED_REQUEST_ID_BYTE; OPERATION_ID_SIZE]);
    let result = sent_result(
        engine
            .receive(TypedMessage::OperationRequestRefused(
                OperationRequestRefusal {
                    operation_id,
                    error: ResultError::InvalidLifetime,
                },
            ))
            .expect("dispatch"),
    );
    assert_eq!(result.status, ResultStatus::Rejected);
    assert_eq!(result.error, Some(ResultError::InvalidLifetime));
}

#[test]
fn a_read_skips_consent() {
    let mut engine = ProxyOperationEngine::new(vec![ProfileName::CardStatus]);
    let request = inspection_request(1);
    let operation_id = request.operation_id;
    engine
        .receive(TypedMessage::OperationRequest(request.clone()))
        .expect("admitted");
    let read = match engine
        .prerequisites_complete(operation_id, START_MS, MAXIMUM_LIFETIME_MS)
        .expect("the read has the card")
    {
        ProxyDispatch::ExecuteSafeRead { read, .. } => Some(read),
        _ => None,
    }
    .expect("a read runs without consent");
    assert_eq!(read.operation(), &request.operation);
    assert!(
        engine
            .approve(
                operation_id,
                UserApproval::for_request(&request, START_MS),
                START_MS,
                MAXIMUM_LIFETIME_MS,
            )
            .is_err(),
        "a read has no consent to approve"
    );
}

#[test]
fn an_operation_that_gets_the_card_after_its_deadline_is_cancelled() {
    let mut engine = ProxyOperationEngine::new(vec![ProfileName::CardStatus]);
    let request = inspection_request(1);
    engine
        .receive(TypedMessage::OperationRequest(request.clone()))
        .expect("admitted");
    let late = START_MS + LIFETIME_MS + 1;
    let result = sent_result(
        engine
            .prerequisites_complete(request.operation_id, late, MAXIMUM_LIFETIME_MS)
            .expect("dispatch"),
    );
    assert_eq!(result.status, ResultStatus::Cancelled);
    assert_eq!(result.error, Some(ResultError::OperationExpired));
}

#[test]
fn a_waiting_operation_expires_without_an_approval() {
    let mut engine = ProxyOperationEngine::new(vec![ProfileName::CardStatus]);
    engine
        .receive(TypedMessage::OperationRequest(inspection_request(1)))
        .expect("admitted");
    assert!(
        engine
            .expire_due(START_MS + LIFETIME_MS, MAXIMUM_LIFETIME_MS)
            .expect("poll")
            .is_none()
    );
    let result = sent_result(
        engine
            .expire_due(START_MS + LIFETIME_MS + 1, MAXIMUM_LIFETIME_MS)
            .expect("poll")
            .expect("due"),
    );
    assert_eq!(result.error, Some(ResultError::OperationExpired));
}

#[test]
fn a_requester_sending_custodian_messages_closes_the_session() {
    let mut engine = ProxyOperationEngine::new(vec![ProfileName::CardStatus]);
    assert_eq!(
        engine
            .receive(TypedMessage::CardStatus(CardStatusMessage {
                travel: false,
                card: CardPresence::Absent,
                reader: CardReader::Absent,
            }))
            .expect_err("violation"),
        ProxyEngineError::AuthenticatedProtocolViolation(ProxyViolation::CustodianOnlyMessage)
    );
}

#[test]
fn closing_the_session_ends_every_operation() {
    let mut engine = ProxyOperationEngine::new(vec![ProfileName::CardStatus]);
    let request = inspection_request(1);
    engine
        .receive(TypedMessage::OperationRequest(request.clone()))
        .expect("admitted");
    assert_eq!(
        engine.session_closed(),
        Some(ProxySessionCloseAction::Dropped(request.operation_id))
    );
    assert_eq!(engine.session_closed(), None);
}
