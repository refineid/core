// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CardOperationResult, OperationId, OperationRequest, ProtocolErrorMessage, RequesterDispatch,
    RequesterEngineError, RequesterOperationEngine, ResultError, ResultStatus, TypedMessage,
};
use crate::{
    CardInspection, CardOperation, OPERATION_ID_SIZE, OperationResultMessage, ProfileName,
    ProxyFailure,
};

const START_MS: u64 = 1_000;
const LIFETIME_MS: u64 = 5_000;
const SECOND_REQUEST_ID_BYTE: u8 = 2;
const FOREIGN_OPERATION_ID_BYTE: u8 = 9;
const SAMPLE_ATR_BYTES: &[u8] = &[1, 2, 3];

fn inspection_request(byte: u8) -> OperationRequest {
    OperationRequest::reconstruct(
        OperationId::from_array([byte; OPERATION_ID_SIZE]),
        ProfileName::CardStatus,
        START_MS,
        LIFETIME_MS,
        CardOperation::InspectCard,
    )
    .expect("registered card-status request")
}

#[test]
fn one_operation_is_live_at_a_time() {
    let mut engine = RequesterOperationEngine::new();
    engine.begin(inspection_request(1)).expect("first");
    assert_eq!(
        engine.begin(inspection_request(SECOND_REQUEST_ID_BYTE)),
        Err(RequesterEngineError::LiveOperation)
    );
}

#[test]
fn a_completed_result_ends_the_operation() {
    let mut engine = RequesterOperationEngine::new();
    let request = inspection_request(1);
    engine.begin(request.clone()).expect("begin");
    let answer = CardOperationResult::Inspection(CardInspection {
        answer_to_reset: SAMPLE_ATR_BYTES.to_vec(),
    });
    let dispatch = engine
        .receive(
            START_MS,
            TypedMessage::OperationResult(OperationResultMessage::completed(
                request.operation_id,
                &answer,
            )),
        )
        .expect("result");
    assert_eq!(
        dispatch,
        RequesterDispatch::Completed {
            operation_id: request.operation_id,
            result: answer,
        }
    );
    assert_eq!(
        engine.begin(request),
        Err(RequesterEngineError::DuplicateLocalOperationId)
    );
}

#[test]
fn a_failure_result_ends_the_operation_with_its_error() {
    let mut engine = RequesterOperationEngine::new();
    let request = inspection_request(1);
    engine.begin(request.clone()).expect("begin");
    assert_eq!(
        engine
            .receive(
                START_MS,
                TypedMessage::OperationResult(OperationResultMessage::failure(
                    request.operation_id,
                    ProxyFailure::UserDenied
                ))
            )
            .expect("result"),
        RequesterDispatch::Ended {
            operation_id: request.operation_id,
            status: ResultStatus::Rejected,
            error: ResultError::UserCancelled,
        }
    );
    engine
        .begin(inspection_request(SECOND_REQUEST_ID_BYTE))
        .expect("a new one may start");
}

#[test]
fn busy_refuses_the_live_request() {
    let mut engine = RequesterOperationEngine::new();
    let request = inspection_request(1);
    engine.begin(request.clone()).expect("begin");
    assert_eq!(
        engine
            .receive(
                START_MS,
                TypedMessage::Error(ProtocolErrorMessage::busy(request.operation_id))
            )
            .expect("error"),
        RequesterDispatch::Refused {
            operation_id: request.operation_id,
            error: ResultError::Busy,
        }
    );
}

#[test]
fn a_result_for_another_operation_is_ignored() {
    let mut engine = RequesterOperationEngine::new();
    engine.begin(inspection_request(1)).expect("begin");
    let other = OperationId::from_array([FOREIGN_OPERATION_ID_BYTE; OPERATION_ID_SIZE]);
    assert_eq!(
        engine
            .receive(
                START_MS,
                TypedMessage::OperationResult(OperationResultMessage::failure(
                    other,
                    ProxyFailure::UserDenied
                ))
            )
            .expect("result"),
        RequesterDispatch::Ignored(other)
    );
}

#[test]
fn closing_the_session_loses_the_live_operation() {
    let mut engine = RequesterOperationEngine::new();
    let request = inspection_request(1);
    engine.begin(request.clone()).expect("begin");
    assert_eq!(engine.session_closed(), Some(request.operation_id));
    assert_eq!(engine.session_closed(), None);
}
