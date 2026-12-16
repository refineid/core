// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::str::FromStr;

use super::{
    CardInspection, CardOperation, CardOperationError, CardOperationResult, ProxyFailure,
    ResultError, ResultResponse, ResultStatus, WireValue,
};

/// The first byte of a direct-convention answer to reset (ISO/IEC 7816-3).
const ANSWER_TO_RESET_BYTE: u8 = 0x3b;
const ANSWER_TO_RESET_SIZE: usize = 20;

#[test]
fn an_inspection_answers_with_the_answer_to_reset_alone() {
    let answer = CardOperationResult::Inspection(CardInspection {
        answer_to_reset: vec![ANSWER_TO_RESET_BYTE; ANSWER_TO_RESET_SIZE],
    });
    let response = ResultResponse::from_result(&answer);
    assert_eq!(
        response
            .fields()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["atr"]
    );
    assert_eq!(response.typed_for(&CardOperation::InspectCard), Ok(answer));
    let mut extended = response.fields().clone();
    extended.insert("supported_profiles".into(), WireValue::Array(Vec::new()));
    assert_eq!(
        ResultResponse { fields: extended }.typed_for(&CardOperation::InspectCard),
        Err(CardOperationError::UnexpectedField)
    );
}

#[test]
fn result_status_wire_labels_bidirectional_round_trip() {
    let cases = [
        (ResultStatus::Completed, "completed"),
        (ResultStatus::Rejected, "rejected"),
        (ResultStatus::Cancelled, "cancelled"),
    ];

    for (status, expected_label) in cases {
        assert_eq!(status.as_str(), expected_label);
        assert_eq!(status.to_string(), expected_label);
        assert_eq!(
            ResultStatus::parse(expected_label).expect("registered status label"),
            status
        );
        assert_eq!(
            ResultStatus::from_str(expected_label).expect("registered status label"),
            status
        );
    }

    assert!(ResultStatus::parse("ambiguous").is_err());
    assert!(ResultStatus::from_str("unknown").is_err());
}

#[test]
fn result_error_wire_labels_bidirectional_round_trip() {
    let cases = [
        (ResultError::Busy, "busy"),
        (ResultError::DuplicateOperation, "duplicate_operation"),
        (ResultError::InvalidLifetime, "invalid_lifetime"),
        (ResultError::OperationExpired, "operation_expired"),
        (ResultError::Unauthorized, "unauthorized"),
        (ResultError::UnsupportedParameter, "unsupported_parameter"),
        (ResultError::UserCancelled, "user_cancelled"),
        (ResultError::RetryFloor, "retry_floor"),
        (ResultError::CardError, "card_error"),
        (ResultError::OperationFailed, "operation_failed"),
    ];

    for (error, expected_label) in cases {
        assert_eq!(error.as_str(), expected_label);
        assert_eq!(error.to_string(), expected_label);
        assert_eq!(ResultError::parse(expected_label), Ok(error));
    }
}

#[test]
fn an_unregistered_error_name_is_malformed() {
    assert!(ResultError::parse("invalid_credential").is_err());
}

#[test]
fn every_proxy_failure_pairs_a_permitted_status_and_error() {
    for failure in [
        ProxyFailure::RequestExpired,
        ProxyFailure::RequestInvalidOrUnsupported,
        ProxyFailure::Unauthorized,
        ProxyFailure::UserDenied,
        ProxyFailure::RetryFloor,
        ProxyFailure::CardError,
        ProxyFailure::OperationFailed,
    ] {
        assert!(failure.error().permits(failure.status()), "{failure:?}");
    }
}
