// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::RequesterSessionEnd;
use crate::CloseReason;

#[test]
fn every_close_reason_has_its_treatment() {
    let cases = [
        (
            Some(CloseReason::PairingRevoked),
            RequesterSessionEnd::Revoked,
        ),
        (
            Some(CloseReason::ServiceWithdrawn),
            RequesterSessionEnd::Withdrawn,
        ),
        (
            Some(CloseReason::CardUnavailable),
            RequesterSessionEnd::Withdrawn,
        ),
        (
            Some(CloseReason::ProtocolViolation),
            RequesterSessionEnd::Violation,
        ),
        (Some(CloseReason::Normal), RequesterSessionEnd::Loss),
        (Some(CloseReason::Complete), RequesterSessionEnd::Loss),
        (Some(CloseReason::UserDisconnect), RequesterSessionEnd::Loss),
        (Some(CloseReason::Policy), RequesterSessionEnd::Loss),
        (Some(CloseReason::Shutdown), RequesterSessionEnd::Loss),
        (None, RequesterSessionEnd::Loss),
    ];
    for (reason, expected) in cases {
        assert_eq!(
            RequesterSessionEnd::of_received_close(reason),
            expected,
            "{reason:?}"
        );
    }
    assert_eq!(
        RequesterSessionEnd::of_detected_violation(),
        RequesterSessionEnd::Violation
    );
}

#[test]
fn only_a_loss_redials_and_only_revocation_and_withdrawal_drop_at_once() {
    assert!(RequesterSessionEnd::Loss.redials());
    assert!(!RequesterSessionEnd::Violation.redials());
    assert!(!RequesterSessionEnd::Withdrawn.redials());
    assert!(!RequesterSessionEnd::Revoked.redials());
    assert!(RequesterSessionEnd::Revoked.withdraws_identity_at_once());
    assert!(RequesterSessionEnd::Withdrawn.withdraws_identity_at_once());
    assert!(!RequesterSessionEnd::Violation.withdraws_identity_at_once());
    assert!(!RequesterSessionEnd::Loss.withdraws_identity_at_once());
}
