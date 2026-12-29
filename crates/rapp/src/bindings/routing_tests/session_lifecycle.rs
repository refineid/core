// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Mutex};

use super::{
    CUSTODIAN_NAME, DIGEST_BYTE, LIFETIME_MS, NONCE_BYTE, NOW_MS, REQUESTER_NAME,
    SHA256_DIGEST_SIZE, assert_echoed, authenticating, custodian_record, established,
    established_with, frame, nonce, operation_id, requester_record,
};
use crate::LIVENESS_CHALLENGE_SIZE;
use crate::bindings::{
    RappBindingError, RappPairVault, RappVaultError, rapp_display_name_max_bytes,
};
use crate::operation_bridge::{
    RappBridgeActionKind, RappCardKeyProfile, RappCardReader, RappCloseReason,
    RappRequesterSessionEnd, RappResultKind, RappSignatureAlgorithm, rapp_requester_session_end,
};

/// The requester's name after its user renamed the computer.
const RENAMED_REQUESTER: &str = "macOS - renamed-host";
/// Opaque certificate bytes; the custodian relays what the card holds.
const CERTIFICATE_BYTE: u8 = 0x30;
const CERTIFICATE_SIZE: usize = 64;

/// A vault that keeps the record last written in place, after refusing
/// as many writes as it was told to.
struct ReplacingVault {
    replaced: Mutex<Option<Vec<u8>>>,
    writes_to_refuse: Mutex<usize>,
}

impl ReplacingVault {
    fn shared() -> Arc<Self> {
        Self::refusing(0)
    }

    fn refusing(writes_to_refuse: usize) -> Arc<Self> {
        Arc::new(Self {
            replaced: Mutex::new(None),
            writes_to_refuse: Mutex::new(writes_to_refuse),
        })
    }
}

impl RappPairVault for ReplacingVault {
    fn insert_device_only(&self, _: Vec<u8>, _: Vec<u8>) -> Result<(), RappVaultError> {
        Err(RappVaultError::IdentifierAlreadyUsed)
    }

    fn load_device_only(&self, _: Vec<u8>) -> Result<Option<Vec<u8>>, RappVaultError> {
        Ok(self.replaced.lock().expect("lock").clone())
    }

    fn replace_device_only(&self, _: Vec<u8>, record: Vec<u8>) -> Result<(), RappVaultError> {
        let mut refusals = self.writes_to_refuse.lock().expect("lock");
        if *refusals > 0 {
            *refusals -= 1;
            return Err(RappVaultError::Unavailable);
        }
        drop(refusals);
        *self.replaced.lock().expect("lock") = Some(record);
        Ok(())
    }

    fn revoke_device_only(&self, _: Vec<u8>, _: u64) -> Result<(), RappVaultError> {
        Ok(())
    }

    fn is_revoked(&self, _: Vec<u8>) -> Result<bool, RappVaultError> {
        Ok(false)
    }
}

#[test]
fn only_the_custodian_sends_ready() {
    let (requester, custodian) = authenticating(&requester_record(), &custodian_record());
    assert!(matches!(
        requester.send_ready(nonce(), CUSTODIAN_NAME.to_owned()),
        Err(RappBindingError::WrongPhase)
    ));
    let ready = custodian
        .send_ready(nonce(), CUSTODIAN_NAME.to_owned())
        .expect("custodian sends ready");
    assert!(matches!(
        custodian.receive_ready(ready, NOW_MS, REQUESTER_NAME.to_owned()),
        Err(RappBindingError::WrongPhase)
    ));
}

#[test]
fn the_requester_learns_the_card_and_the_custodians_reader() {
    let (requester, custodian) = established();
    for (certificate, reader) in [
        (None, RappCardReader::Attached),
        (
            Some(vec![CERTIFICATE_BYTE; CERTIFICATE_SIZE]),
            RappCardReader::Attached,
        ),
        (None, RappCardReader::Absent),
        (
            Some(vec![CERTIFICATE_BYTE; CERTIFICATE_SIZE]),
            RappCardReader::Absent,
        ),
    ] {
        let present = certificate.is_some();
        let action = requester
            .receive_frame(
                frame(
                    custodian
                        .report_card_status(
                            certificate,
                            reader,
                            crate::RappSigningAvailability::Unavailable,
                            false,
                            crate::RappCardTravel::Unavailable,
                        )
                        .expect("card status"),
                ),
                NOW_MS,
            )
            .expect("requester reads the card status");
        assert_eq!(action.kind, RappBridgeActionKind::CardStatus);
        assert_eq!(action.card_present, Some(present));
        assert_eq!(action.certificate_fingerprint.is_some(), present);
        assert_eq!(action.card_reader, Some(reader));
    }
}

#[test]
fn a_read_is_served_without_consent() {
    let (requester, custodian) = established();
    requester
        .receive_frame(
            frame(
                custodian
                    .report_card_status(
                        None,
                        RappCardReader::Absent,
                        crate::RappSigningAvailability::Unavailable,
                        false,
                        crate::RappCardTravel::Unavailable,
                    )
                    .expect("card status"),
            ),
            NOW_MS,
        )
        .expect("requester reads the card status");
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
    assert_eq!(
        custodian
            .prerequisites_complete(operation_id(), NOW_MS)
            .expect("the read has the card")
            .kind,
        RappBridgeActionKind::ExecuteSafeRead
    );
    let result = frame(
        custodian
            .complete_certificate(operation_id(), vec![CERTIFICATE_BYTE; CERTIFICATE_SIZE])
            .expect("completion"),
    );
    let completed = requester
        .receive_frame(result, NOW_MS)
        .expect("requester reads the result");
    assert_eq!(completed.kind, RappBridgeActionKind::Completed);
    assert_eq!(
        completed.result.expect("an answer").kind,
        RappResultKind::Certificate
    );
}

#[test]
fn closing_tells_the_custodian_its_card_command_runs_on() {
    let (requester, custodian) = established();
    let request = frame(
        requester
            .begin_browser_authentication(
                operation_id(),
                "https://example.org".to_owned(),
                RappCardKeyProfile::EcdsaP256,
                RappSignatureAlgorithm::EcdsaSha256,
                vec![DIGEST_BYTE; SHA256_DIGEST_SIZE],
                NOW_MS,
                LIFETIME_MS,
            )
            .expect("requester asks"),
    );
    custodian
        .receive_frame(request, NOW_MS)
        .expect("custodian admits");
    assert_eq!(
        custodian
            .prerequisites_complete(operation_id(), NOW_MS)
            .expect("consent")
            .kind,
        RappBridgeActionKind::AwaitUserApproval
    );
    assert_eq!(
        custodian
            .approve(operation_id(), NOW_MS)
            .expect("approval")
            .kind,
        RappBridgeActionKind::ExecuteCardCommand
    );
    let closed = custodian.close_session().expect("close");
    assert_eq!(closed.kind, RappBridgeActionKind::SessionClosed);
    assert_eq!(closed.operation_id, Some(operation_id()));
    assert!(closed.card_exchange_continues);
}

#[test]
fn a_requester_withdrawal_reaches_the_custodian_and_ends_its_operation() {
    let (requester, custodian) = established();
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
    let notice = requester
        .close_with_reason(RappCloseReason::ServiceWithdrawn)
        .expect("the requester withdraws");
    assert!(notice.close_session_after_send);
    assert_eq!(notice.close_reason, Some(RappCloseReason::ServiceWithdrawn));
    assert_eq!(notice.operation_id, Some(operation_id()));
    let closed = custodian
        .receive_frame(frame(notice), NOW_MS)
        .expect("custodian reads the close");
    assert_echoed(&closed);
    assert_eq!(closed.close_reason, Some(RappCloseReason::ServiceWithdrawn));
    assert_eq!(closed.operation_id, Some(operation_id()));
    assert!(!closed.card_exchange_continues);
    assert!(matches!(
        custodian.report_card_status(
            None,
            RappCardReader::Absent,
            crate::RappSigningAvailability::Unavailable,
            false,
            crate::RappCardTravel::Unavailable
        ),
        Err(RappBindingError::WrongPhase)
    ));
}

#[test]
fn the_requester_learns_how_to_treat_each_close_of_the_custodian() {
    for (reason, expected) in [
        (
            RappCloseReason::ServiceWithdrawn,
            RappRequesterSessionEnd::Withdrawn,
        ),
        (
            RappCloseReason::CardUnavailable,
            RappRequesterSessionEnd::Withdrawn,
        ),
        (
            RappCloseReason::ProtocolViolation,
            RappRequesterSessionEnd::Violation,
        ),
        (RappCloseReason::Normal, RappRequesterSessionEnd::Loss),
        (RappCloseReason::Shutdown, RappRequesterSessionEnd::Loss),
        (
            RappCloseReason::PairingRevoked,
            RappRequesterSessionEnd::Revoked,
        ),
    ] {
        let (requester, custodian) = established();
        let notice = custodian
            .close_with_reason(reason)
            .expect("the custodian closes");
        assert_eq!(notice.session_end, None, "a custodian is told nothing");
        let closed = requester
            .receive_frame(frame(notice), NOW_MS)
            .expect("the requester reads the close");
        assert_echoed(&closed);
        assert_eq!(closed.session_end, Some(expected), "{reason:?}");
    }
    let (requester, _custodian) = established();
    let own = requester
        .close_with_reason(RappCloseReason::ServiceWithdrawn)
        .expect("the requester withdraws");
    assert_eq!(
        own.session_end, None,
        "its own withdrawal is not classified"
    );
    assert_eq!(
        rapp_requester_session_end(None),
        RappRequesterSessionEnd::Loss
    );
}

#[test]
fn a_custodian_whose_vault_refuses_keeps_the_old_name() {
    let record = custodian_record();
    assert!(matches!(
        record.update_peer_display_name(ReplacingVault::refusing(1), RENAMED_REQUESTER.to_owned()),
        Err(RappBindingError::LocalStateFailure)
    ));
    assert_eq!(
        record.metadata().expect("metadata").peer_display_name,
        REQUESTER_NAME
    );
    assert!(
        !record
            .update_peer_display_name(ReplacingVault::shared(), REQUESTER_NAME.to_owned())
            .expect("an equal name")
    );
    assert!(
        record
            .update_peer_display_name(ReplacingVault::shared(), RENAMED_REQUESTER.to_owned())
            .expect("a new name")
    );
    assert_eq!(
        record.metadata().expect("metadata").peer_display_name,
        RENAMED_REQUESTER
    );
    assert!(matches!(
        record.update_peer_display_name(ReplacingVault::shared(), " ".to_owned()),
        Err(RappBindingError::InvalidInput)
    ));
}

#[test]
fn a_blank_local_name_is_refused_before_anything_is_sent() {
    let (requester, custodian) = authenticating(&requester_record(), &custodian_record());
    assert!(matches!(
        custodian.send_ready(nonce(), String::new()),
        Err(RappBindingError::InvalidInput)
    ));
    let ready = custodian
        .send_ready(nonce(), CUSTODIAN_NAME.to_owned())
        .expect("custodian sends ready");
    let over_long = "a".repeat(rapp_display_name_max_bytes() as usize + 1);
    assert!(matches!(
        requester.receive_ready(ready.clone(), NOW_MS, over_long),
        Err(RappBindingError::InvalidInput)
    ));
    let verified = requester
        .receive_ready(ready, NOW_MS, REQUESTER_NAME.to_owned())
        .expect("the ready is still unread");
    assert!(!verified.close_session_after_send);
    assert!(!frame(verified).is_empty(), "the hello goes out");
}

#[test]
fn a_withdrawal_in_either_direction_keeps_the_pairing() {
    let requester_record = requester_record();
    let custodian_record = custodian_record();
    for requester_withdraws in [true, false] {
        let (requester, custodian) = established_with(&requester_record, &custodian_record);
        let (withdrawing, peer) = if requester_withdraws {
            (&requester, &custodian)
        } else {
            (&custodian, &requester)
        };
        let notice = withdrawing
            .close_with_reason(RappCloseReason::ServiceWithdrawn)
            .expect("the endpoint withdraws");
        assert!(notice.awaits_close_echo);
        let closed = peer
            .receive_frame(frame(notice), NOW_MS)
            .expect("the peer reads the close");
        assert_echoed(&closed);
        assert_eq!(closed.close_reason, Some(RappCloseReason::ServiceWithdrawn));
        assert_eq!(
            withdrawing
                .poll_liveness(NOW_MS, vec![NONCE_BYTE; LIVENESS_CHALLENGE_SIZE])
                .expect("poll")
                .kind,
            RappBridgeActionKind::NoAction,
            "the wait for the echo pings nothing"
        );
        let acknowledged = withdrawing
            .receive_frame(frame(closed), NOW_MS)
            .expect("the withdrawing endpoint reads the echo");
        assert_eq!(acknowledged.kind, RappBridgeActionKind::CloseAcknowledged);
        assert_eq!(
            acknowledged.close_reason,
            Some(RappCloseReason::ServiceWithdrawn)
        );
        assert_eq!(
            acknowledged.session_end, None,
            "an echo is not a close to act on"
        );
    }
    let (requester, custodian) = established_with(&requester_record, &custodian_record);
    let status = requester
        .receive_frame(
            frame(
                custodian
                    .report_card_status(
                        None,
                        RappCardReader::Absent,
                        crate::RappSigningAvailability::Unavailable,
                        false,
                        crate::RappCardTravel::Unavailable,
                    )
                    .expect("card status"),
            ),
            NOW_MS,
        )
        .expect("the next session carries the card status");
    assert_eq!(status.kind, RappBridgeActionKind::CardStatus);
}
