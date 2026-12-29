// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card operation execution, consent, error handling, and protocol violation tests.

use refineid_rapp::{
    CardInspection, CardOperation, CardOperationResult, CertificateKind, CloseReason,
    DEFAULT_OPERATION_LIFETIME_MS, OperationResultMessage, PairingState, ProfileName,
    ProtocolErrorMessage, ProxyDispatch, ProxyFailure, ResultError, TypedMessage, UserApproval,
};
use refineid_rapp_requester::engine::{OperationOutcome, SessionEnd};
use refineid_rapp_requester::store::PairingStore;

use crate::custodian::connected;
use crate::harness::{
    CERTIFICATE, LIFETIME_MS, SESSION_START_MS, authentication_operation, fail, paired,
    test_requester, travel_card,
};

/// A synthetic answer to reset.
const SYNTHETIC_ATR: &[u8] = b"synthetic answer to reset";
/// The byte a synthetic signature repeats.
const SIGNATURE_BYTE: u8 = b's';
/// A signature stand-in sized for an RSA 3072-bit key.
const RSA_3072_SIGNATURE_BYTES: usize = 384;

#[test]
fn card_inspection_completes_as_a_read_without_a_prompt() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let answer = CardOperationResult::Inspection(CardInspection {
        answer_to_reset: SYNTHETIC_ATR.to_vec(),
    });
    let sent = answer.clone();
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, move |mut c| {
        let request = c.admit();
        c.answer_read(request.operation_id, &sent);
        c.receive_close();
    });
    let outcome = requester
        .execute(&mut session, &CardOperation::InspectCard, LIFETIME_MS)
        .expect("loopback fixture");
    assert_eq!(outcome, OperationOutcome::Completed(answer));
    requester.disconnect(&mut session, CloseReason::Complete);
    proxy.join().expect("loopback fixture");
}

#[test]
fn authentication_runs_through_the_pin_prompt_to_its_signature() {
    let mut requester = test_requester();
    let granted = [ProfileName::Authentication];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let signature = vec![SIGNATURE_BYTE; RSA_3072_SIGNATURE_BYTES];
    let sent = signature.clone();
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, move |mut c| {
        let request = c.admit();
        assert_eq!(request.operation, authentication_operation());
        c.show_pin_prompt(&request);
        let approval = UserApproval::for_request(&request, SESSION_START_MS);
        let ProxyDispatch::ExecuteCardCommand { command, .. } = c
            .operations
            .approve(
                request.operation_id,
                approval,
                SESSION_START_MS,
                DEFAULT_OPERATION_LIFETIME_MS,
            )
            .expect("loopback fixture")
        else {
            fail("an approval gives the card command");
        };
        command.execute(|authorized| assert_eq!(authorized.operation(), &request.operation));
        let result = OperationResultMessage::completed(
            request.operation_id,
            &CardOperationResult::Signature(sent),
        );
        let finished = c
            .operations
            .finish_completed(request.operation_id, result)
            .expect("loopback fixture");
        c.send_dispatch(finished);
        c.receive_close();
    });
    let outcome = requester
        .execute(&mut session, &authentication_operation(), LIFETIME_MS)
        .expect("loopback fixture");
    assert_eq!(
        outcome,
        OperationOutcome::Completed(CardOperationResult::Signature(signature))
    );
    requester.disconnect(&mut session, CloseReason::Complete);
    proxy.join().expect("loopback fixture");
}

#[test]
fn the_lifetime_asked_for_reaches_the_wire() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        let request = c.admit();
        assert_eq!(request.expires_after_ms, LIFETIME_MS);
        let failed = c
            .operations
            .finish_failure(request.operation_id, ProxyFailure::OperationFailed)
            .expect("loopback fixture");
        c.send_dispatch(failed);
        c.receive_close();
    });
    let outcome = requester
        .execute(&mut session, &CardOperation::ReadIdentity, LIFETIME_MS)
        .expect("loopback fixture");
    assert_eq!(
        outcome,
        OperationOutcome::Rejected(ResultError::OperationFailed)
    );
    requester.disconnect(&mut session, CloseReason::Complete);
    proxy.join().expect("loopback fixture");
}

#[test]
fn a_denial_ends_the_operation_and_the_session_carries_the_next() {
    let mut requester = test_requester();
    let granted = [ProfileName::Authentication, ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        let request = c.admit();
        c.show_pin_prompt(&request);
        let denied = c
            .operations
            .finish_failure(request.operation_id, ProxyFailure::UserDenied)
            .expect("loopback fixture");
        c.send_dispatch(denied);
        let next = c.admit();
        assert!(next.operation_id != request.operation_id);
        c.answer_read(
            next.operation_id,
            &CardOperationResult::Certificate(CERTIFICATE.to_vec()),
        );
        c.receive_close();
    });
    assert_eq!(
        requester
            .execute(&mut session, &authentication_operation(), LIFETIME_MS)
            .expect("loopback fixture"),
        OperationOutcome::Rejected(ResultError::UserCancelled)
    );
    assert!(session.end().is_none());
    let read = CardOperation::ReadCertificate {
        kind: CertificateKind::Authentication,
    };
    assert_eq!(
        requester
            .execute(&mut session, &read, LIFETIME_MS)
            .expect("loopback fixture"),
        OperationOutcome::Completed(CardOperationResult::Certificate(CERTIFICATE.to_vec()))
    );
    requester.disconnect(&mut session, CloseReason::Complete);
    proxy.join().expect("loopback fixture");
}

#[test]
fn a_request_past_its_deadline_is_cancelled_before_the_card() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        let request = c.admit();
        let expired = c
            .operations
            .prerequisites_complete(
                request.operation_id,
                SESSION_START_MS + LIFETIME_MS + 1,
                DEFAULT_OPERATION_LIFETIME_MS,
            )
            .expect("loopback fixture");
        c.send_dispatch(expired);
        c.receive_close();
    });
    assert_eq!(
        requester
            .execute(&mut session, &CardOperation::InspectCard, LIFETIME_MS)
            .expect("loopback fixture"),
        OperationOutcome::Cancelled(ResultError::OperationExpired)
    );
    requester.disconnect(&mut session, CloseReason::Complete);
    proxy.join().expect("loopback fixture");
}

#[test]
fn a_refused_request_ends_with_the_error_the_phone_named() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        let TypedMessage::OperationRequest(request) = c.receive_message() else {
            fail("expected an operation request");
        };
        c.send(&TypedMessage::Error(ProtocolErrorMessage::busy(
            request.operation_id,
        )));
        c.receive_close();
    });
    assert_eq!(
        requester
            .execute(&mut session, &CardOperation::InspectCard, LIFETIME_MS)
            .expect("loopback fixture"),
        OperationOutcome::Rejected(ResultError::Busy)
    );
    requester.disconnect(&mut session, CloseReason::Complete);
    proxy.join().expect("loopback fixture");
}

#[test]
fn an_unanswered_operation_ends_with_its_session() {
    let mut requester = test_requester();
    let granted = [ProfileName::Authentication];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        c.admit();
        // The phone goes away with the operation live: nothing of it
        // survives the session (section 8.1 item 3).
    });
    assert_eq!(
        requester
            .execute(&mut session, &authentication_operation(), LIFETIME_MS)
            .expect("loopback fixture"),
        OperationOutcome::Lost
    );
    proxy.join().expect("loopback fixture");
    assert_eq!(session.end(), Some(SessionEnd::TransportLoss));
    assert_eq!(
        requester
            .store()
            .get(pair_id)
            .expect("loopback fixture")
            .state(),
        PairingState::PairedDisconnected
    );
}

#[test]
fn a_result_that_does_not_answer_its_request_closes_the_session_and_keeps_the_pairing() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        let TypedMessage::OperationRequest(request) = c.receive_message() else {
            fail("expected an operation request");
        };
        // A certificate is no answer to an inspection.
        c.send(&TypedMessage::OperationResult(
            OperationResultMessage::completed(
                request.operation_id,
                &CardOperationResult::Certificate(CERTIFICATE.to_vec()),
            ),
        ));
        assert_eq!(c.receive_close(), CloseReason::ProtocolViolation);
    });
    assert_eq!(
        requester
            .execute(&mut session, &CardOperation::InspectCard, LIFETIME_MS)
            .expect("loopback fixture"),
        OperationOutcome::Refused
    );
    proxy.join().expect("loopback fixture");
    assert_eq!(session.end(), Some(SessionEnd::Violation));
    assert_eq!(
        requester
            .store()
            .get(pair_id)
            .expect("loopback fixture")
            .state(),
        PairingState::PairedDisconnected
    );
}

#[test]
fn standalone_travel_scan_streams_only_after_consent() {
    use crate::{
        custodian::custodian_session,
        harness::{CANDIDATE, DEADLINE, absent},
    };
    use refineid_rapp::{
        CardReader, ProgressEvent, RappTravelDocument, TravelProgress, TravelRequest, TravelStep,
    };
    use refineid_rapp_requester::transport::MemoryTransport;

    const MULTIFRAME_BYTES: usize = 70_001;
    const TEST_JPEG: &[u8] = b"\xff\xd8\xffsynthetic";
    const COUNT: u64 = 70_200;
    let mut requester = test_requester();
    let (pair_id, record) = paired(&mut requester, &[ProfileName::CardStatus]);
    let (here, there) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let scan = TravelRequest::reconstruct(
        TravelRequest::PORTRAIT
            | TravelRequest::SIGNATURE
            | TravelRequest::SURNAME
            | TravelRequest::DATE_OF_EXPIRY,
        None,
    )
    .expect("selection");
    let mut portrait = TEST_JPEG.to_vec();
    portrait.resize(MULTIFRAME_BYTES, b'p');
    let document = RappTravelDocument {
        portrait: Some(portrait),
        signature: Some(TEST_JPEG.to_vec()),
        surname: Some("SYNTHETIC".into()),
        date_of_expiry: Some("2030-07-14".into()),
        ..RappTravelDocument::default()
    };
    let sent = document.clone();
    let peer = std::thread::spawn(move || {
        let mut phone = custodian_session(&record, there);
        let mut status = absent(CardReader::Absent);
        status.travel = true;
        phone.report_card(status);
        let request = phone.admit();
        let id = request.operation_id;
        assert_eq!(request.operation, CardOperation::ReadTravelDocument(scan));
        // A separate identity cannot acquire or interrupt this standalone read.
        let mut both = travel_card(CERTIFICATE);
        both.travel = true;
        phone.report_card(both);
        phone.report_card(status);
        let waiting = phone
            .operations
            .prerequisites_complete(id, SESSION_START_MS, LIFETIME_MS)
            .expect("consent");
        assert!(matches!(waiting, ProxyDispatch::AwaitConsent(_)));
        let approval = UserApproval::for_request(&request, SESSION_START_MS);
        assert!(
            phone
                .operations
                .approve(id, approval, SESSION_START_MS, LIFETIME_MS)
                .is_err()
        );
        let prompt = phone
            .operations
            .report_progress(id, ProgressEvent::ConsentShown)
            .expect("prompt");
        phone.send(&prompt);
        let mut other = request.clone();
        other.operation = CardOperation::ReadTravelDocument(
            TravelRequest::reconstruct(TravelRequest::PORTRAIT, None).expect("narrower selection"),
        );
        let other_approval = UserApproval::for_request(&other, SESSION_START_MS);
        assert!(
            phone
                .operations
                .approve(id, other_approval, SESSION_START_MS, LIFETIME_MS)
                .is_err()
        );
        let progress = TravelProgress::reconstruct(COUNT, COUNT).expect("final counts");
        assert!(
            phone
                .operations
                .travel_step(
                    id,
                    TravelStep::Progress(progress),
                    SESSION_START_MS,
                    LIFETIME_MS
                )
                .is_err()
        );
        let authorized = phone
            .operations
            .approve(id, approval, SESSION_START_MS, LIFETIME_MS)
            .expect("approved");
        let ProxyDispatch::ExecuteCardCommand { command, .. } = authorized else {
            fail("no approved read");
        };
        command.execute(|read| assert_eq!(read.operation(), &request.operation));
        let counts = phone
            .operations
            .travel_step(
                id,
                TravelStep::Progress(progress),
                SESSION_START_MS,
                LIFETIME_MS,
            )
            .expect("counts");
        phone.send_dispatch(counts);
        let mut step = TravelStep::Complete(Box::new(sent));
        loop {
            let frame = phone
                .operations
                .travel_step(id, step, SESSION_START_MS, LIFETIME_MS)
                .expect("next frame");
            let last = matches!(frame, ProxyDispatch::Send(TypedMessage::OperationResult(_)));
            phone.send_dispatch(frame);
            if last {
                break;
            }
            step = TravelStep::Next;
        }
        assert!(
            phone
                .operations
                .travel_step(id, TravelStep::Next, SESSION_START_MS, LIFETIME_MS)
                .is_err()
        );
        phone.receive_close();
    });
    let mut session = requester.connect(pair_id, here).expect("paired link");
    assert!(
        requester
            .await_card_report(&mut session, DEADLINE)
            .expect("report")
    );
    assert_eq!(session.card_present(), Some(false));
    assert!(session.can_read_travel(scan));
    let mut seen = Vec::new();
    let outcome = requester
        .read_travel_document(&mut session, scan, LIFETIME_MS, |event| {
            seen.extend(event);
            true
        })
        .expect("read");
    let OperationOutcome::Completed(CardOperationResult::TravelDocument(result)) = outcome else {
        fail("expected disclosure");
    };
    assert_eq!(result.fields(), &document);
    assert_eq!(
        seen,
        [
            ProgressEvent::ConsentShown,
            ProgressEvent::TravelRead(TravelProgress::reconstruct(COUNT, COUNT).expect("progress"))
        ]
    );
    requester.disconnect(&mut session, CloseReason::Complete);
    peer.join().expect("phone");
}

#[test]
fn travel_withdrawal_updates_the_live_card_and_rejects_pending_consent() {
    use crate::{
        custodian::custodian_session,
        harness::{CANDIDATE, DEADLINE, present},
    };
    use refineid_rapp::{CertificateFingerprint, TravelRequest};
    use refineid_rapp_requester::transport::MemoryTransport;

    let scan = TravelRequest::reconstruct(
        TravelRequest::PORTRAIT | TravelRequest::SIGNATURE,
        Some(CertificateFingerprint::of_certificate(CERTIFICATE)),
    )
    .expect("identity selection");
    let initial = travel_card(CERTIFICATE);
    let replacement = travel_card(b"replacement");
    let standalone = refineid_rapp::CardStatusMessage {
        travel: true,
        ..present(CERTIFICATE)
    };
    for (status, error) in [
        (replacement, ResultError::CardError),
        (standalone, ResultError::UnsupportedParameter),
        (present(CERTIFICATE), ResultError::UnsupportedParameter),
    ] {
        let mut requester = test_requester();
        let (pair_id, record) = paired(&mut requester, &[ProfileName::CardStatus]);
        let (here, there) = MemoryTransport::pair(CANDIDATE, DEADLINE);
        let peer = std::thread::spawn(move || {
            let mut phone = custodian_session(&record, there);
            phone.report_card(initial);
            let request = phone.admit();
            let id = request.operation_id;
            let waiting = phone
                .operations
                .prerequisites_complete(id, SESSION_START_MS, LIFETIME_MS)
                .expect("consent");
            assert!(matches!(waiting, ProxyDispatch::AwaitConsent(_)));
            phone.report_card(status);
            let approval = UserApproval::for_request(&request, SESSION_START_MS);
            assert!(
                phone
                    .operations
                    .approve(id, approval, SESSION_START_MS, LIFETIME_MS)
                    .is_err()
            );
            phone.receive_close();
        });
        let mut session = requester.connect(pair_id, here).expect("paired link");
        let outcome = requester
            .read_travel_document(&mut session, scan, LIFETIME_MS, |_| true)
            .expect("read");
        assert_eq!(outcome, OperationOutcome::Rejected(error));
        assert_eq!(session.card_status(), Some(status));
        assert!(!session.can_read_travel(scan));
        requester.disconnect(&mut session, CloseReason::Complete);
        peer.join().expect("phone");
    }
}
