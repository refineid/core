// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Pairing revocation, service withdrawal, and session close-echo lifecycle tests.

use std::time::{Duration, Instant};

use refineid_rapp::{
    CardOperation, CloseReason, PairingState, ProfileName, QUIT_WITHDRAWAL_BOUND_MS,
    RequesterSessionEnd, RuntimeReceive,
};
use refineid_rapp_requester::engine::{
    AdmissionError, OperationOutcome, SessionEnd, SessionError, Withdrawal,
};
use refineid_rapp_requester::store::PairingStore;
use refineid_rapp_requester::transport::{FrameTransport, MemoryTransport, TransportError};

use crate::custodian::connected;
use crate::harness::{
    CANDIDATE, DEADLINE, LIFETIME_MS, authentication_operation, paired, test_requester,
};

/// How long a requester that quits waits for its withdrawal closes to
/// leave (section 4.5 item 8).
const QUIT_BOUND: Duration = Duration::from_millis(QUIT_WITHDRAWAL_BOUND_MS);

#[test]
fn a_pairing_revoked_close_in_session_revokes_here() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) =
        connected(&mut requester, pair_id, proxy_pairing, |mut custodian| {
            let notice = custodian
                .runtime
                .close_with_reason(CloseReason::PairingRevoked)
                .expect("loopback fixture");
            custodian
                .transport
                .send_frame(notice.as_bytes())
                .expect("loopback fixture");
        });
    assert_eq!(
        requester.service(&mut session, DEADLINE),
        Err(SessionError::ClosedByPeer(CloseReason::PairingRevoked))
    );
    proxy.join().expect("loopback fixture");
    assert_eq!(
        session.end(),
        Some(SessionEnd::PeerClose(CloseReason::PairingRevoked))
    );
    assert_eq!(session.card_status(), None);
    assert!(requester.store().get(pair_id).is_err());
}

#[test]
fn a_pairing_forgotten_while_disconnected_is_destroyed_immediately() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, _proxy_pairing) = paired(&mut requester, &granted);
    requester.forget(pair_id).expect("loopback fixture");
    assert!(requester.store().get(pair_id).is_err());
    let (unused, _other) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    assert!(matches!(
        requester.connect(pair_id, unused),
        Err(SessionError::UnknownPairing)
    ));
}

#[test]
fn a_pairing_forgotten_during_a_session_is_closed_and_destroyed() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) =
        connected(&mut requester, pair_id, proxy_pairing, |mut custodian| {
            assert_eq!(custodian.receive_close(), CloseReason::PairingRevoked);
        });
    requester.revoke_in_session(&mut session);
    proxy.join().expect("loopback fixture");
    assert_eq!(session.end(), Some(SessionEnd::LocalClose));
    assert!(requester.store().get(pair_id).is_err());
}

#[test]
fn a_withdrawn_session_keeps_the_pairing_and_reports_the_reason() {
    let mut requester = test_requester();
    let granted = [ProfileName::Authentication];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        c.admit();
        let notice = c
            .runtime
            .close_with_reason(CloseReason::ServiceWithdrawn)
            .expect("loopback fixture");
        c.transport
            .send_frame(notice.as_bytes())
            .expect("loopback fixture");
    });
    let outcome = requester
        .execute(&mut session, &authentication_operation(), LIFETIME_MS)
        .expect("loopback fixture");
    proxy.join().expect("loopback fixture");
    assert_eq!(outcome, OperationOutcome::Lost);
    assert_eq!(
        session.end(),
        Some(SessionEnd::PeerClose(CloseReason::ServiceWithdrawn))
    );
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
fn quitting_during_the_pin_prompt_tells_the_phone_within_the_quit_bound() {
    let mut requester = test_requester();
    let withdrawal = Withdrawal::new();
    requester.follow(withdrawal.clone());
    let granted = [ProfileName::Authentication];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, move |mut c| {
        let request = c.admit();
        c.show_pin_prompt(&request);
        // The computer quits while the holder reads the prompt.
        let quit_at = Instant::now();
        withdrawal.raise();
        assert_eq!(c.receive_close(), CloseReason::ServiceWithdrawn);
        assert!(quit_at.elapsed() < QUIT_BOUND);
    });
    // The operation ends with its session (section 8.1 item 3).
    assert_eq!(
        requester
            .execute(&mut session, &authentication_operation(), LIFETIME_MS)
            .expect("loopback fixture"),
        OperationOutcome::Lost
    );
    proxy.join().expect("loopback fixture");
    assert_eq!(session.end(), Some(SessionEnd::LocalClose));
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
fn a_withdrawal_closes_an_idle_session_keeps_the_pairing_and_dials_no_more() {
    let mut requester = test_requester();
    let withdrawal = Withdrawal::new();
    requester.follow(withdrawal.clone());
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        assert_eq!(c.receive_close(), CloseReason::ServiceWithdrawn);
    });
    withdrawal.raise();
    assert_eq!(
        requester.service(&mut session, DEADLINE),
        Err(SessionError::WithdrawnHere)
    );
    proxy.join().expect("loopback fixture");
    assert_eq!(session.end(), Some(SessionEnd::LocalClose));
    assert_eq!(
        requester
            .store()
            .get(pair_id)
            .expect("loopback fixture")
            .state(),
        PairingState::PairedDisconnected
    );
    // A connection made after the withdrawal closes without a notice.
    let (unused, mut custodian_side) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    assert!(matches!(
        requester.connect(pair_id, unused),
        Err(SessionError::WithdrawnHere)
    ));
    assert_eq!(custodian_side.receive_frame(), Err(TransportError::Eof));
}

#[test]
fn a_withdrawn_requester_sends_no_new_operation() {
    let mut requester = test_requester();
    let withdrawal = Withdrawal::new();
    requester.follow(withdrawal.clone());
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        // The close comes in place of the request.
        assert_eq!(c.receive_close(), CloseReason::ServiceWithdrawn);
    });
    withdrawal.raise();
    assert_eq!(
        requester.execute(&mut session, &CardOperation::InspectCard, LIFETIME_MS),
        Err(AdmissionError::SessionNotHealthy)
    );
    proxy.join().expect("loopback fixture");
    assert_eq!(session.end(), Some(SessionEnd::LocalClose));
}

#[test]
fn the_phones_close_is_echoed_and_card_unavailable_withdraws_the_identity() {
    let mut requester = test_requester();
    let (pair_id, proxy_pairing) = paired(&mut requester, &[ProfileName::CardStatus]);
    let (mut session, proxy) =
        connected(&mut requester, pair_id, proxy_pairing, |mut custodian| {
            let notice = custodian
                .runtime
                .close_with_reason(CloseReason::CardUnavailable)
                .expect("loopback fixture");
            custodian
                .transport
                .send_frame(notice.as_bytes())
                .expect("loopback fixture");
            // The requester answers with the same reason (section 7.1 item
            // 7), and the custodian's wait ends.
            assert!(matches!(
                custodian.receive(),
                RuntimeReceive::CloseAcknowledged {
                    reason: CloseReason::CardUnavailable,
                    crossing: false,
                }
            ));
        });
    assert_eq!(
        requester.service(&mut session, DEADLINE),
        Err(SessionError::ClosedByPeer(CloseReason::CardUnavailable))
    );
    proxy.join().expect("loopback fixture");
    assert_eq!(
        session.end().and_then(SessionEnd::treatment),
        Some(RequesterSessionEnd::Withdrawn)
    );
    // A withdrawal keeps the pairing.
    assert!(requester.store().get(pair_id).is_ok());
}

#[test]
fn this_computers_close_waits_for_the_phones_echo() {
    let mut requester = test_requester();
    let (pair_id, proxy_pairing) = paired(&mut requester, &[ProfileName::CardStatus]);
    let (echoed, echo_sent) = std::sync::mpsc::channel();
    let (mut session, proxy) = connected(
        &mut requester,
        pair_id,
        proxy_pairing,
        move |mut custodian| {
            assert_eq!(custodian.receive_close(), CloseReason::ServiceWithdrawn);
            echoed.send(()).expect("loopback fixture");
        },
    );
    let started = Instant::now();
    requester.disconnect(&mut session, CloseReason::ServiceWithdrawn);
    echo_sent.recv().expect("loopback fixture");
    proxy.join().expect("loopback fixture");
    assert!(started.elapsed() < QUIT_BOUND);
    assert_eq!(session.end(), Some(SessionEnd::LocalClose));
    assert_eq!(session.end().and_then(SessionEnd::treatment), None);
    assert!(requester.store().get(pair_id).is_ok());
}
