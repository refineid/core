// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{CloseReason, EstablishedSessionRuntime, RuntimeReceive, TypedMessage};

use crate::{SESSION_START_MS, established_runtimes};

/// `sender` closes with `reason`; `receiver` answers with the echo, which
/// `sender` reads as the acknowledgement of its close (RAPP section 7.1
/// item 7).
fn close_is_acknowledged(
    sender: &mut EstablishedSessionRuntime,
    receiver: &mut EstablishedSessionRuntime,
    reason: CloseReason,
) {
    let frame = sender
        .close_with_reason(reason)
        .expect("close notice seals");
    assert!(sender.awaits_close_echo());
    let echo = match receiver
        .receive(&frame, SESSION_START_MS)
        .expect("close notice opens")
    {
        RuntimeReceive::PeerClosed {
            reason: received,
            echo: Some(echo),
        } if received == reason => Some(echo),
        _ => None,
    }
    .expect("close was answered with its echo");
    assert!(matches!(
        sender.receive(&echo, SESSION_START_MS).expect("the echo opens"),
        RuntimeReceive::CloseAcknowledged {
            reason: acknowledged,
            crossing: false,
        } if acknowledged == reason
    ));
    assert!(!sender.awaits_close_echo());
}

#[test]
fn custodian_withdrawal_close_reaches_the_requester_and_is_echoed() {
    let (mut requester, mut proxy) = established_runtimes();
    close_is_acknowledged(&mut proxy, &mut requester, CloseReason::ServiceWithdrawn);
    assert!(proxy.close_with_reason(CloseReason::Normal).is_err());
}

#[test]
fn requester_withdrawal_close_reaches_the_custodian_and_is_echoed() {
    let (mut requester, mut proxy) = established_runtimes();
    close_is_acknowledged(&mut requester, &mut proxy, CloseReason::ServiceWithdrawn);
    assert!(requester.close_with_reason(CloseReason::Normal).is_err());
}

#[test]
fn a_revocation_notice_is_echoed() {
    let (mut requester, mut proxy) = established_runtimes();
    close_is_acknowledged(&mut requester, &mut proxy, CloseReason::PairingRevoked);
}

#[test]
fn every_close_reason_is_echoed_and_the_echo_is_never_answered() {
    for reason in [
        CloseReason::Normal,
        CloseReason::Complete,
        CloseReason::UserDisconnect,
        CloseReason::Policy,
        CloseReason::ProtocolViolation,
        CloseReason::PairingRevoked,
        CloseReason::Shutdown,
        CloseReason::CardUnavailable,
        CloseReason::ServiceWithdrawn,
    ] {
        let (mut requester, mut proxy) = established_runtimes();
        close_is_acknowledged(&mut proxy, &mut requester, reason);
        assert!(
            proxy.close_with_reason(reason).is_err(),
            "nothing more is sent once the echo arrived"
        );
    }
}

#[test]
fn closes_that_cross_acknowledge_each_other() {
    let (mut requester, mut proxy) = established_runtimes();
    let from_requester = requester
        .close_with_reason(CloseReason::ServiceWithdrawn)
        .expect("requester close seals");
    let from_proxy = proxy
        .close_with_reason(CloseReason::PairingRevoked)
        .expect("custodian close seals");
    assert!(matches!(
        requester
            .receive(&from_proxy, SESSION_START_MS)
            .expect("opens"),
        RuntimeReceive::CloseAcknowledged {
            reason: CloseReason::PairingRevoked,
            crossing: true,
        }
    ));
    assert!(matches!(
        proxy
            .receive(&from_requester, SESSION_START_MS)
            .expect("opens"),
        RuntimeReceive::CloseAcknowledged {
            reason: CloseReason::ServiceWithdrawn,
            crossing: true,
        }
    ));
}

#[test]
fn a_closing_endpoint_ignores_everything_but_the_echo() {
    let (mut requester, mut proxy) = established_runtimes();
    let close = requester
        .close_with_reason(CloseReason::ServiceWithdrawn)
        .expect("requester close seals");
    let status = proxy
        .endpoint_mut()
        .send(&TypedMessage::CardStatus(
            refineid_rapp::CardStatusMessage {
                travel: false,
                card: refineid_rapp::CardPresence::Absent,
                reader: refineid_rapp::CardReader::Absent,
            },
        ))
        .expect("card status seals");
    assert!(matches!(
        requester.receive(&status, SESSION_START_MS).expect("opens"),
        RuntimeReceive::IgnoredWhileClosing
    ));
    let echo = match proxy.receive(&close, SESSION_START_MS).expect("opens") {
        RuntimeReceive::PeerClosed {
            echo: Some(echo), ..
        } => Some(echo),
        _ => None,
    }
    .expect("the close was echoed");
    assert!(matches!(
        requester.receive(&echo, SESSION_START_MS).expect("opens"),
        RuntimeReceive::CloseAcknowledged {
            reason: CloseReason::ServiceWithdrawn,
            crossing: false,
        }
    ));
}

#[test]
fn requester_close_reaches_the_custodian_with_its_reason() {
    let (mut requester, mut proxy) = established_runtimes();
    close_is_acknowledged(&mut requester, &mut proxy, CloseReason::UserDisconnect);
}
