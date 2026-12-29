// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Session establishment, card status tracking, liveness, rename, and stream routing tests.

use std::time::Duration;

use refineid_rapp::{
    CardOperation, CardOperationResult, CardPresence, CardReader, CertificateFingerprint,
    CertificateKind, CloseReason, LIVENESS_CHALLENGE_SIZE, LIVENESS_PING_AFTER_SILENCE_MS,
    PairingState, PingChallenge, ProfileName, RandomUnavailable, RappSigningAvailability,
    ResultError, RoutingKey, RuntimePoll, RuntimeReceive, TransportProfile, route_session,
};
use refineid_rapp_requester::engine::{OpenedConnection, OperationOutcome, SessionError};
use refineid_rapp_requester::persistence::encode_pairing_record;
use refineid_rapp_requester::store::PairingStore;
use refineid_rapp_requester::stream::{
    RoutingPreamble, STREAM_CANDIDATE_ID, StreamAccept, StreamListener, dial,
};
use refineid_rapp_requester::transport::{FrameTransport, MemoryTransport};

use crate::custodian::{
    connected, custodian_session, custodian_session_named, custodian_with_card,
};
use crate::harness::{
    CANDIDATE, CERTIFICATE, DEADLINE, LIFETIME_MS, SESSION_START_MS, SHOWN_CODE, absent, fail,
    paired, present, proxy_pair, test_requester,
};

/// The name the scripted custodian sends after its user renamed it.
const RENAMED_CUSTODIAN: &str = "Renamed Phone";
/// The challenge of the scripted custodian's ping.
const PING_CHALLENGE: [u8; LIVENESS_CHALLENGE_SIZE] = *b"synthetic liveness challenge 32b";
/// A synthetic authentication certificate of another card.
const OTHER_CERTIFICATE: &[u8] = b"synthetic certificate of another card";
/// How long a test waits for the requester's liveness ping: a ping is due
/// five seconds into a silence and leaves within one second of that.
const PING_WAIT: Duration = Duration::from_secs(7);
/// How long a test serves a session to take in a report sent at once.
const SERVICE_WAIT: Duration = Duration::from_millis(500);
/// How long the scripted phone takes to report its card in the waiting
/// tests.
const SHORT_DELAY: Duration = Duration::from_millis(150);
const LONG_DELAY: Duration = Duration::from_millis(400);
/// How many failed session handshakes a test runs in a row.
const HANDSHAKE_FAILURES: usize = 3;
/// A wait for a card shorter than [`LONG_DELAY`].
const SHORT_WAIT: Duration = Duration::from_millis(100);

#[test]
fn a_new_card_cannot_sign_against_the_previous_cards_leaf() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus, ProfileName::DocumentSigning];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        c.report_card(present(CERTIFICATE));
        let request = c.admit();
        c.answer_read(
            request.operation_id,
            &CardOperationResult::Certificate(CERTIFICATE.to_vec()),
        );
        c.report_card(present(OTHER_CERTIFICATE));
        c.report_card(present(CERTIFICATE));
        assert_eq!(c.receive_close(), CloseReason::Normal);
    });
    let read = CardOperation::ReadCertificate {
        kind: CertificateKind::Signature,
    };
    assert!(matches!(
        requester.execute(&mut session, &read, LIFETIME_MS),
        Ok(OperationOutcome::Completed(_))
    ));
    requester
        .service(&mut session, SERVICE_WAIT)
        .expect("loopback fixture");
    assert_eq!(session.card_status(), Some(present(CERTIFICATE)));
    assert_eq!(
        requester
            .execute(
                &mut session,
                &crate::harness::signing_operation(),
                LIFETIME_MS
            )
            .expect("loopback fixture"),
        OperationOutcome::Rejected(ResultError::CardError)
    );
    requester.disconnect(&mut session, CloseReason::Normal);
    proxy.join().expect("loopback fixture");
}

#[test]
fn an_unfinished_signature_preserves_only_an_uninterrupted_selection() {
    use refineid_rapp::{OperationId, OperationRequest, RequesterCard};
    use refineid_rapp_requester::ids::RandomIdExt as _;

    let request = |operation| {
        OperationRequest::reconstruct(
            OperationId::random().expect("operation ID"),
            ProfileName::DocumentSigning,
            0,
            LIFETIME_MS,
            operation,
        )
        .expect("valid operation")
    };
    let mut card = RequesterCard::default();
    let ready = present(CERTIFICATE);
    card.report(ready);
    let read = request(CardOperation::ReadCertificate {
        kind: CertificateKind::Signature,
    });
    let binding = card.begin(&read).expect("available");
    assert!(card.complete(binding));
    // No completion after a refusal or cancellation.
    assert!(
        card.begin(&request(crate::harness::signing_operation()))
            .is_some()
    );
    let pending = card
        .begin(&request(crate::harness::signing_operation()))
        .expect("still selected");
    card.report(absent(CardReader::Absent));
    card.report(ready);
    assert!(!card.complete(pending));
    assert!(
        card.begin(&request(crate::harness::signing_operation()))
            .is_none()
    );
}

#[test]
fn restored_readiness_does_not_revive_a_pending_qualified_read() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus, ProfileName::DocumentSigning];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        let ready = present(CERTIFICATE);
        c.report_card(ready);
        let request = c.admit();
        let mut restricted = ready;
        restricted.card = CardPresence::Present(
            CertificateFingerprint::of_certificate(CERTIFICATE),
            RappSigningAvailability::Unavailable,
            refineid_rapp::RappCardTravel::Unavailable,
        );
        c.report_card(restricted);
        c.report_card(ready);
        c.answer_read(
            request.operation_id,
            &CardOperationResult::Certificate(CERTIFICATE.to_vec()),
        );
        // A late certificate cannot enable signing, even on the same card.
        assert_eq!(c.receive_close(), CloseReason::Normal);
    });
    let read = CardOperation::ReadCertificate {
        kind: CertificateKind::Signature,
    };
    assert_eq!(
        requester
            .execute(&mut session, &read, LIFETIME_MS)
            .expect("loopback fixture"),
        OperationOutcome::Lost
    );
    assert_eq!(
        requester
            .execute(
                &mut session,
                &crate::harness::signing_operation(),
                LIFETIME_MS
            )
            .expect("loopback fixture"),
        OperationOutcome::Rejected(ResultError::CardError)
    );
    requester.disconnect(&mut session, CloseReason::Normal);
    assert_eq!(session.card_status(), None);
    proxy.join().expect("loopback fixture");
}

#[test]
fn signing_needs_a_positive_report_before_sending_a_request() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus, ProfileName::DocumentSigning];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (requester_transport, proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let proxy = std::thread::spawn(move || {
        let mut custodian = custodian_session(&proxy_pairing, proxy_transport);
        let mut status = present(CERTIFICATE);
        status.card = CardPresence::Present(
            CertificateFingerprint::of_certificate(CERTIFICATE),
            RappSigningAvailability::Pin2ChangeRequired,
            refineid_rapp::RappCardTravel::Unavailable,
        );
        custodian.report_card(status);
        assert_eq!(custodian.receive_close(), CloseReason::Normal);
    });
    let mut session = requester
        .connect(pair_id, requester_transport)
        .expect("loopback fixture");
    let operation = CardOperation::ReadCertificate {
        kind: CertificateKind::Signature,
    };
    assert_eq!(
        requester
            .execute(&mut session, &operation, LIFETIME_MS)
            .expect("loopback fixture"),
        OperationOutcome::Rejected(ResultError::CardError)
    );
    assert!(session.card_status().is_some());
    requester.disconnect(&mut session, CloseReason::Normal);
    proxy.join().expect("loopback fixture");
}

#[test]
fn a_session_reports_which_card_the_phone_serves() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (requester_transport, proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let proxy = std::thread::spawn(move || {
        let mut custodian = custodian_session(&proxy_pairing, proxy_transport);
        custodian.report_card(absent(CardReader::Absent));
        std::thread::sleep(SHORT_DELAY);
        custodian.report_card(present(CERTIFICATE));
        custodian.report_card(present(OTHER_CERTIFICATE));
        assert_eq!(custodian.receive_close(), CloseReason::Normal);
    });
    let mut session = requester
        .connect(pair_id, requester_transport)
        .expect("loopback fixture");
    assert_eq!(session.card_status(), None);
    // Section 8.4: a card reported after the dial is waited for, and the
    // report names the card by its certificate's fingerprint.
    assert_eq!(
        requester.await_card_present(&mut session, DEADLINE),
        Ok(true)
    );
    assert_eq!(session.card_status(), Some(present(CERTIFICATE)));
    requester
        .service(&mut session, SERVICE_WAIT)
        .expect("loopback fixture");
    assert_eq!(session.card_status(), Some(present(OTHER_CERTIFICATE)));
    requester.disconnect(&mut session, CloseReason::Normal);
    proxy.join().expect("loopback fixture");
}

#[test]
fn a_wait_for_a_card_that_runs_out_leaves_the_session_open() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (requester_transport, proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let proxy = std::thread::spawn(move || {
        let mut custodian = custodian_session(&proxy_pairing, proxy_transport);
        custodian.report_card(absent(CardReader::Absent));
        std::thread::sleep(LONG_DELAY);
        custodian.report_card(present(CERTIFICATE));
        custodian.receive_close();
    });
    let mut session = requester
        .connect(pair_id, requester_transport)
        .expect("loopback fixture");
    // The phone's first report is absence: a report all the same.
    assert_eq!(
        requester.await_card_report(&mut session, SHORT_WAIT),
        Ok(true)
    );
    // The wait runs out before the phone reports a card; the session is
    // neither closed nor marked lost.
    assert_eq!(
        requester.await_card_present(&mut session, SHORT_WAIT),
        Ok(false)
    );
    assert_eq!(session.card_present(), Some(false));
    assert!(session.end().is_none());
    assert_eq!(
        requester.await_card_present(&mut session, DEADLINE),
        Ok(true)
    );
    requester.disconnect(&mut session, CloseReason::Normal);
    proxy.join().expect("loopback fixture");
}

#[test]
fn a_session_handshake_that_fails_changes_nothing_stored() {
    /// What the scripted phone answers in place of `Noise_KK` message 2.
    const FORGED_ANSWER: &[u8] = b"synthetic answer that opens no session";
    let mut requester = test_requester();
    let (pair_id, _proxy) = paired(&mut requester, &[ProfileName::CardStatus]);
    let stored = encode_pairing_record(requester.store().get(pair_id).expect("loopback fixture"))
        .expect("loopback fixture");
    for _ in 0..HANDSHAKE_FAILURES {
        let (requester_transport, mut proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
        let proxy = std::thread::spawn(move || {
            proxy_transport.receive_frame().expect("loopback fixture");
            proxy_transport
                .send_frame(FORGED_ANSWER)
                .expect("loopback fixture");
        });
        assert_eq!(
            requester.connect(pair_id, requester_transport).err(),
            Some(SessionError::HandshakeFailed)
        );
        proxy.join().expect("loopback fixture");
    }
    // Section 10.1 item 1: before authentication the connection closes
    // and nothing stored changes.
    let after = encode_pairing_record(requester.store().get(pair_id).expect("loopback fixture"))
        .expect("loopback fixture");
    assert_eq!(&*after, &*stored);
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
fn a_session_tracks_card_absence_and_reader_attachment() {
    for reader in [CardReader::Attached, CardReader::Absent] {
        let mut requester = test_requester();
        let granted = [ProfileName::CardStatus];
        let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
        let (mut session, proxy) =
            connected(&mut requester, pair_id, proxy_pairing, move |mut c| {
                c.report_card(absent(reader));
                c.receive_close();
            });
        requester
            .service(&mut session, SERVICE_WAIT)
            .expect("loopback fixture");
        assert_eq!(session.card_present(), Some(false));
        assert_eq!(
            session.card_status().map(|status| status.reader),
            Some(reader)
        );
        requester.disconnect(&mut session, CloseReason::Complete);
        proxy.join().expect("loopback fixture");
    }
}

#[test]
fn the_phones_ping_is_answered_and_a_silence_brings_this_sides_ping() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (mut session, proxy) = connected(&mut requester, pair_id, proxy_pairing, |mut c| {
        let challenge = PingChallenge::reconstruct(PING_CHALLENGE);
        let RuntimePoll::Send(ping) = c
            .runtime
            .poll(SESSION_START_MS + LIVENESS_PING_AFTER_SILENCE_MS, challenge)
            .expect("loopback fixture")
        else {
            fail("a silence of five seconds brings a ping");
        };
        c.transport
            .send_frame(ping.as_bytes())
            .expect("loopback fixture");
        assert!(matches!(c.receive(), RuntimeReceive::LivenessConfirmed));
        // Silent from here: the requester pings within the wait.
        c.transport
            .set_receive_deadline(PING_WAIT)
            .expect("loopback fixture");
        let RuntimeReceive::Send(pong) = c.receive() else {
            fail("expected the requester's ping");
        };
        c.transport
            .send_frame(pong.as_bytes())
            .expect("loopback fixture");
        c.receive_close();
    });
    requester
        .service(&mut session, PING_WAIT)
        .expect("loopback fixture");
    assert!(session.end().is_none());
    requester.disconnect(&mut session, CloseReason::Complete);
    proxy.join().expect("loopback fixture");
}

#[test]
fn stream_pairing_and_session_route_only_by_their_preambles() {
    let listener = StreamListener::bind("127.0.0.1:0", STREAM_CANDIDATE_ID, DEADLINE)
        .expect("loopback fixture");
    let endpoints = vec![format!(
        "127.0.0.1:{}",
        listener.local_port().expect("loopback fixture")
    )];
    let custodian = std::thread::spawn(move || {
        let StreamAccept::Pairing(transport) = listener.accept().expect("loopback fixture") else {
            fail("pairing opens with the pairing preamble");
        };
        let record = proxy_pair(transport, SHOWN_CODE);
        let StreamAccept::Session { routing, transport } =
            listener.accept().expect("loopback fixture")
        else {
            fail("a session opens with the session preamble");
        };
        let keys = [RoutingKey::derive(&record).expect("loopback fixture")];
        assert_eq!(
            route_session(&keys, TransportProfile::Stream, &routing),
            Some(0)
        );
        let mut c = custodian_with_card(&record, transport);
        let request = c.admit();
        c.answer_read(
            request.operation_id,
            &CardOperationResult::Certificate(CERTIFICATE.to_vec()),
        );
        c.receive_close();
    });

    let mut requester = test_requester();
    let pairing = dial(
        &endpoints,
        STREAM_CANDIDATE_ID,
        DEADLINE,
        &RoutingPreamble::Pairing,
    )
    .expect("loopback fixture");
    let (pair_id, ()) = requester
        .pair_with_code(
            SHOWN_CODE,
            &mut OpenedConnection::new(pairing),
            |_, requested| Some(requested.to_vec()),
        )
        .expect("loopback fixture");
    let routing = RoutingKey::derive(
        requester
            .store()
            .get(pair_id)
            .expect("loopback fixture")
            .pairing(),
    )
    .expect("loopback fixture")
    .route(TransportProfile::Stream, |nonce| {
        getrandom::fill(nonce).map_err(|_| RandomUnavailable)
    })
    .expect("loopback fixture");
    let transport = dial(
        &endpoints,
        STREAM_CANDIDATE_ID,
        DEADLINE,
        &RoutingPreamble::Session(routing),
    )
    .expect("loopback fixture");
    let mut session = requester
        .connect(pair_id, transport)
        .expect("loopback fixture");
    assert_eq!(
        requester.await_card_present(&mut session, DEADLINE),
        Ok(true)
    );
    let outcome = requester
        .execute(
            &mut session,
            &CardOperation::ReadCertificate {
                kind: CertificateKind::Authentication,
            },
            LIFETIME_MS,
        )
        .expect("loopback fixture");
    requester.disconnect(&mut session, CloseReason::Complete);
    custodian.join().expect("loopback fixture");
    assert_eq!(
        outcome,
        OperationOutcome::Completed(CardOperationResult::Certificate(CERTIFICATE.to_vec()))
    );
}

#[test]
fn the_phones_new_name_replaces_the_stored_one_at_the_next_session() {
    let mut requester = test_requester();
    let (pair_id, proxy_pairing) = paired(&mut requester, &[ProfileName::CardStatus]);
    let (requester_transport, proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let proxy = std::thread::spawn(move || {
        let mut custodian =
            custodian_session_named(&proxy_pairing, proxy_transport, RENAMED_CUSTODIAN);
        custodian.report_card(present(CERTIFICATE));
        assert_eq!(custodian.receive_close(), CloseReason::Complete);
    });
    let mut session = requester
        .connect(pair_id, requester_transport)
        .expect("loopback fixture");
    assert_eq!(
        requester
            .store()
            .get(pair_id)
            .expect("loopback fixture")
            .peer_display_name()
            .as_str(),
        RENAMED_CUSTODIAN
    );
    requester.disconnect(&mut session, CloseReason::Complete);
    proxy.join().expect("loopback fixture");
}
