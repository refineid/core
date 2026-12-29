// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    RappBridgeActionKind, RappCardReader, RappCloseReason, RappProgressEvent,
    dispatch::requester_dispatch,
};
use crate::{
    CardPresence, CardReader, CardStatusMessage, CertificateFingerprint, CloseReason,
    ProgressEvent, RequesterDispatch,
};

#[test]
fn close_reasons_convert_both_ways() {
    for reason in [
        RappCloseReason::Normal,
        RappCloseReason::Complete,
        RappCloseReason::UserDisconnect,
        RappCloseReason::Policy,
        RappCloseReason::ProtocolViolation,
        RappCloseReason::PairingRevoked,
        RappCloseReason::Shutdown,
        RappCloseReason::CardUnavailable,
        RappCloseReason::ServiceWithdrawn,
    ] {
        assert_eq!(RappCloseReason::from(CloseReason::from(reason)), reason);
    }
}

#[test]
fn progress_events_convert_both_ways() {
    for event in [
        RappProgressEvent::Queued,
        RappProgressEvent::ConsentShown,
        RappProgressEvent::WaitingForCard,
        RappProgressEvent::CardWaitEnded,
    ] {
        assert_eq!(
            RappProgressEvent::from(ProgressEvent::try_from(event).expect("unit progress")),
            event
        );
    }
}

#[test]
fn card_readers_convert_both_ways() {
    for reader in [RappCardReader::Attached, RappCardReader::Absent] {
        assert_eq!(RappCardReader::from(CardReader::from(reader)), reader);
    }
}

#[test]
fn a_present_card_reports_its_fingerprint() {
    let fingerprint = CertificateFingerprint::of_certificate(b"certificate");
    let action = requester_dispatch(RequesterDispatch::CardStatus(CardStatusMessage {
        travel: false,
        card: CardPresence::Present(
            fingerprint,
            crate::RappSigningAvailability::Pin2ChangeRequired,
            crate::RappCardTravel::Unavailable,
        ),
        reader: CardReader::Absent,
    }));
    assert_eq!(action.kind, RappBridgeActionKind::CardStatus);
    assert_eq!(action.card_present, Some(true));
    assert_eq!(
        action.signing,
        Some(crate::RappSigningAvailability::Pin2ChangeRequired)
    );
    assert_eq!(
        action.certificate_fingerprint,
        Some(fingerprint.as_bytes().to_vec())
    );
    assert_eq!(action.card_reader, Some(RappCardReader::Absent));
}

#[test]
fn a_deferred_offer_stays_distinct_at_the_adapter_boundary() {
    let fingerprint = CertificateFingerprint::of_certificate(b"certificate");
    let action = requester_dispatch(RequesterDispatch::CardStatus(CardStatusMessage {
        travel: false,
        card: CardPresence::Present(
            fingerprint,
            crate::RappSigningAvailability::OnDemand,
            crate::RappCardTravel::Unavailable,
        ),
        reader: CardReader::Absent,
    }));
    assert_eq!(action.kind, RappBridgeActionKind::CardStatus);
    assert_eq!(
        action.signing,
        Some(crate::RappSigningAvailability::OnDemand)
    );
    assert_eq!(
        action.certificate_fingerprint,
        Some(fingerprint.as_bytes().to_vec())
    );
}

#[test]
fn an_absent_card_reports_the_custodians_reader() {
    for (reader, exported) in [
        (CardReader::Attached, RappCardReader::Attached),
        (CardReader::Absent, RappCardReader::Absent),
    ] {
        let action = requester_dispatch(RequesterDispatch::CardStatus(CardStatusMessage {
            travel: false,
            card: CardPresence::Absent,
            reader,
        }));
        assert_eq!(action.kind, RappBridgeActionKind::CardStatus);
        assert_eq!(action.card_present, Some(false));
        assert_eq!(action.certificate_fingerprint, None);
        assert_eq!(action.card_reader, Some(exported));
    }
}
