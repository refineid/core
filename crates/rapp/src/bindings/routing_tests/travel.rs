// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    LIFETIME_MS, NOW_MS, established_with, frame, granted_custodian_record,
    granted_requester_record, operation_id,
};
use crate::{
    CertificateFingerprint, RappSigningAvailability, RappTravelDocument,
    operation_bridge::{
        RappBridgeActionKind as Action, RappCardReader, RappOperationKind, RappProgressEvent,
        RappResultKind, RappTerminalReason,
    },
};

const IMAGES: u16 = 3;
// RAPP §9.4 complete text-only selection.
const DETAILS: u16 = 4092;
const TEST_CERT: &[u8] = b"selected synthetic card";
const OTHER_CERT: &[u8] = b"different synthetic card";
const READ_TOTAL: u64 = 500;
const IMAGE: &[u8] = b"\xff\xd8\xffsynthetic";

#[test]
fn disclosure_stays_bound_through_the_last_frame() {
    for replace in [false, true] {
        let (requester, phone) =
            established_with(&granted_requester_record(), &granted_custodian_record());
        let start = |leaf| {
            requester.begin_read_travel_document(
                operation_id(),
                IMAGES,
                Some(
                    CertificateFingerprint::of_certificate(leaf)
                        .as_bytes()
                        .to_vec(),
                ),
                NOW_MS,
                LIFETIME_MS,
            )
        };
        let report = |cert: &[u8], standalone, bound| {
            let status = phone
                .report_card_status(
                    Some(cert.to_vec()),
                    RappCardReader::Attached,
                    RappSigningAvailability::Unavailable,
                    standalone,
                    bound,
                )
                .expect("status");
            requester
                .receive_frame(frame(status), NOW_MS)
                .expect("scanner offer")
        };
        assert!(start(TEST_CERT).is_err());
        assert!(
            phone
                .report_card_status(
                    None,
                    RappCardReader::Absent,
                    RappSigningAvailability::Unavailable,
                    true,
                    crate::RappCardTravel::Available
                )
                .is_err()
        );
        let scanner = report(TEST_CERT, true, crate::RappCardTravel::Unavailable);
        assert_eq!(scanner.travel, Some(true));
        assert_eq!(
            scanner.card_travel,
            Some(crate::RappCardTravel::Unavailable)
        );
        assert!(start(TEST_CERT).is_err());
        let offered = report(TEST_CERT, false, crate::RappCardTravel::Available);
        assert_eq!(offered.travel, Some(false));
        assert_eq!(offered.card_travel, Some(crate::RappCardTravel::Available));
        assert!(start(OTHER_CERT).is_err());
        let request = phone
            .receive_frame(frame(start(TEST_CERT).expect("selected")), NOW_MS)
            .expect("admitted");
        // An unrelated scanner appearing and disappearing cannot end this card read.
        for standalone in [true, false] {
            let update = report(TEST_CERT, standalone, crate::RappCardTravel::Available);
            assert_eq!(update.kind, Action::CardStatus);
            assert_eq!(update.travel, Some(standalone));
        }
        let descriptor = request.operation.expect("travel request");
        assert_eq!(
            phone
                .travel_consent_deadline_ms(operation_id())
                .expect("local disclosure deadline"),
            NOW_MS + LIFETIME_MS
        );
        assert!(
            requester
                .travel_consent_deadline_ms(operation_id())
                .is_err()
        );
        let mut other = operation_id();
        other[0] ^= 1;
        assert!(phone.travel_consent_deadline_ms(other).is_err());
        assert_eq!(descriptor.kind, RappOperationKind::ReadTravelDocument);
        assert_eq!(descriptor.travel_fields, Some(IMAGES));
        assert_eq!(
            descriptor.certificate_fingerprint,
            Some(
                CertificateFingerprint::of_certificate(TEST_CERT)
                    .as_bytes()
                    .to_vec()
            )
        );
        let prompt = phone
            .prerequisites_complete(operation_id(), NOW_MS)
            .expect("prompt");
        assert_eq!(prompt.kind, Action::AwaitUserApproval);
        let shown = phone
            .report_progress(operation_id(), RappProgressEvent::ConsentShown)
            .expect("shown");
        requester
            .receive_frame(frame(shown), NOW_MS)
            .expect("consent shown");
        assert_eq!(
            phone
                .approve(operation_id(), NOW_MS)
                .expect("approved")
                .kind,
            Action::ExecuteCardCommand
        );
        let read = phone
            .report_travel_progress(operation_id(), READ_TOTAL, READ_TOTAL, NOW_MS)
            .expect("progress");
        let counts = requester
            .receive_frame(frame(read), NOW_MS)
            .expect("counts");
        assert_eq!(
            (counts.accepted, counts.total),
            (Some(READ_TOTAL), Some(READ_TOTAL))
        );
        let document = RappTravelDocument {
            portrait: Some(IMAGE.to_vec()),
            ..RappTravelDocument::default()
        };
        let excess = RappTravelDocument {
            surname: Some("SYNTHETIC".into()),
            ..document.clone()
        };
        assert!(
            phone
                .complete_travel(operation_id(), excess, NOW_MS)
                .is_err()
        );
        let unrequested = RappTravelDocument {
            signature_available: Some(false),
            ..document.clone()
        };
        assert!(
            phone
                .complete_travel(operation_id(), unrequested, NOW_MS)
                .is_err()
        );
        let first = phone
            .complete_travel(operation_id(), document.clone(), NOW_MS)
            .expect("send chunk");
        assert!(first.more_travel_frames);
        let pending = requester
            .receive_frame(frame(first), NOW_MS)
            .expect("buffer");
        assert_eq!(pending.kind, Action::NoAction);
        assert!(pending.result.is_none());
        if replace {
            let mut action = phone
                .report_card_status(
                    Some(OTHER_CERT.to_vec()),
                    RappCardReader::Attached,
                    RappSigningAvailability::Unavailable,
                    false,
                    crate::RappCardTravel::Available,
                )
                .expect("replacement");
            assert_eq!(action.operation_id, Some(operation_id()));
            assert_eq!(action.terminal_reason, Some(RappTerminalReason::CardError));
            let rejection = action.follow_up_frame.take().expect("required rejection");
            let changed = requester
                .receive_frame(frame(action), NOW_MS)
                .expect("new status");
            assert_eq!(changed.kind, Action::CardStatus);
            assert_eq!(changed.operation_id, Some(operation_id()));
            assert_eq!(
                changed.certificate_fingerprint,
                Some(
                    CertificateFingerprint::of_certificate(OTHER_CERT)
                        .as_bytes()
                        .to_vec()
                )
            );
            let ended = requester
                .receive_frame(rejection, NOW_MS)
                .expect("terminal");
            assert_eq!(ended.kind, Action::Terminal);
            assert_eq!(ended.operation_id, Some(operation_id()));
            assert_eq!(ended.terminal_reason, Some(RappTerminalReason::CardError));
            assert!(ended.result.is_none());
            assert!(phone.next_travel_frame(operation_id(), NOW_MS).is_err());
        } else {
            let last = phone
                .next_travel_frame(operation_id(), NOW_MS)
                .expect("final");
            assert!(!last.more_travel_frames);
            let result = requester
                .receive_frame(frame(last), NOW_MS)
                .expect("received")
                .result
                .expect("whole result");
            assert_eq!(result.kind, RappResultKind::TravelDocument);
            assert_eq!(result.travel_document, Some(document));
        }
    }
}

#[test]
fn details_require_signature_availability_without_transferring_an_image() {
    for listed in [false, true] {
        let (requester, phone) =
            established_with(&granted_requester_record(), &granted_custodian_record());
        let offer = phone
            .report_card_status(
                None,
                RappCardReader::Absent,
                RappSigningAvailability::Unavailable,
                true,
                crate::RappCardTravel::Unavailable,
            )
            .expect("offer");
        requester.receive_frame(frame(offer), NOW_MS).expect("scan");
        let request = requester
            .begin_read_travel_document(operation_id(), DETAILS, None, NOW_MS, LIFETIME_MS)
            .expect("details");
        phone
            .receive_frame(frame(request), NOW_MS)
            .expect("admitted");
        phone
            .prerequisites_complete(operation_id(), NOW_MS)
            .expect("prompt");
        let shown = phone
            .report_progress(operation_id(), RappProgressEvent::ConsentShown)
            .expect("shown");
        requester
            .receive_frame(frame(shown), NOW_MS)
            .expect("consent");
        phone.approve(operation_id(), NOW_MS).expect("approved");
        let counts = phone
            .report_travel_progress(operation_id(), READ_TOTAL, READ_TOTAL, NOW_MS)
            .expect("count");
        requester
            .receive_frame(frame(counts), NOW_MS)
            .expect("read");
        let mut document = RappTravelDocument {
            surname: Some("SAMPLE".into()),
            date_of_birth: Some("2000-02-29".into()),
            sex: Some("X".into()),
            nationality: Some("UTO".into()),
            issuing_country: Some("UTO".into()),
            document_type: Some("TD3".into()),
            document_number: Some("TEST123".into()),
            date_of_expiry: Some("2032-12-31".into()),
            ..RappTravelDocument::default()
        };
        assert!(
            phone
                .complete_travel(operation_id(), document.clone(), NOW_MS)
                .is_err()
        );
        document.signature_available = Some(listed);
        let answer = phone
            .complete_travel(operation_id(), document.clone(), NOW_MS)
            .expect("complete details");
        assert!(!answer.more_travel_frames);
        let result = requester
            .receive_frame(frame(answer), NOW_MS)
            .expect("received")
            .result
            .expect("whole result");
        assert_eq!(result.travel_document, Some(document));
    }
}

#[test]
fn travel_withdrawal_keeps_deadline_on_silence_and_late_receipt() {
    const SHORT_LIFETIME_MS: u64 = 20;
    let resumed = NOW_MS + SHORT_LIFETIME_MS + 1;
    for silent in [true, false] {
        let (requester, phone) =
            established_with(&granted_requester_record(), &granted_custodian_record());
        let report = |travel| {
            phone
                .report_card_status(
                    None,
                    RappCardReader::Absent,
                    RappSigningAvailability::Unavailable,
                    travel,
                    crate::RappCardTravel::Unavailable,
                )
                .expect("offer")
        };
        requester
            .receive_frame(frame(report(true)), NOW_MS)
            .expect("available");
        let start = requester
            .begin_read_travel_document(operation_id(), IMAGES, None, NOW_MS, SHORT_LIFETIME_MS)
            .expect("begin");
        phone.receive_frame(frame(start), NOW_MS).expect("admitted");
        let mut stop = report(false);
        assert_eq!(
            stop.terminal_reason,
            Some(RappTerminalReason::UnsupportedParameter)
        );
        let rejection = stop.follow_up_frame.take().expect("required rejection");
        let changed = requester
            .receive_frame(frame(stop), NOW_MS)
            .expect("status");
        assert_eq!(changed.travel, Some(false));
        assert_eq!(changed.operation_id, Some(operation_id()));
        let action = if silent {
            requester.poll_liveness(
                resumed,
                vec![super::NONCE_BYTE; crate::LIVENESS_CHALLENGE_SIZE],
            )
        } else {
            requester.receive_frame(rejection, resumed)
        }
        .expect("ended");
        assert_eq!(action.kind, Action::SessionClosed);
        assert_eq!(action.operation_id, Some(operation_id()));
        assert!(action.result.is_none());
    }
}
