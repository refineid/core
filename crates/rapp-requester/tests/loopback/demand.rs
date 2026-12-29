// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Deferred certificate reads and uninterrupted signing selection.

use refineid_rapp::{
    CardOperation, CardOperationResult, CardPresence, CardReader, CertificateFingerprint,
    CertificateKind, CloseReason, ProfileName, RappSigningAvailability, ResultError,
};
use refineid_rapp_requester::engine::OperationOutcome;
use refineid_rapp_requester::transport::MemoryTransport;

use crate::custodian::custodian_session;
use crate::harness::{
    CANDIDATE, CERTIFICATE, DEADLINE, LIFETIME_MS, absent, paired, present, test_requester,
};

#[test]
fn on_demand_requires_its_own_completed_leaf_read() {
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
    let read = || {
        request(CardOperation::ReadCertificate {
            kind: CertificateKind::Signature,
        })
    };
    let sign = || request(crate::harness::signing_operation());
    let mut card = RequesterCard::default();
    let mut deferred = present(CERTIFICATE);
    deferred.card = CardPresence::Present(
        CertificateFingerprint::of_certificate(CERTIFICATE),
        RappSigningAvailability::OnDemand,
        refineid_rapp::RappCardTravel::Unavailable,
    );
    let id = CertificateFingerprint::of_certificate(CERTIFICATE);
    assert_eq!(card.document_card(), None);
    for unavailable in [
        RappSigningAvailability::Unavailable,
        RappSigningAvailability::Pin2ChangeRequired,
    ] {
        let mut restricted = deferred;
        restricted.card =
            CardPresence::Present(id, unavailable, refineid_rapp::RappCardTravel::Unavailable);
        card.report(restricted);
        assert_eq!(card.document_card(), None);
        assert!(card.begin_document_read(&read()).is_none());
    }
    card.report(present(CERTIFICATE));
    assert_eq!(card.document_card(), Some(id));
    card.report(deferred);
    assert_eq!(card.document_card(), Some(id));
    assert!(card.begin(&sign()).is_none());
    assert!(card.signing_card().is_none());
    assert!(card.begin(&read()).is_none());
    let first = card
        .begin_document_read(&read())
        .expect("document selected");
    assert!(card.begin(&sign()).is_none());
    card.report(present(CERTIFICATE));
    card.report(deferred);
    assert!(!card.complete(first));
    assert!(card.begin(&sign()).is_none());
    let fresh = card.begin_document_read(&read()).expect("new discovery");
    assert!(card.complete(fresh));
    assert!(card.signing_card().is_some());
    assert!(card.begin(&read()).is_none());
    let mut both = deferred;
    both.travel = true;
    both.card = CardPresence::Present(
        id,
        RappSigningAvailability::OnDemand,
        refineid_rapp::RappCardTravel::Available,
    );
    card.report(both);
    assert_eq!(card.signing_card(), Some(id));
    card.report(deferred);
    assert_eq!(card.signing_card(), Some(id));
    let pending = card.begin(&sign()).expect("leaf selected");
    card.report(absent(CardReader::Absent));
    assert_eq!(card.document_card(), None);
    card.report(deferred);
    assert!(!card.complete(pending));
    assert!(card.begin(&sign()).is_none());
}

#[test]
fn generic_discovery_never_prompts_the_phone_for_a_deferred_leaf() {
    let mut requester = test_requester();
    let granted = [ProfileName::CardStatus, ProfileName::DocumentSigning];
    let (pair_id, proxy_pairing) = paired(&mut requester, &granted);
    let (requester_transport, proxy_transport) = MemoryTransport::pair(CANDIDATE, DEADLINE);
    let proxy = std::thread::spawn(move || {
        let mut c = custodian_session(&proxy_pairing, proxy_transport);
        let mut deferred = present(CERTIFICATE);
        deferred.card = CardPresence::Present(
            CertificateFingerprint::of_certificate(CERTIFICATE),
            RappSigningAvailability::OnDemand,
            refineid_rapp::RappCardTravel::Unavailable,
        );
        c.report_card(deferred);
        let request = c.admit();
        c.answer_read(
            request.operation_id,
            &CardOperationResult::Certificate(CERTIFICATE.to_vec()),
        );
        assert_eq!(c.receive_close(), CloseReason::Normal);
    });
    let mut session = requester
        .connect(pair_id, requester_transport)
        .expect("loopback fixture");
    let read = CardOperation::ReadCertificate {
        kind: CertificateKind::Signature,
    };
    assert!(matches!(
        requester.execute(&mut session, &read, LIFETIME_MS),
        Ok(OperationOutcome::Rejected(ResultError::CardError))
    ));
    assert!(matches!(
        requester.read_document_certificate(&mut session, LIFETIME_MS),
        Ok(OperationOutcome::Completed(
            CardOperationResult::Certificate(_)
        ))
    ));
    requester.disconnect(&mut session, CloseReason::Normal);
    proxy.join().expect("loopback fixture");
}
