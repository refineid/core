// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Tests covering granted periods, status history rules, digital identities,
//! and trust-anchor judging.

use super::fixture::{
    AFTER, ANCHORED_SERVICE_COUNT, CA, DIRECTIVE_YEAR, FETCHED, GRANTED, INSIDE, ISSUED,
    NEXT_UPDATE, OTHER_TYPE, REGULATION_YEAR, TSU, WITHDRAWN, World, entry, listed,
    listed_anchors_at, new_year, period,
};
use super::xml::{identity, service, stamp, status_uri};
use super::{
    SERVICE_TYPE_CA_QC, SERVICE_TYPE_TSA_QTST, ServiceStatus, TrustAnchors, TrustService,
    TrustedList, directive_regime_end,
};
use crate::testkit::day;
use crate::verification::trust::{
    AnchorRole, CertificationPath, GrantedPeriod, MaterialPool, When, judge,
};
use refineid_cms::x509::OwnedCert;

#[test]
fn granted_periods_follow_the_status_history() {
    let world = World::new();
    let (lists, _cache) = world.lists();
    let list = lists.national()[0].outcome().expect("reads");
    let [ca, tsu, other] = crate::verification::exactly(list.services(), "three services");
    assert_eq!(
        ca.granted_periods(),
        vec![GrantedPeriod::new(day(GRANTED), None).expect("a period")],
        "supervision starting after the Directive regime ended grants nothing"
    );
    assert_eq!(
        tsu.granted_periods(),
        vec![GrantedPeriod::new(day(GRANTED), Some(day(WITHDRAWN))).expect("a period")]
    );
    assert_eq!(
        other.granted_periods(),
        Vec::new(),
        "a type no anchor is taken from grants nothing"
    );

    let anchors = listed_anchors_at(&lists, day(FETCHED));
    assert_eq!(
        anchors.anchors().len(),
        ANCHORED_SERVICE_COUNT,
        "the two granted services anchor and nothing else does"
    );
    assert_eq!(anchors.fetched_at(), Some(day(FETCHED)));
    assert_eq!(anchors.lists_valid_until(), Some(day(NEXT_UPDATE)));
}

#[test]
fn a_signer_under_a_listed_ca_is_anchored() {
    let world = World::new();
    let (lists, _cache) = world.lists();
    let anchors = listed_anchors_at(&lists, day(FETCHED));
    let mut pool = MaterialPool::new();
    pool.add_anchors(&anchors);
    let signer = OwnedCert::from_der(&world.signer).expect("the signer parses");
    let verdict = judge(
        &signer,
        &pool,
        &anchors,
        AnchorRole::CertificateIssuing,
        When {
            at: day(INSIDE),
            now: day(FETCHED),
        },
    );
    assert_eq!(
        verdict.path,
        CertificationPath::Anchored(vec![OwnedCert::from_der(&world.ca).expect("the CA parses")])
    );
    let before_supervision = judge(
        &signer,
        &pool,
        &anchors,
        AnchorRole::CertificateIssuing,
        When {
            at: day(ISSUED),
            now: day(FETCHED),
        },
    );
    assert!(
        !before_supervision.path.is_anchored(),
        "before the first granting status the CA anchors nothing"
    );
}

#[test]
fn a_withdrawn_time_stamping_service_anchors_only_until_its_withdrawal() {
    let world = World::new();
    let (lists, _cache) = world.lists();
    let anchors = listed_anchors_at(&lists, day(FETCHED));
    let pool = MaterialPool::new();
    let tsu = OwnedCert::from_der(&world.tsu).expect("the TSU parses");
    let judged_at = |at: u8| {
        judge(
            &tsu,
            &pool,
            &anchors,
            AnchorRole::TimeStamping,
            When {
                at: day(at),
                now: day(FETCHED),
            },
        )
        .path
    };
    assert_eq!(judged_at(INSIDE), CertificationPath::Anchored(Vec::new()));
    assert_eq!(judged_at(AFTER), CertificationPath::Partial(Vec::new()));
    assert_eq!(
        judge(
            &tsu,
            &pool,
            &anchors,
            AnchorRole::CertificateIssuing,
            When {
                at: day(INSIDE),
                now: day(FETCHED),
            },
        )
        .path,
        CertificationPath::Partial(Vec::new()),
        "a time-stamping service anchors no certificate issuing"
    );
}

#[test]
fn a_certificate_this_core_does_not_read_is_counted_and_anchors_nothing() {
    let world = World::new();
    let not_a_certificate = b"not a certificate at all";
    let services = format!(
        "{}{}",
        service(
            SERVICE_TYPE_CA_QC,
            CA,
            not_a_certificate,
            (ServiceStatus::Granted, GRANTED),
            &[],
        ),
        service(
            SERVICE_TYPE_TSA_QTST,
            TSU,
            &world.tsu,
            (ServiceStatus::Granted, GRANTED),
            &[],
        )
    );
    let national = OwnedCert::from_der(&world.national).expect("parses");
    let list = TrustedList::read(world.signed_national(&services), &[national]).expect("reads");
    let [ca, tsu] = crate::verification::exactly(list.services(), "two services");
    assert!(ca.certificates().is_empty());
    assert_eq!(ca.unreadable_certificates(), 1);
    assert_eq!(tsu.unreadable_certificates(), 0);
    assert_eq!(
        ca.granted_periods(),
        vec![GrantedPeriod::new(day(GRANTED), None).expect("a period")],
        "the status still reads; only the anchor is missing"
    );
    assert_eq!(ca.anchors().len(), 0);
    assert_eq!(tsu.anchors().len(), 1);
}

#[test]
fn an_entry_of_another_service_type_closes_a_granted_period() {
    let qc = SERVICE_TYPE_CA_QC;
    let service = listed(
        entry(ServiceStatus::Granted, day(WITHDRAWN), qc),
        vec![
            entry(ServiceStatus::Granted, day(INSIDE), OTHER_TYPE),
            entry(ServiceStatus::Granted, day(ISSUED), qc),
        ],
    );
    assert_eq!(
        service.granted_periods(),
        vec![
            period(day(ISSUED), Some(day(INSIDE))),
            period(day(WITHDRAWN), None),
        ],
        "the time the service was of another type is not granted"
    );
}

#[test]
fn a_directive_status_grants_a_certificate_service_until_the_regime_ended() {
    let qc = SERVICE_TYPE_CA_QC;
    let end = directive_regime_end();
    for status in [
        ServiceStatus::UnderSupervision,
        ServiceStatus::SupervisionInCessation,
        ServiceStatus::Accredited,
    ] {
        let last = listed(entry(status, new_year(DIRECTIVE_YEAR), qc), Vec::new());
        assert_eq!(
            last.granted_periods(),
            vec![period(new_year(DIRECTIVE_YEAR), Some(end))],
            "a Directive status as the last status grants until the regime ended"
        );
        let granted_later = listed(
            entry(ServiceStatus::Granted, new_year(REGULATION_YEAR), qc),
            vec![entry(status, new_year(DIRECTIVE_YEAR), qc)],
        );
        assert_eq!(
            granted_later.granted_periods(),
            vec![
                period(new_year(DIRECTIVE_YEAR), Some(end)),
                period(new_year(REGULATION_YEAR), None),
            ],
            "the gap between the regime's end and the later grant is not granted"
        );
        let after_the_regime = listed(entry(status, new_year(REGULATION_YEAR), qc), Vec::new());
        assert_eq!(after_the_regime.granted_periods(), Vec::new());
        let time_stamping = listed(
            entry(status, new_year(DIRECTIVE_YEAR), SERVICE_TYPE_TSA_QTST),
            Vec::new(),
        );
        assert_eq!(
            time_stamping.granted_periods(),
            Vec::new(),
            "a Directive status grants a time-stamping service nothing"
        );
    }
}

#[test]
fn of_statuses_at_one_instant_the_most_recent_counts() {
    let qc = SERVICE_TYPE_CA_QC;
    let withdrawn_after_a_same_instant_grant = listed(
        entry(ServiceStatus::Granted, day(AFTER), qc),
        vec![
            entry(ServiceStatus::Withdrawn, day(WITHDRAWN), qc),
            entry(ServiceStatus::Granted, day(WITHDRAWN), qc),
            entry(ServiceStatus::Granted, day(GRANTED), qc),
        ],
    );
    assert_eq!(
        withdrawn_after_a_same_instant_grant.granted_periods(),
        vec![
            period(day(GRANTED), Some(day(WITHDRAWN))),
            period(day(AFTER), None),
        ]
    );
    let withdrawn_at_its_grant = listed(
        entry(ServiceStatus::Withdrawn, day(GRANTED), qc),
        vec![entry(ServiceStatus::Granted, day(GRANTED), qc)],
    );
    assert_eq!(
        withdrawn_at_its_grant.granted_periods(),
        Vec::new(),
        "a status withdrawn at the instant it was granted grants nothing"
    );
}

#[test]
fn history_digital_identity_binds_its_period_only_to_its_own_certificate() {
    let world = World::new();
    let old_cert = world.ca.clone();
    let current_cert = world.tsu.clone();
    let service_xml = format!(
        "<TSPService><ServiceInformation><ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier><ServiceName><Name xml:lang=\"en\">{CA}</Name></ServiceName>{}<ServiceStatus>{}</ServiceStatus><StatusStartingTime>{}</StatusStartingTime></ServiceInformation><ServiceHistory><ServiceHistoryInstance><ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier><ServiceName><Name xml:lang=\"en\">{CA}</Name></ServiceName>{}<ServiceStatus>{}</ServiceStatus><StatusStartingTime>{}</StatusStartingTime></ServiceHistoryInstance></ServiceHistory></TSPService>",
        identity(&current_cert),
        status_uri(ServiceStatus::Granted),
        stamp(day(WITHDRAWN)),
        identity(&old_cert),
        status_uri(ServiceStatus::Granted),
        stamp(day(GRANTED)),
    );
    let national = OwnedCert::from_der(&world.national).expect("parses");
    let list = TrustedList::read(world.signed_national(&service_xml), &[national]).expect("reads");
    let anchors = TrustAnchors::new(
        list.services()
            .iter()
            .flat_map(TrustService::anchors)
            .collect(),
    );
    let old_owned = OwnedCert::from_der(&old_cert).expect("old parses");
    let current_owned = OwnedCert::from_der(&current_cert).expect("current parses");

    // Inside period 1 (GRANTED..WITHDRAWN): only the historical cert is anchored.
    assert!(anchors.is_anchor(
        old_owned.view(),
        AnchorRole::CertificateIssuing,
        day(INSIDE)
    ));
    assert!(!anchors.is_anchor(
        current_owned.view(),
        AnchorRole::CertificateIssuing,
        day(INSIDE)
    ));

    // After rotation (AFTER > WITHDRAWN): only the current cert is anchored.
    assert!(anchors.is_anchor(
        current_owned.view(),
        AnchorRole::CertificateIssuing,
        day(AFTER)
    ));
    assert!(!anchors.is_anchor(old_owned.view(), AnchorRole::CertificateIssuing, day(AFTER)));
}
