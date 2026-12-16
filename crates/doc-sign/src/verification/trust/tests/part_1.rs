// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    ANSWERED, EARLY, ENDED_EARLY, ENDS, INTERMEDIATE, ISSUED, PATH_LEN_ZERO, REVOKED, ROOT,
    ROOT_SERIAL, SIGNER, SIGNER_SERIAL, SUB_INTERMEDIATE, SUB_INTERMEDIATE_SERIAL, VALIDATED, at,
    chain, chain_with, der_path, issuing, none, signer_revocation, spec,
};
use super::{
    AnchorError, AnchorRole, BOOLEAN, DER_TRUE, GrantedPeriod, INTEGER, KEY_USAGE_CA,
    KEY_USAGE_CA_UNUSED, MaterialPool, OcspSpec, OwnedCert, ResponderName, Revocation, SEQUENCE,
    TestCurve, TestKey, TrustAnchor, TrustAnchors, When, ca_extensions, certificate, day,
    extension, judge, key_usage, known, ocsp_response, tlv,
};

#[test]
fn a_two_step_path_to_a_trusted_root_is_anchored() {
    let chain = chain(ENDS);
    let verdict = judge(
        &chain.signer,
        &chain.pool(),
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(verdict.path.is_anchored());
    assert_eq!(
        der_path(&verdict),
        [chain.intermediate.clone(), chain.root.clone()],
        "the issuer first, the anchor last"
    );
    assert_eq!(verdict.revocation, Revocation::Unavailable);
}

#[test]
fn an_anchor_counts_only_for_its_role_and_period() {
    let chain = chain(ENDS);
    let root = OwnedCert::from_der(&chain.root).expect("root parses");
    let stamping = TrustAnchors::new(vec![
        TrustAnchor::new(
            root.clone(),
            AnchorRole::TimeStamping,
            vec![GrantedPeriod::unbounded()],
        )
        .expect("an anchor"),
    ]);
    let at = day(VALIDATED);
    let issuing_role = AnchorRole::CertificateIssuing;
    assert!(
        !judge(
            &chain.signer,
            &chain.pool(),
            &stamping,
            issuing_role,
            When { at, now: at }
        )
        .path
        .is_anchored()
    );

    let lapsed = TrustAnchors::new(vec![
        TrustAnchor::new(
            root,
            issuing_role,
            vec![GrantedPeriod::new(day(ISSUED), Some(day(EARLY))).expect("a period")],
        )
        .expect("an anchor"),
    ]);
    assert!(
        !judge(
            &chain.signer,
            &chain.pool(),
            &lapsed,
            issuing_role,
            When { at, now: at }
        )
        .path
        .is_anchored()
    );
    assert!(
        judge(
            &chain.signer,
            &chain.pool(),
            &lapsed,
            issuing_role,
            self::at(EARLY)
        )
        .path
        .is_anchored()
    );
}

#[test]
fn periods_and_anchors_are_checked_at_construction() {
    assert_eq!(
        GrantedPeriod::new(day(VALIDATED), Some(day(ISSUED))),
        Err(AnchorError::PeriodEndsBeforeStart)
    );
    let chain = chain(ENDS);
    assert_eq!(
        TrustAnchor::new(
            OwnedCert::from_der(&chain.root).expect("root parses"),
            AnchorRole::CertificateIssuing,
            Vec::new(),
        ),
        Err(AnchorError::NoGrantedPeriod)
    );
}

#[test]
fn an_intermediate_named_as_anchor_anchors_without_its_root() {
    let chain = chain(ENDS);
    let mut pool = MaterialPool::new();
    let anchors = issuing(&chain.intermediate);
    pool.add_anchors(&anchors);
    let verdict = judge(
        &chain.signer,
        &pool,
        &anchors,
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(verdict.path.is_anchored());
}

#[test]
fn a_root_outside_the_anchors_leaves_the_path_unanchored() {
    let chain = chain(ENDS);
    let verdict = judge(
        &chain.signer,
        &chain.pool(),
        &none(),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(!verdict.path.is_anchored());
    assert_eq!(
        der_path(&verdict),
        [chain.intermediate.clone(), chain.root.clone()],
        "the partial path as far as the pool reaches"
    );
}

#[test]
fn an_issuer_expired_at_the_validation_time_is_no_issuer() {
    let chain = chain(ENDED_EARLY);
    let verdict = judge(
        &chain.signer,
        &chain.pool(),
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(!verdict.path.is_anchored());
    assert!(verdict.path.certificates().is_empty());
    assert_eq!(verdict.revocation, Revocation::Unavailable);
}

#[test]
fn a_signer_expired_at_the_validation_time_is_not_anchored() {
    let chain = chain_with(ENDS, ENDED_EARLY, ca_extensions());
    let verdict = judge(
        &chain.signer,
        &chain.pool(),
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(!verdict.path.is_anchored());
    assert!(!verdict.path.certificates().is_empty());
}

#[test]
fn an_expired_anchor_signer_is_not_anchored() {
    let chain = chain_with(ENDED_EARLY, ENDS, ca_extensions());
    let expired_anchor = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");
    let verdict = judge(
        &expired_anchor,
        &MaterialPool::new(),
        &issuing(&chain.intermediate),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(!verdict.path.is_anchored());
    assert_eq!(verdict.revocation, Revocation::Unavailable);
}

#[test]
fn an_issuer_with_name_constraints_is_not_used() {
    let mut extensions = ca_extensions();
    extensions.push(extension(
        crate::oids::NAME_CONSTRAINTS,
        true,
        &tlv(SEQUENCE, []),
    ));
    let chain = chain_with(ENDS, ENDS, extensions);
    let verdict = judge(
        &chain.signer,
        &chain.pool(),
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(!verdict.path.is_anchored());
    assert!(verdict.path.certificates().is_empty());
}

#[test]
fn a_path_length_constraint_is_honoured() {
    let chain = chain_with(
        ENDS,
        ENDS,
        vec![
            extension(
                known::BASIC_CONSTRAINTS,
                true,
                &tlv(SEQUENCE, {
                    let mut body = tlv(BOOLEAN, [DER_TRUE]);
                    body.extend_from_slice(&tlv(INTEGER, [PATH_LEN_ZERO]));
                    body
                }),
            ),
            key_usage(KEY_USAGE_CA_UNUSED, KEY_USAGE_CA),
        ],
    );
    let sub_key = TestKey::derive(TestCurve::P256, b"sub-intermediate");
    let sub = certificate(
        &spec(
            SUB_INTERMEDIATE_SERIAL,
            SUB_INTERMEDIATE,
            INTERMEDIATE,
            ENDS,
            ca_extensions(),
        ),
        &sub_key,
        &chain.intermediate_key,
    );
    let deep_signer = certificate(
        &spec(SIGNER_SERIAL, SIGNER, SUB_INTERMEDIATE, ENDS, Vec::new()),
        &TestKey::derive(TestCurve::P256, b"deep signer"),
        &sub_key,
    );
    let mut pool = chain.pool();
    pool.add_certificate_ders(&[sub]);
    let anchors = issuing(&chain.root);
    let at = day(VALIDATED);
    let role = AnchorRole::CertificateIssuing;
    assert!(
        judge(&chain.signer, &pool, &anchors, role, When { at, now: at })
            .path
            .is_anchored()
    );
    let deep = OwnedCert::from_der(&deep_signer).expect("signer parses");
    assert!(
        !judge(&deep, &pool, &anchors, role, When { at, now: at })
            .path
            .is_anchored()
    );
}

#[test]
fn a_cycle_of_cross_signed_issuers_ends() {
    let chain = chain(ENDS);
    // The intermediate's key also issues a certificate for the root's
    // name and key, so the root and the intermediate issue each
    // other.
    let cross = certificate(
        &spec(ROOT_SERIAL, ROOT, INTERMEDIATE, ENDS, ca_extensions()),
        &chain.root_key,
        &chain.intermediate_key,
    );
    let mut pool = chain.pool();
    pool.add_certificate_ders(&[cross]);
    let verdict = judge(
        &chain.signer,
        &pool,
        &none(),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(!verdict.path.is_anchored());
}

#[test]
fn a_verified_good_ocsp_answer_is_good_as_of_its_production() {
    let chain = chain(ENDS);
    let pool = chain.pool_with(
        vec![chain.good(), chain.intermediate_ocsp(false)],
        Vec::new(),
    );
    let verdict = judge(
        &chain.signer,
        &pool,
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert_eq!(verdict.revocation, Revocation::Good { at: day(ANSWERED) });
}

#[test]
fn a_verified_revoked_answer_carries_its_revocation_time_whatever_its_window() {
    let chain = chain(ENDS);
    let pool = chain.pool_with(
        vec![chain.ocsp(true, REVOKED, Some(ENDED_EARLY))],
        Vec::new(),
    );
    assert_eq!(
        signer_revocation(&chain, &pool, VALIDATED),
        Revocation::Revoked {
            at: day(REVOKED),
            reason: None
        }
    );
}

#[test]
fn an_answer_that_expired_before_the_validation_time_is_unavailable() {
    let chain = chain(ENDS);
    let pool = chain.pool_with(
        vec![chain.ocsp(false, ISSUED, Some(ENDED_EARLY))],
        Vec::new(),
    );
    assert_eq!(
        signer_revocation(&chain, &pool, VALIDATED),
        Revocation::Unavailable
    );
}

#[test]
fn an_answer_produced_after_the_validation_time_within_the_signer_validity_is_good() {
    let chain = chain(ENDS);
    let pool = chain.pool_with(vec![chain.good()], Vec::new());
    assert_eq!(
        signer_revocation(&chain, &pool, ENDED_EARLY),
        Revocation::Good { at: day(ANSWERED) }
    );
}

#[test]
fn an_answer_produced_after_the_signer_expired_is_unavailable() {
    let chain = chain_with(ENDS, ENDED_EARLY, ca_extensions());
    let pool = chain.pool_with(vec![chain.good()], Vec::new());
    assert_eq!(
        signer_revocation(&chain, &pool, EARLY),
        Revocation::Unavailable
    );
}

#[test]
fn an_ocsp_answer_signed_by_a_stranger_is_unavailable() {
    let chain = chain(ENDS);
    let issuer = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");
    let forged = ocsp_response(&OcspSpec {
        responder_key: &chain.root_key,
        responder: ResponderName::ByName(INTERMEDIATE),
        issuer: &issuer,
        serial: SIGNER_SERIAL,
        revoked: Some(day(REVOKED)),
        produced_at: day(ANSWERED),
        this_update: day(ANSWERED),
        next_update: None,
        embedded: Vec::new(),
        cert_id: crate::testkit::CertIdAlgorithm::Sha1,
        revocation_reason: None,
        response_extensions: Vec::new(),
    });
    let pool = chain.pool_with(vec![forged], Vec::new());
    assert_eq!(
        signer_revocation(&chain, &pool, VALIDATED),
        Revocation::Unavailable
    );
}

#[test]
fn a_verified_crl_listing_the_signer_is_revoked_and_one_without_is_good() {
    let chain = chain(ENDS);
    let pool = chain.pool_with(Vec::new(), vec![chain.crl(&[SIGNER_SERIAL])]);
    assert_eq!(
        signer_revocation(&chain, &pool, VALIDATED),
        Revocation::Revoked {
            at: day(REVOKED),
            reason: None
        }
    );
    let pool = chain.pool_with(Vec::new(), vec![chain.crl(&[ROOT_SERIAL])]);
    assert_eq!(
        signer_revocation(&chain, &pool, VALIDATED),
        Revocation::Good { at: day(ANSWERED) }
    );
}

#[test]
fn a_crl_revocation_outweighs_an_ocsp_good() {
    let chain = chain(ENDS);
    let pool = chain.pool_with(
        vec![chain.good(), chain.intermediate_ocsp(false)],
        vec![chain.crl(&[SIGNER_SERIAL])],
    );
    let verdict = judge(
        &chain.signer,
        &pool,
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(verdict.path.is_anchored());
    assert_eq!(
        verdict.revocation,
        Revocation::Revoked {
            at: day(REVOKED),
            reason: None
        }
    );
}
