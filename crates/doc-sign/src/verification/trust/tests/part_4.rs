// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    ANSWERED, ENDS, FIRST_LOOPING_SERIAL, INTERMEDIATE, JUNK_CERTIFICATES, JUNK_RESPONDER,
    JUNK_RESPONSES, LOOPING, LOOPING_CERTIFICATES, REISSUED_PATHS, REVOKED, ROOT,
    SECOND_CROSS_SERIAL, SECOND_ROOT, SIGNER, SIGNER_SERIAL, SUB_INTERMEDIATE_SERIAL, THIRD_ROOT,
    THIRD_ROOT_SERIAL, TWO_PATH_VERIFICATIONS, TWO_STEP_VERIFICATIONS, VALIDATED, at, chain,
    cross_certified, der_path, issuing, signer_revocation, spec,
};
use super::{
    AnchorRole, CrlReason, CrossCertified, GrantedPeriod, MAX_PATH_DEPTH,
    MAX_PATH_SEARCH_VERIFICATIONS, MAX_REVOCATION_VERIFICATIONS, OcspSpec, OwnedCert,
    ResponderIndex, ResponderName, Revocation, RevocationBudget, TestCurve, TestKey, TrustAnchor,
    TrustAnchors, ValidationMaterial, ca_extensions, certificate, crl_with_reason, day, judge,
    junk_certificates, junk_responses, ocsp_response, search,
};

const BASE_CHAIN_CERTS: usize = 2;
const BELOW_BUDGET_JUNK_COUNT: usize = 5;

#[test]
fn a_compromise_counts_whatever_the_proof_of_existence() {
    let compromised = Revocation::Revoked {
        at: day(ANSWERED),
        reason: Some(CrlReason::KeyCompromise),
    };
    let superseded = Revocation::Revoked {
        at: day(ANSWERED),
        reason: Some(CrlReason::Superseded),
    };
    assert!(compromised.revoked_before(Some(day(REVOKED))));
    assert!(!superseded.revoked_before(Some(day(REVOKED))));

    let chain = chain(ENDS);
    for (reason, from_crl) in [
        (CrlReason::KeyCompromise, true),
        (CrlReason::CaCompromise, false),
    ] {
        let mut pool = chain.pool();
        let issuer = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");
        if from_crl {
            pool.add_material(&ValidationMaterial {
                certificates: Vec::new(),
                ocsp_responses: Vec::new(),
                crls: vec![crate::testkit::crl_with_reason(
                    INTERMEDIATE,
                    &chain.intermediate_key,
                    day(ANSWERED),
                    Some(day(ENDS)),
                    &[SIGNER_SERIAL],
                    day(REVOKED),
                    Some(reason),
                )],
            });
        } else {
            pool.add_material(&ValidationMaterial {
                certificates: Vec::new(),
                ocsp_responses: vec![ocsp_response(&OcspSpec {
                    responder_key: &chain.intermediate_key,
                    responder: ResponderName::ByName(INTERMEDIATE),
                    issuer: &issuer,
                    serial: SIGNER_SERIAL,
                    revoked: Some(day(REVOKED)),
                    revocation_reason: Some(reason),
                    produced_at: day(ANSWERED),
                    this_update: day(ANSWERED),
                    next_update: Some(day(ENDS)),
                    embedded: Vec::new(),
                    cert_id: crate::testkit::CertIdAlgorithm::Sha1,
                    response_extensions: Vec::new(),
                })],
                crls: Vec::new(),
            });
        }
        assert_eq!(
            signer_revocation(&chain, &pool, VALIDATED),
            Revocation::Revoked {
                at: day(REVOKED),
                reason: Some(reason)
            }
        );
    }
}

#[test]
fn a_compromised_cross_certificate_revokes_every_path_carrying_its_key() {
    let fixture = cross_certified();
    // The path under the first root has no revocation data; the one
    // under the second finds its intermediate revoked for CA
    // compromise.
    let pool = fixture.pool_with(vec![fixture.cross_crl(CrlReason::CaCompromise)]);
    let verdict = fixture.judge(&pool);
    assert!(verdict.path.is_anchored());
    assert_eq!(
        verdict.revocation,
        Revocation::Revoked {
            at: day(REVOKED),
            reason: Some(CrlReason::CaCompromise)
        }
    );
    assert!(
        verdict.revocation.revoked_before(Some(day(ENDS))),
        "whatever the proof of existence"
    );
    let compromise = verdict.compromise.clone().expect("the compromise is named");
    assert_eq!(compromise.certificate().as_der(), fixture.cross);
    assert_eq!(compromise.at(), day(REVOKED));
    assert_eq!(compromise.reason(), CrlReason::CaCompromise);
    assert_eq!(
        der_path(&verdict),
        [fixture.cross.clone(), fixture.second_root.clone()],
        "reported on the path it was found on"
    );
}

#[test]
fn an_ordinary_revocation_on_one_path_leaves_the_best_path_to_decide() {
    let fixture = cross_certified();
    for reason in [CrlReason::Unspecified, CrlReason::Superseded] {
        let pool = fixture.pool_with(vec![fixture.cross_crl(reason)]);
        let verdict = fixture.judge(&pool);
        assert!(verdict.path.is_anchored());
        assert_eq!(verdict.revocation, Revocation::Unavailable);
        assert_eq!(verdict.compromise, None);
        assert_eq!(
            der_path(&verdict),
            [
                fixture.chain.intermediate.clone(),
                fixture.chain.root.clone()
            ]
        );
    }
}

#[test]
fn a_compromised_signer_revokes_every_path() {
    let fixture = cross_certified();
    let chain = &fixture.chain;
    let pool = fixture.pool_with(vec![
        CrossCertified::silent_crl(ROOT, &chain.root_key),
        CrossCertified::silent_crl(SECOND_ROOT, &fixture.second_root_key),
        crl_with_reason(
            INTERMEDIATE,
            &chain.intermediate_key,
            day(ANSWERED),
            Some(day(ENDS)),
            &[SIGNER_SERIAL],
            day(REVOKED),
            Some(CrlReason::KeyCompromise),
        ),
    ]);
    let verdict = fixture.judge(&pool);
    assert!(verdict.path.is_anchored());
    assert_eq!(
        verdict.revocation,
        Revocation::Revoked {
            at: day(REVOKED),
            reason: Some(CrlReason::KeyCompromise)
        }
    );
    assert_eq!(
        verdict
            .compromise
            .map(|compromise| compromise.certificate().as_der().to_vec()),
        Some(chain.signer.as_der().to_vec())
    );
}

#[test]
fn a_compromise_reaches_only_the_paths_carrying_its_key() {
    let fixture = cross_certified();
    // The second root is not an anchor itself; a third root
    // cross-certifies its name and key and lists that certificate
    // as CA-compromised. The path under the first root carries
    // neither key.
    let third_root_key = TestKey::derive(TestCurve::P384, b"third root");
    let third_root = certificate(
        &spec(
            THIRD_ROOT_SERIAL,
            THIRD_ROOT,
            THIRD_ROOT,
            ENDS,
            ca_extensions(),
        ),
        &third_root_key,
        &third_root_key,
    );
    let second_cross = certificate(
        &spec(
            SECOND_CROSS_SERIAL,
            SECOND_ROOT,
            THIRD_ROOT,
            ENDS,
            ca_extensions(),
        ),
        &fixture.second_root_key,
        &third_root_key,
    );
    let mut pool = fixture.pool_with(vec![crl_with_reason(
        THIRD_ROOT,
        &third_root_key,
        day(ANSWERED),
        Some(day(ENDS)),
        &[SECOND_CROSS_SERIAL],
        day(REVOKED),
        Some(CrlReason::CaCompromise),
    )]);
    pool.add_certificate_ders(&[second_cross.clone(), third_root.clone()]);
    let judged = |anchors: &[&[u8]]| {
        judge(
            &fixture.chain.signer,
            &pool,
            &TrustAnchors::new(
                anchors
                    .iter()
                    .map(|root| {
                        TrustAnchor::new(
                            OwnedCert::from_der(root).expect("root parses"),
                            AnchorRole::CertificateIssuing,
                            vec![GrantedPeriod::unbounded()],
                        )
                        .expect("an anchor")
                    })
                    .collect(),
            ),
            AnchorRole::CertificateIssuing,
            at(VALIDATED),
        )
    };

    // Under the third root alone the only path carries the
    // compromised certificate itself.
    let verdict = judged(&[&third_root]);
    assert!(verdict.path.is_anchored());
    assert_eq!(
        verdict.revocation,
        Revocation::Revoked {
            at: day(REVOKED),
            reason: Some(CrlReason::CaCompromise)
        }
    );
    assert_eq!(
        verdict
            .compromise
            .map(|compromise| compromise.certificate().as_der().to_vec()),
        Some(second_cross)
    );

    // With the first root trusted too, its path carries neither
    // the intermediate's cross-certificate nor the compromised key
    // and decides.
    let verdict = judged(&[&fixture.chain.root, &third_root]);
    assert!(verdict.path.is_anchored());
    assert_eq!(verdict.revocation, Revocation::Unavailable);
    assert_eq!(verdict.compromise, None);
    assert_eq!(
        der_path(&verdict),
        [
            fixture.chain.intermediate.clone(),
            fixture.chain.root.clone()
        ]
    );
}

#[test]
fn a_pool_of_certificates_issuing_one_another_spends_the_budget_and_anchors_nothing() {
    let chain = chain(ENDS);
    // One key under one name, reissued under many serials and
    // self-issued: every one verifiably issued every other, and none
    // reaches the anchor.
    let looping_key = TestKey::derive(TestCurve::P256, b"looping");
    let looping: Vec<Vec<u8>> = (FIRST_LOOPING_SERIAL..)
        .take(usize::from(LOOPING_CERTIFICATES))
        .map(|serial| {
            certificate(
                &spec(serial, LOOPING, LOOPING, ENDS, ca_extensions()),
                &looping_key,
                &looping_key,
            )
        })
        .collect();
    let looped_signer = OwnedCert::from_der(&certificate(
        &spec(SIGNER_SERIAL, SIGNER, LOOPING, ENDS, Vec::new()),
        &TestKey::derive(TestCurve::P256, b"looped signer"),
        &looping_key,
    ))
    .expect("signer parses");
    let mut pool = chain.pool();
    pool.add_certificate_ders(&looping);
    let anchors = issuing(&chain.root);

    let (found, spent) = search(&pool, &looped_signer, &anchors);
    assert!(found.is_empty());
    assert_eq!(spent, MAX_PATH_SEARCH_VERIFICATIONS, "the bound ends it");

    let verdict = judge(
        &looped_signer,
        &pool,
        &anchors,
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(!verdict.path.is_anchored());
    assert!(!verdict.path.certificates().is_empty());
    assert!(verdict.path.certificates().len() <= MAX_PATH_DEPTH);
    // The verdict says why: the search ran out, not the evidence.
    assert!(verdict.search_exhausted);

    // The real chain in the same pool is untouched by the loop.
    let (found, spent) = search(&pool, &chain.signer, &anchors);
    assert_eq!(found.len(), 1);
    assert_eq!(spent, TWO_STEP_VERIFICATIONS);
    let verdict = judge(
        &chain.signer,
        &pool,
        &anchors,
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(verdict.path.is_anchored());
    assert!(!verdict.search_exhausted);
}

#[test]
fn real_paths_cost_a_verification_per_step() {
    let chain = chain(ENDS);
    let anchors = issuing(&chain.root);
    let (found, spent) = search(&chain.pool(), &chain.signer, &anchors);
    assert_eq!(found.len(), 1);
    assert_eq!(spent, TWO_STEP_VERIFICATIONS);

    // The intermediate re-issued under another serial: two paths.
    let reissued = certificate(
        &spec(
            SUB_INTERMEDIATE_SERIAL,
            INTERMEDIATE,
            ROOT,
            ENDS,
            ca_extensions(),
        ),
        &chain.intermediate_key,
        &chain.root_key,
    );
    let mut pool = chain.pool();
    pool.add_certificate_ders(&[reissued]);
    let (found, spent) = search(&pool, &chain.signer, &anchors);
    assert_eq!(found.len(), REISSUED_PATHS);
    assert_eq!(spent, TWO_PATH_VERIFICATIONS);
}

#[test]
fn revocation_over_an_adversarial_pool_spends_a_bounded_budget() {
    let chain = chain(ENDS);
    let issuer = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");
    let junk_key = TestKey::derive(TestCurve::P256, b"junk");
    let attacker_key = TestKey::derive(TestCurve::P256, b"attacker");
    // Both `ResponderID` forms select every junk certificate: by
    // name they share the subject, by key they share the key.
    for responder in [
        ResponderName::ByName(JUNK_RESPONDER),
        ResponderName::ByKey(&junk_key),
    ] {
        let mut pool = chain.pool();
        pool.add_certificate_ders(&junk_certificates(&junk_key, JUNK_CERTIFICATES));
        pool.add_material(&ValidationMaterial {
            certificates: Vec::new(),
            ocsp_responses: junk_responses(
                &attacker_key,
                &issuer,
                SIGNER_SERIAL,
                JUNK_RESPONSES,
                responder,
            ),
            crls: Vec::new(),
        });
        assert_eq!(
            pool.certificates.len(),
            JUNK_CERTIFICATES + BASE_CHAIN_CERTS
        );
        assert_eq!(pool.ocsp_responses.len(), JUNK_RESPONSES);
        let mut budget = RevocationBudget::new();
        let responders = ResponderIndex::of_pool(&pool);
        let revocation = pool.revocation_of(
            chain.signer.view(),
            issuer.view(),
            at(VALIDATED),
            &mut budget,
            &responders,
        );
        assert_eq!(
            revocation,
            Revocation::Unavailable,
            "nothing genuine answers"
        );
        assert_eq!(
            budget.spent(),
            MAX_REVOCATION_VERIFICATIONS,
            "the bound ends it, not the {JUNK_RESPONSES} responses by {JUNK_CERTIFICATES} signers"
        );
    }
}

#[test]
fn a_flood_of_broken_answers_below_the_budget_leaves_genuine_answers() {
    let chain = chain(ENDS);
    let issuer = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");
    let junk_key = TestKey::derive(TestCurve::P256, b"junk");
    let attacker_key = TestKey::derive(TestCurve::P256, b"attacker");
    let mut pool = chain.pool();
    pool.add_certificate_ders(&junk_certificates(&junk_key, BELOW_BUDGET_JUNK_COUNT));
    let mut responses = vec![chain.good(), chain.intermediate_ocsp(false)];
    responses.extend(junk_responses(
        &attacker_key,
        &issuer,
        SIGNER_SERIAL,
        BELOW_BUDGET_JUNK_COUNT,
        ResponderName::ByName(JUNK_RESPONDER),
    ));
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: responses,
        crls: Vec::new(),
    });
    let verdict = judge(
        &chain.signer,
        &pool,
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(verdict.path.is_anchored());
    assert_eq!(verdict.revocation, Revocation::Good { at: day(ANSWERED) });
}
