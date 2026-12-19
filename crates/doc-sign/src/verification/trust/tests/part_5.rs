// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    ANSWERED, ELSEWHERE_SERIAL, ENDED_EARLY, ENDS, INTERMEDIATE, ISSUED, JUNK_CERTIFICATES,
    JUNK_CRLS, JUNK_RESPONDER, JUNK_RESPONSES, REVOKED, SIGNER_SERIAL, VALIDATED, at, chain,
};
use super::{
    MAX_REVOCATION_VERIFICATIONS, OwnedCert, ResponderIndex, ResponderName, Revocation,
    RevocationBudget, TestCurve, TestKey, ValidationMaterial, day, junk_certificates, junk_crls,
    junk_responses, second, wrong_key_junk_crls,
};

const UNRELATED_JUNK_CRLS: usize = 10;
const ABSENCE_CHECK_CRLS: usize = 3;
const LATEST_ABSENCE_SECOND: u64 = 2;

#[test]
fn answers_about_another_certificate_cost_no_verification() {
    let chain = chain(ENDS);
    let issuer = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");
    let junk_key = TestKey::derive(TestCurve::P256, b"junk");
    let attacker_key = TestKey::derive(TestCurve::P256, b"attacker");
    let mut pool = chain.pool();
    pool.add_certificate_ders(&junk_certificates(&junk_key, JUNK_CERTIFICATES));
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: junk_responses(
            &attacker_key,
            &issuer,
            ELSEWHERE_SERIAL,
            JUNK_RESPONSES,
            ResponderName::ByName(JUNK_RESPONDER),
        ),
        crls: Vec::new(),
    });
    let mut budget = RevocationBudget::new();
    let responders = ResponderIndex::of_pool(&pool);
    let revocation = pool.revocation_of(
        chain.signer.view(),
        issuer.view(),
        at(VALIDATED),
        &mut budget,
        &responders,
    );
    assert_eq!(revocation, Revocation::Unavailable);
    assert_eq!(
        budget.spent(),
        0,
        "relevance is screened before any signature"
    );
}

#[test]
fn crls_from_the_judged_issuer_are_budgeted_and_others_are_free() {
    let chain = chain(ENDS);
    let issuer = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");
    // Badly signed lists from the judged issuer's own name: each
    // costs a verification, past the budget they are no answers.
    let attacker_key = TestKey::derive(TestCurve::P384, b"crl attacker");
    let mut pool = chain.pool();
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: Vec::new(),
        crls: wrong_key_junk_crls(
            INTERMEDIATE,
            &attacker_key,
            SIGNER_SERIAL,
            ANSWERED,
            Some(ENDS),
            JUNK_CRLS,
        ),
    });
    assert_eq!(pool.crls.len(), JUNK_CRLS);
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
        "the bound ends it"
    );

    // Lists from another issuer never reach a signature.
    let mut pool = chain.pool();
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: Vec::new(),
        crls: junk_crls(
            JUNK_RESPONDER,
            &attacker_key,
            SIGNER_SERIAL,
            ANSWERED,
            Some(ENDS),
            UNRELATED_JUNK_CRLS,
        ),
    });
    let mut budget = RevocationBudget::new();
    let responders = ResponderIndex::of_pool(&pool);
    let revocation = pool.revocation_of(
        chain.signer.view(),
        issuer.view(),
        at(VALIDATED),
        &mut budget,
        &responders,
    );
    assert_eq!(revocation, Revocation::Unavailable);
    assert_eq!(
        budget.spent(),
        0,
        "another issuer's lists cost no verification"
    );

    // Expired lists from the judged issuer that do not name the
    // signer cannot speak for it either.
    let mut pool = chain.pool();
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: Vec::new(),
        crls: junk_crls(
            INTERMEDIATE,
            &attacker_key,
            ELSEWHERE_SERIAL,
            ISSUED,
            Some(ENDED_EARLY),
            UNRELATED_JUNK_CRLS,
        ),
    });
    let mut budget = RevocationBudget::new();
    let responders = ResponderIndex::of_pool(&pool);
    let revocation = pool.revocation_of(
        chain.signer.view(),
        issuer.view(),
        at(VALIDATED),
        &mut budget,
        &responders,
    );
    assert_eq!(revocation, Revocation::Unavailable);
    assert_eq!(
        budget.spent(),
        0,
        "an expired list that names another serial costs no verification"
    );

    // A current list from the judged issuer that omits the signer
    // is absence evidence, and still verified.
    let mut pool = chain.pool();
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: Vec::new(),
        crls: junk_crls(
            INTERMEDIATE,
            &chain.intermediate_key,
            ELSEWHERE_SERIAL,
            ANSWERED,
            Some(ENDS),
            ABSENCE_CHECK_CRLS,
        ),
    });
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
        Revocation::Good {
            at: second(ANSWERED, LATEST_ABSENCE_SECOND)
        }
    );
    assert_eq!(
        budget.spent(),
        ABSENCE_CHECK_CRLS,
        "each absence is checked"
    );
}

#[test]
fn junk_ordered_before_a_genuine_revocation_starves_it_to_unavailable() {
    let chain = chain(ENDS);
    let issuer = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");
    let junk_key = TestKey::derive(TestCurve::P256, b"junk");
    let attacker_key = TestKey::derive(TestCurve::P256, b"attacker");
    for responder in [
        ResponderName::ByName(JUNK_RESPONDER),
        ResponderName::ByKey(&junk_key),
    ] {
        let mut pool = chain.pool();
        pool.add_certificate_ders(&junk_certificates(&junk_key, JUNK_CERTIFICATES));
        let mut responses = junk_responses(
            &attacker_key,
            &issuer,
            SIGNER_SERIAL,
            JUNK_RESPONSES,
            responder,
        );
        responses.push(chain.ocsp(true, ANSWERED, Some(ENDS)));
        pool.add_material(&ValidationMaterial {
            certificates: Vec::new(),
            ocsp_responses: responses,
            crls: Vec::new(),
        });
        let mut budget = RevocationBudget::new();
        let responders = ResponderIndex::of_pool(&pool);
        let revocation = pool.revocation_of(
            chain.signer.view(),
            issuer.view(),
            at(VALIDATED),
            &mut budget,
            &responders,
        );
        // The pool is the document's to order; junk first reads
        // like the genuine answer omitted, never like a better
        // answer.
        assert_eq!(revocation, Revocation::Unavailable);
        assert_eq!(budget.spent(), MAX_REVOCATION_VERIFICATIONS);
    }
}

#[test]
fn a_response_whose_signer_is_nowhere_costs_no_verification() {
    let chain = chain(ENDS);
    let issuer = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");
    let attacker_key = TestKey::derive(TestCurve::P256, b"attacker");
    // Relevant entries, so the screen passes, but a `ResponderID`
    // no pooled certificate carries and the issuer does not match.
    for responder in [
        ResponderName::ByName("Unknown Responder"),
        ResponderName::ByKey(&attacker_key),
    ] {
        let mut pool = chain.pool();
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
        let mut budget = RevocationBudget::new();
        let responders = ResponderIndex::of_pool(&pool);
        let revocation = pool.revocation_of(
            chain.signer.view(),
            issuer.view(),
            at(VALIDATED),
            &mut budget,
            &responders,
        );
        assert_eq!(revocation, Revocation::Unavailable);
        assert_eq!(budget.spent(), 0, "a miss looks up nothing to try");
    }
}

#[test]
fn a_listed_revocation_counts_whatever_the_window_but_a_stale_list_is_no_answer() {
    let chain = chain(ENDS);
    let issuer = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");
    // A genuine list naming the signer, expired: the revocation
    // counts, window or not.
    let mut pool = chain.pool();
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: Vec::new(),
        crls: junk_crls(
            INTERMEDIATE,
            &chain.intermediate_key,
            SIGNER_SERIAL,
            ISSUED,
            Some(ENDED_EARLY),
            1,
        ),
    });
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
        Revocation::Revoked {
            at: day(REVOKED),
            reason: None
        }
    );
    assert_eq!(budget.spent(), 1);

    // A genuine list naming the signer, with no `nextUpdate`.
    let mut pool = chain.pool();
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: Vec::new(),
        crls: junk_crls(
            INTERMEDIATE,
            &chain.intermediate_key,
            SIGNER_SERIAL,
            ANSWERED,
            None,
            1,
        ),
    });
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
        Revocation::Revoked {
            at: day(REVOKED),
            reason: None
        }
    );
    assert_eq!(budget.spent(), 1);

    // Self-stale lists, genuine signatures or not: stale is
    // decided before entries, so neither verifies.
    let mut pool = chain.pool();
    let mut lists = junk_crls(
        INTERMEDIATE,
        &chain.intermediate_key,
        SIGNER_SERIAL,
        ANSWERED,
        Some(ISSUED),
        1,
    );
    lists.extend(junk_crls(
        INTERMEDIATE,
        &chain.intermediate_key,
        ELSEWHERE_SERIAL,
        ANSWERED,
        Some(ISSUED),
        1,
    ));
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: Vec::new(),
        crls: lists,
    });
    let mut budget = RevocationBudget::new();
    let responders = ResponderIndex::of_pool(&pool);
    let revocation = pool.revocation_of(
        chain.signer.view(),
        issuer.view(),
        at(VALIDATED),
        &mut budget,
        &responders,
    );
    assert_eq!(revocation, Revocation::Unavailable);
    assert_eq!(budget.spent(), 0);

    // A post-dated list the issuer genuinely signed: its window
    // speaks for nothing.
    let mut pool = chain.pool();
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: Vec::new(),
        crls: junk_crls(
            INTERMEDIATE,
            &chain.intermediate_key,
            ELSEWHERE_SERIAL,
            VALIDATED + 1,
            Some(ENDS),
            1,
        ),
    });
    let mut budget = RevocationBudget::new();
    let responders = ResponderIndex::of_pool(&pool);
    let revocation = pool.revocation_of(
        chain.signer.view(),
        issuer.view(),
        at(VALIDATED),
        &mut budget,
        &responders,
    );
    assert_eq!(revocation, Revocation::Unavailable);
    assert_eq!(budget.spent(), 0);
}
