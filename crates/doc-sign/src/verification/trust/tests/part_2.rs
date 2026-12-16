// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    ANSWERED, EARLY, ENDED_EARLY, ENDS, INTERMEDIATE, ISSUED, REVOKED, ROOT_SERIAL, VALIDATED, at,
    chain, chain_with, issuing, none, signer_revocation,
};
use super::{
    AnchorRole, GrantedPeriod, KEY_USAGE_CA, KEY_USAGE_CA_UNUSED, Revocation, ValidationMaterial,
    When, crl, day, judge, key_usage,
};

const POOL_CHAIN_CERTS: usize = 2;

#[test]
fn a_revoked_intermediate_revokes_the_path() {
    let chain = chain(ENDS);
    let pool = chain.pool_with(
        vec![chain.good(), chain.intermediate_ocsp(true)],
        Vec::new(),
    );
    let verdict = judge(
        &chain.signer,
        &pool,
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert_eq!(
        verdict.revocation,
        Revocation::Revoked {
            at: day(REVOKED),
            reason: None
        }
    );
}

#[test]
fn an_unanswered_intermediate_leaves_the_path_unavailable() {
    let chain = chain(ENDS);
    let pool = chain.pool_with(vec![chain.good()], Vec::new());
    let verdict = judge(
        &chain.signer,
        &pool,
        &issuing(&chain.root),
        AnchorRole::CertificateIssuing,
        at(VALIDATED),
    );
    assert!(verdict.path.is_anchored());
    assert_eq!(verdict.revocation, Revocation::Unavailable);
    assert_eq!(
        signer_revocation(&chain, &pool, VALIDATED),
        Revocation::Good { at: day(ANSWERED) }
    );
}

#[test]
fn an_answer_without_next_update_counts_only_when_produced_after_the_validation_time() {
    let chain = chain(ENDS);
    let early = chain.pool_with(vec![chain.ocsp(false, ISSUED, None)], Vec::new());
    assert_eq!(
        signer_revocation(&chain, &early, VALIDATED),
        Revocation::Unavailable
    );
    let later = chain.pool_with(vec![chain.ocsp(false, ANSWERED, None)], Vec::new());
    assert_eq!(
        signer_revocation(&chain, &later, EARLY),
        Revocation::Good { at: day(ANSWERED) }
    );
}

#[test]
fn a_revocation_counts_against_the_proof_of_existence() {
    let revoked = Revocation::Revoked {
        at: day(REVOKED),
        reason: None,
    };
    assert!(revoked.revoked_before(None));
    assert!(revoked.revoked_before(Some(day(REVOKED))));
    assert!(revoked.revoked_before(Some(day(VALIDATED))));
    assert!(!revoked.revoked_before(Some(day(ISSUED))));
    assert!(!Revocation::Unavailable.revoked_before(None));
    assert!(!Revocation::Good { at: day(ANSWERED) }.revoked_before(None));
}

#[test]
fn the_pool_holds_each_item_once_and_skips_unreadable_ones() {
    let chain = chain(ENDS);
    let mut pool = chain.pool();
    pool.add_certificate_ders(&[chain.root.clone(), b"not a certificate".to_vec()]);
    pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: vec![chain.good(), chain.good(), b"not an answer".to_vec()],
        crls: vec![b"not a list".to_vec()],
    });
    assert_eq!(pool.certificates.len(), POOL_CHAIN_CERTS);
    assert_eq!(pool.ocsp_responses.len(), 1);
    assert!(pool.crls.is_empty());
}

/// A granted period is inclusive at both ends.
#[test]
fn a_granted_period_covers_both_ends() {
    let period = GrantedPeriod::new(day(ISSUED), Some(day(ENDED_EARLY))).expect("a period");
    assert!(period.covers(day(ISSUED)));
    assert!(period.covers(day(ENDED_EARLY)));
    assert!(!period.covers(day(ANSWERED)));
    assert!(GrantedPeriod::unbounded().covers(day(ENDS)));
}

#[test]
fn an_issuer_without_basic_constraints_or_cert_sign_is_not_used() {
    for extensions in [
        vec![key_usage(KEY_USAGE_CA_UNUSED, KEY_USAGE_CA)],
        vec![
            crate::testkit::ca_basic_constraints(),
            key_usage(
                crate::testkit::KEY_USAGE_DIGITAL_SIGNATURE_UNUSED,
                crate::testkit::KEY_USAGE_DIGITAL_SIGNATURE,
            ),
        ],
    ] {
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
}

#[test]
fn a_crl_without_next_update_speaks_only_for_its_this_update_or_earlier() {
    let chain = chain(ENDS);
    let open_ended = crl(
        INTERMEDIATE,
        &chain.intermediate_key,
        day(ANSWERED),
        None,
        &[ROOT_SERIAL],
        day(REVOKED),
    );
    let pool = chain.pool_with(Vec::new(), vec![open_ended]);
    assert_eq!(
        signer_revocation(&chain, &pool, ANSWERED),
        Revocation::Good { at: day(ANSWERED) }
    );
    assert_eq!(
        signer_revocation(&chain, &pool, EARLY),
        Revocation::Good { at: day(ANSWERED) }
    );
    assert_eq!(
        signer_revocation(&chain, &pool, VALIDATED),
        Revocation::Unavailable
    );
}

#[test]
fn an_answer_dated_after_the_clock_is_refused() {
    let chain = chain(ENDS);
    let ocsp = chain.pool_with(vec![chain.good()], Vec::new());
    let crl = chain.pool_with(Vec::new(), vec![chain.crl(&[ROOT_SERIAL])]);
    for pool in [ocsp, crl] {
        let judged_at = |now: u8| {
            judge(
                &chain.signer,
                &pool,
                &none(),
                AnchorRole::CertificateIssuing,
                When {
                    at: day(EARLY),
                    now: day(now),
                },
            )
            .revocation
        };
        assert_eq!(judged_at(VALIDATED), Revocation::Good { at: day(ANSWERED) });
        assert_eq!(judged_at(EARLY), Revocation::Unavailable, "post-dated");
    }
}
