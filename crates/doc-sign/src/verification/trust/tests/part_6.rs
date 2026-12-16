// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::helpers::{
    ANSWERED, ENDS, INTERMEDIATE, RESPONDER, RESPONDER_SERIAL, SIGNER_SERIAL, VALIDATED, at, chain,
    spec,
};
use super::{
    OcspSpec, OwnedCert, ResponderIndex, ResponderName, Revocation, RevocationBudget, TestCurve,
    TestKey, ValidationMaterial, certificate, day, ocsp_responder_extensions, ocsp_response,
};

#[test]
fn a_delegated_responder_found_in_the_pool_answers() {
    let chain = chain(ENDS);
    let issuer = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");
    let responder_key = TestKey::derive(TestCurve::P256, b"ocsp responder");
    let responder = certificate(
        &spec(
            RESPONDER_SERIAL,
            RESPONDER,
            INTERMEDIATE,
            ENDS,
            ocsp_responder_extensions(true),
        ),
        &responder_key,
        &chain.intermediate_key,
    );
    for responder_id in [
        ResponderName::ByName(RESPONDER),
        ResponderName::ByKey(&responder_key),
    ] {
        let mut pool = chain.pool();
        pool.add_certificate_ders(std::slice::from_ref(&responder));
        pool.add_material(&ValidationMaterial {
            certificates: Vec::new(),
            ocsp_responses: vec![ocsp_response(&OcspSpec {
                responder_key: &responder_key,
                responder: responder_id,
                issuer: &issuer,
                serial: SIGNER_SERIAL,
                revoked: None,
                produced_at: day(ANSWERED),
                this_update: day(ANSWERED),
                next_update: Some(day(ENDS)),
                embedded: Vec::new(),
                cert_id: crate::testkit::CertIdAlgorithm::Sha1,
                revocation_reason: None,
                response_extensions: Vec::new(),
            })],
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
        assert_eq!(revocation, Revocation::Good { at: day(ANSWERED) });
        assert_eq!(budget.spent(), 1, "the pooled signer is found at once");
    }
}

#[test]
fn future_dated_revoked_ocsp_and_crl_are_rejected() {
    let chain = chain(ENDS);
    let issuer = OwnedCert::from_der(&chain.intermediate).expect("intermediate parses");

    // Future-dated revoked OCSP (thisUpdate = ENDS, now = VALIDATED).
    let mut ocsp_pool = chain.pool();
    ocsp_pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: vec![ocsp_response(&OcspSpec {
            responder_key: &chain.intermediate_key,
            responder: ResponderName::ByName(INTERMEDIATE),
            issuer: &issuer,
            serial: SIGNER_SERIAL,
            revoked: Some(day(ANSWERED)),
            produced_at: day(ENDS),
            this_update: day(ENDS),
            next_update: None,
            embedded: Vec::new(),
            cert_id: crate::testkit::CertIdAlgorithm::Sha1,
            revocation_reason: None,
            response_extensions: Vec::new(),
        })],
        crls: Vec::new(),
    });
    let mut budget = RevocationBudget::new();
    let responders = ResponderIndex::of_pool(&ocsp_pool);
    assert_eq!(
        ocsp_pool.revocation_of(
            chain.signer.view(),
            issuer.view(),
            at(VALIDATED),
            &mut budget,
            &responders,
        ),
        Revocation::Unavailable
    );

    // Future-dated revoked CRL (thisUpdate = ENDS, now = VALIDATED).
    let mut crl_pool = chain.pool();
    crl_pool.add_material(&ValidationMaterial {
        certificates: Vec::new(),
        ocsp_responses: Vec::new(),
        crls: vec![crate::testkit::crl(
            INTERMEDIATE,
            &chain.intermediate_key,
            day(ENDS),
            None,
            &[SIGNER_SERIAL],
            day(ANSWERED),
        )],
    });
    let mut crl_budget = RevocationBudget::new();
    let crl_responders = ResponderIndex::of_pool(&crl_pool);
    assert_eq!(
        crl_pool.revocation_of(
            chain.signer.view(),
            issuer.view(),
            at(VALIDATED),
            &mut crl_budget,
            &crl_responders,
        ),
        Revocation::Unavailable
    );
}
