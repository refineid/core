// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CA, CA_SERIAL, CertStatus, CertificateSpec, EXPIRED_BEFORE_PRODUCED, FOREIGN_CA,
    KEY_HASH_FILLER, NEXT_UPDATE, OCSP_V1, OcspResponse, OcspSpec, OcspVerifyError, OwnedCert,
    PRODUCED, RESPONDER, ResponderName, SUBJECT_SERIAL, TestCurve, TestKey, VALID_FROM,
    VerifiedOcspResponse, pki, responder, responder_valid, response, spec, testkit, verify,
};

#[test]
fn the_issuer_may_sign_its_own_responses() {
    let pki = pki();
    let der = response(&pki, &pki.ca_key, ResponderName::ByName(CA));
    assert_eq!(verify(&pki, &der, &pki.ca), Ok(CertStatus::Good));
    let by_key = response(&pki, &pki.ca_key, ResponderName::ByKey(&pki.ca_key));
    assert_eq!(verify(&pki, &by_key, &pki.ca), Ok(CertStatus::Good));
}

#[test]
fn a_delegated_responder_with_no_check_is_authorized() {
    let pki = pki();
    let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
    let certificate = responder(
        &key,
        CA,
        &pki.ca_key,
        testkit::ocsp_responder_extensions(true),
    );
    let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
    assert_eq!(verify(&pki, &der, &certificate), Ok(CertStatus::Good));
    let by_key = response(&pki, &key, ResponderName::ByKey(&key));
    assert_eq!(verify(&pki, &by_key, &certificate), Ok(CertStatus::Good));
}

#[test]
fn a_delegated_responder_without_no_check_is_refused() {
    let pki = pki();
    let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
    let certificate = responder(
        &key,
        CA,
        &pki.ca_key,
        testkit::ocsp_responder_extensions(false),
    );
    let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
    assert_eq!(
        verify(&pki, &der, &certificate),
        Err(OcspVerifyError::ResponderRevocationRequired)
    );
}

#[test]
fn a_responder_another_ca_issued_is_refused() {
    let pki = pki();
    let foreign_key = TestKey::derive(TestCurve::P256, b"ocsp foreign ca");
    let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
    let certificate = responder(
        &key,
        FOREIGN_CA,
        &foreign_key,
        testkit::ocsp_responder_extensions(true),
    );
    let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
    assert_eq!(
        verify(&pki, &der, &certificate),
        Err(OcspVerifyError::UnauthorizedResponder(
            "certificate was not issued by the target issuer"
        ))
    );
    let forged = responder(
        &key,
        CA,
        &foreign_key,
        testkit::ocsp_responder_extensions(true),
    );
    assert_eq!(
        verify(&pki, &der, &forged),
        Err(OcspVerifyError::UnauthorizedResponder(
            "certificate signature"
        ))
    );
}

#[test]
fn a_ca_responder_is_refused() {
    let pki = pki();
    let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
    let mut extensions = testkit::ocsp_responder_extensions(true);
    extensions.push(testkit::ca_basic_constraints());
    let certificate = responder(&key, CA, &pki.ca_key, extensions);
    let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
    assert_eq!(
        verify(&pki, &der, &certificate),
        Err(OcspVerifyError::UnauthorizedResponder(
            "delegated responder is a CA"
        ))
    );
}

#[test]
fn the_signer_must_be_the_one_responder_id_names() {
    let pki = pki();
    let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
    let certificate = responder(
        &key,
        CA,
        &pki.ca_key,
        testkit::ocsp_responder_extensions(true),
    );
    let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
    assert_eq!(
        verify(&pki, &der, &pki.ca),
        Err(OcspVerifyError::ResponderIdMismatch)
    );
    let impostor = response(&pki, &pki.ca_key, ResponderName::ByName(RESPONDER));
    assert!(matches!(
        verify(&pki, &impostor, &certificate),
        Err(OcspVerifyError::Signature(_))
    ));
}

#[test]
fn a_responder_without_the_ocsp_signing_purpose_is_refused() {
    let pki = pki();
    let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
    let no_check = testkit::extension(
        crate::oids::OCSP_NO_CHECK,
        false,
        &testkit::tlv(testkit::NULL, &[]),
    );
    let certificate = responder(&key, CA, &pki.ca_key, vec![no_check]);
    let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
    assert_eq!(
        verify(&pki, &der, &certificate),
        Err(OcspVerifyError::UnauthorizedResponder(
            "certificate has no OCSP-signing EKU"
        ))
    );
}

#[test]
fn a_responder_whose_key_usage_forbids_signing_is_refused() {
    let pki = pki();
    let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
    let mut extensions = testkit::ocsp_responder_extensions(true);
    extensions.push(testkit::key_usage(
        testkit::KEY_USAGE_CERT_SIGN_UNUSED,
        testkit::KEY_USAGE_CERT_SIGN,
    ));
    let certificate = responder(&key, CA, &pki.ca_key, extensions);
    let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
    assert_eq!(
        verify(&pki, &der, &certificate),
        Err(OcspVerifyError::UnauthorizedResponder(
            "certificate Key Usage forbids response signing"
        ))
    );
}

#[test]
fn a_responder_expired_at_produced_at_is_refused() {
    let pki = pki();
    let key = TestKey::derive(TestCurve::P256, b"ocsp responder");
    let certificate = responder_valid(
        &key,
        &pki.ca_key,
        testkit::ocsp_responder_extensions(true),
        VALID_FROM,
        EXPIRED_BEFORE_PRODUCED,
    );
    let der = response(&pki, &key, ResponderName::ByName(RESPONDER));
    assert_eq!(
        verify(&pki, &der, &certificate),
        Err(OcspVerifyError::UnauthorizedResponder(
            "certificate was not valid at producedAt"
        ))
    );
}

#[test]
fn a_key_hash_naming_another_key_is_refused() {
    let pki = pki();
    let other = TestKey::derive(TestCurve::P256, b"ocsp other key");
    let der = response(&pki, &pki.ca_key, ResponderName::ByKey(&other));
    assert_eq!(
        verify(&pki, &der, &pki.ca),
        Err(OcspVerifyError::ResponderIdMismatch)
    );
}

#[test]
fn a_response_without_single_responses_is_refused() {
    let pki = pki();
    let mut data = testkit::tlv(testkit::CONTEXT_1, &testkit::name(CA));
    data.extend_from_slice(&testkit::generalized_time(testkit::day(PRODUCED)));
    data.extend_from_slice(&testkit::tlv(testkit::SEQUENCE, &[]));
    let basic = testkit::signed(&testkit::tlv(testkit::SEQUENCE, &data), &pki.ca_key);
    let mut bytes = testkit::tlv(
        testkit::OBJECT_IDENTIFIER,
        refineid_cms::oid::known::BASIC_OCSP_RESPONSE.as_bytes(),
    );
    bytes.extend_from_slice(&testkit::tlv(testkit::OCTET_STRING, &basic));
    let mut outer = testkit::tlv(testkit::ENUMERATED, &[testkit::OCSP_SUCCESSFUL]);
    outer.extend_from_slice(&testkit::tlv(
        testkit::CONTEXT_0,
        &testkit::tlv(testkit::SEQUENCE, &bytes),
    ));
    let der = testkit::tlv(testkit::SEQUENCE, &outer);
    assert!(OcspResponse::parse(&der).is_err());
}

#[test]
fn a_revocation_after_produced_at_is_refused() {
    let pki = pki();
    let der = testkit::ocsp_response(&OcspSpec {
        responder_key: &pki.ca_key,
        responder: ResponderName::ByName(CA),
        issuer: &pki.ca,
        serial: SUBJECT_SERIAL,
        revoked: Some(testkit::day(NEXT_UPDATE)),
        produced_at: testkit::day(PRODUCED),
        this_update: testkit::day(PRODUCED),
        next_update: Some(testkit::day(NEXT_UPDATE)),
        embedded: Vec::new(),
        cert_id: crate::testkit::CertIdAlgorithm::Sha1,
        revocation_reason: None,
        response_extensions: Vec::new(),
    });
    assert!(OcspResponse::parse(&der).is_err());
    let reported = testkit::ocsp_response(&OcspSpec {
        responder_key: &pki.ca_key,
        responder: ResponderName::ByName(CA),
        issuer: &pki.ca,
        serial: SUBJECT_SERIAL,
        revoked: Some(testkit::day(PRODUCED)),
        produced_at: testkit::day(PRODUCED),
        this_update: testkit::day(PRODUCED),
        next_update: Some(testkit::day(NEXT_UPDATE)),
        embedded: Vec::new(),
        cert_id: crate::testkit::CertIdAlgorithm::Sha1,
        revocation_reason: None,
        response_extensions: Vec::new(),
    });
    assert!(matches!(
        verify(&pki, &reported, &pki.ca),
        Ok(CertStatus::Revoked { .. })
    ));
}

#[test]
fn a_certificate_of_another_issuer_with_the_same_serial_does_not_match() {
    let pki = pki();
    let der = response(&pki, &pki.ca_key, ResponderName::ByName(CA));
    let foreign_key = TestKey::derive(TestCurve::P256, b"ocsp foreign ca");
    let namesake = OwnedCert::from_der(&testkit::certificate(
        &spec(SUBJECT_SERIAL, "Test Subject", FOREIGN_CA, Vec::new()),
        &TestKey::derive(TestCurve::P256, b"ocsp namesake"),
        &foreign_key,
    ))
    .expect("namesake parses");
    let parsed = OcspResponse::parse(&der).expect("kit response parses");
    let basic = parsed.basic.expect("successful response");
    let verified =
        VerifiedOcspResponse::verify(&basic, pki.ca.view(), pki.ca.view()).expect("verifies");
    assert!(verified.response_for(pki.subject.view()).is_some());
    assert!(verified.response_for(namesake.view()).is_none());
}

#[test]
fn a_sha_256_cert_id_matches() {
    let pki = pki();
    let der = testkit::ocsp_response(&OcspSpec {
        responder_key: &pki.ca_key,
        responder: ResponderName::ByName(CA),
        issuer: &pki.ca,
        serial: SUBJECT_SERIAL,
        revoked: None,
        produced_at: testkit::day(PRODUCED),
        this_update: testkit::day(PRODUCED),
        next_update: Some(testkit::day(NEXT_UPDATE)),
        embedded: Vec::new(),
        cert_id: testkit::CertIdAlgorithm::Sha256,
        revocation_reason: None,
        response_extensions: Vec::new(),
    });
    assert_eq!(verify(&pki, &der, &pki.ca), Ok(CertStatus::Good));
}

#[test]
fn an_issuer_answering_itself_must_be_valid_at_produced_at() {
    let pki = pki();
    let short_lived = OwnedCert::from_der(&testkit::certificate(
        &CertificateSpec {
            serial: CA_SERIAL,
            subject: CA,
            issuer: CA,
            not_before: testkit::day(VALID_FROM),
            not_after: testkit::day(EXPIRED_BEFORE_PRODUCED),
            extensions: testkit::ca_extensions(),
        },
        &pki.ca_key,
        &pki.ca_key,
    ))
    .expect("CA certificate parses");
    let der = response(&pki, &pki.ca_key, ResponderName::ByName(CA));
    let parsed = OcspResponse::parse(&der).expect("kit response parses");
    let basic = parsed.basic.expect("successful response");
    assert_eq!(
        VerifiedOcspResponse::verify(&basic, short_lived.view(), short_lived.view())
            .map(|_verified| ()),
        Err(OcspVerifyError::UnauthorizedResponder(
            "certificate was not valid at producedAt"
        ))
    );
}

#[test]
fn an_unknown_critical_response_extension_is_refused() {
    let pki = pki();
    let with = |critical: bool| {
        testkit::ocsp_response(&OcspSpec {
            responder_key: &pki.ca_key,
            responder: ResponderName::ByName(CA),
            issuer: &pki.ca,
            serial: SUBJECT_SERIAL,
            revoked: None,
            produced_at: testkit::day(PRODUCED),
            this_update: testkit::day(PRODUCED),
            next_update: Some(testkit::day(NEXT_UPDATE)),
            embedded: Vec::new(),
            cert_id: testkit::CertIdAlgorithm::Sha1,
            revocation_reason: None,
            response_extensions: vec![testkit::extension(
                crate::oids::CERTIFICATE_POLICIES,
                critical,
                &testkit::tlv(testkit::SEQUENCE, &[]),
            )],
        })
    };
    assert!(OcspResponse::parse(&with(false)).is_ok());
    assert!(OcspResponse::parse(&with(true)).is_err());
}

#[test]
fn responder_id_and_version_are_consumed_whole() {
    let name = testkit::name(CA);
    let by_name = testkit::tlv(testkit::CONTEXT_1, &name);
    assert!(super::super::OcspHelpers::parse_responder_id(&by_name).is_ok());
    let mut trailing_name = name.clone();
    trailing_name.extend_from_slice(&testkit::tlv(testkit::NULL, &[]));
    assert!(
        super::super::OcspHelpers::parse_responder_id(&testkit::tlv(
            testkit::CONTEXT_1,
            &trailing_name
        ))
        .is_err()
    );
    let mut trailing_key = testkit::tlv(testkit::OCTET_STRING, KEY_HASH_FILLER);
    trailing_key.extend_from_slice(&testkit::tlv(testkit::NULL, &[]));
    assert!(
        super::super::OcspHelpers::parse_responder_id(&testkit::tlv(
            testkit::CONTEXT_2,
            &trailing_key
        ))
        .is_err()
    );
    let v1 = testkit::tlv(
        testkit::CONTEXT_0,
        &testkit::tlv(testkit::INTEGER, &[OCSP_V1]),
    );
    assert!(super::super::OcspHelpers::parse_version(&v1).is_ok());
    let mut trailing = testkit::tlv(testkit::INTEGER, &[OCSP_V1]);
    trailing.extend_from_slice(&testkit::tlv(testkit::NULL, &[]));
    assert!(
        super::super::OcspHelpers::parse_version(&testkit::tlv(testkit::CONTEXT_0, &trailing))
            .is_err()
    );
}
