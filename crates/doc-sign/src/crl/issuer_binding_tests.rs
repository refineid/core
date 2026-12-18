// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{CrlError, CrlVerifyError, OwnedCrl, VerifiedCrl, X509Error};
use crate::testkit::{self, CertificateSpec, TestCurve, TestKey};
use refineid_cms::x509::OwnedCert;

/// Name of the issuing CA.
const CA: &str = "Test CRL Issuer";
/// Serial of the CA certificate.
const CA_SERIAL: u8 = 2;
/// Serial a fixture CRL lists.
const REVOKED_SERIAL: u8 = 4;
/// First validity day of the CA certificate.
const VALID_FROM: u8 = 1;
/// Day the CRL is issued, and the entry revoked.
const THIS_UPDATE: u8 = 10;
/// Day the next CRL is due.
const NEXT_UPDATE: u8 = 17;
/// Last validity day of the CA certificate.
const VALID_TO: u8 = 28;

/// A CA certificate for `key` with `extensions`.
fn ca(key: &TestKey, extensions: Vec<Vec<u8>>) -> OwnedCert {
    OwnedCert::from_der(&testkit::certificate(
        &CertificateSpec {
            serial: CA_SERIAL,
            subject: CA,
            issuer: CA,
            not_before: testkit::day(VALID_FROM),
            not_after: testkit::day(VALID_TO),
            extensions,
        },
        key,
        key,
    ))
    .expect("CA certificate parses")
}

/// A CRL named for `issuer`, signed by `key`.
fn crl(issuer: &str, key: &TestKey) -> OwnedCrl {
    OwnedCrl::from_der(&testkit::crl(
        issuer,
        key,
        testkit::day(THIS_UPDATE),
        Some(testkit::day(NEXT_UPDATE)),
        &[REVOKED_SERIAL],
        testkit::day(THIS_UPDATE),
    ))
    .expect("kit CRL parses")
}

#[test]
fn a_crl_binds_to_the_issuer_that_signed_it() {
    let key = TestKey::derive(TestCurve::P384, b"crl issuer");
    let issuer = ca(&key, testkit::ca_extensions());
    let list = crl(CA, &key);
    let view = list.view();
    let verified = VerifiedCrl::verify(&view, issuer.view()).expect("the issuer's CRL verifies");
    assert_eq!(verified.as_crl().entries().count(), 1);
}

#[test]
fn a_crl_naming_another_issuer_is_refused() {
    let key = TestKey::derive(TestCurve::P384, b"crl issuer");
    let issuer = ca(&key, testkit::ca_extensions());
    let list = crl("Test Other Issuer", &key);
    assert_eq!(
        VerifiedCrl::verify(&list.view(), issuer.view()).map(|_verified| ()),
        Err(CrlVerifyError::IssuerNameMismatch)
    );
}

#[test]
fn an_issuer_without_crl_sign_is_refused() {
    let key = TestKey::derive(TestCurve::P384, b"crl issuer");
    let issuer = ca(
        &key,
        vec![
            testkit::ca_basic_constraints(),
            testkit::key_usage(
                testkit::KEY_USAGE_CERT_SIGN_UNUSED,
                testkit::KEY_USAGE_CERT_SIGN,
            ),
        ],
    );
    let list = crl(CA, &key);
    assert_eq!(
        VerifiedCrl::verify(&list.view(), issuer.view()).map(|_verified| ()),
        Err(CrlVerifyError::IssuerNotAuthorized)
    );
}

#[test]
fn a_ca_without_key_usage_may_sign_crls() {
    let key = TestKey::derive(TestCurve::P384, b"crl issuer");
    let list = crl(CA, &key);
    let issuer = ca(&key, vec![testkit::ca_basic_constraints()]);
    VerifiedCrl::verify(&list.view(), issuer.view())
        .expect("Key Usage constrains only when present");
}

#[test]
fn an_end_entity_with_crl_sign_is_refused() {
    let key = TestKey::derive(TestCurve::P384, b"crl issuer");
    let list = crl(CA, &key);
    for extensions in [
        vec![testkit::key_usage(
            testkit::KEY_USAGE_CA_UNUSED,
            testkit::KEY_USAGE_CA,
        )],
        Vec::new(),
    ] {
        let end_entity = ca(&key, extensions);
        assert_eq!(
            VerifiedCrl::verify(&list.view(), end_entity.view()).map(|_verified| ()),
            Err(CrlVerifyError::IssuerNotAuthorized)
        );
    }
}

#[test]
fn a_crl_signed_by_another_key_is_refused() {
    let key = TestKey::derive(TestCurve::P384, b"crl issuer");
    let other = TestKey::derive(TestCurve::P384, b"crl impostor");
    let issuer = ca(&key, testkit::ca_extensions());
    let list = crl(CA, &other);
    assert!(matches!(
        VerifiedCrl::verify(&list.view(), issuer.view()),
        Err(CrlVerifyError::Signature(_))
    ));
}

#[test]
fn the_outer_algorithm_must_equal_the_tbs_one() {
    let key = TestKey::derive(TestCurve::P256, b"crl issuer");
    let other = TestKey::derive(TestCurve::P384, b"crl other algorithm");
    let tbs = testkit::tbs_cert_list(
        CA,
        &key,
        testkit::day(THIS_UPDATE),
        Some(testkit::day(NEXT_UPDATE)),
        &[],
        testkit::day(THIS_UPDATE),
    );
    let mut body = tbs.clone();
    body.extend_from_slice(&other.algorithm_identifier());
    body.extend_from_slice(&testkit::bit_string(&key.sign(&tbs)));
    let der = testkit::tlv(testkit::SEQUENCE, &body);
    assert_eq!(
        OwnedCrl::from_der(&der).map(|_list| ()),
        Err(CrlError::Malformed(X509Error::UnexpectedStructure(
            "CRL signatureAlgorithm differs from tbsCertList.signature"
        )))
    );
}

#[test]
fn trailing_fields_and_duplicate_extensions_are_refused() {
    /// Serial number of the synthetic revoked certificate.
    const REVOKED_SERIAL: u8 = 0x05;

    let key = TestKey::derive(TestCurve::P256, b"crl strictness");
    let tbs = testkit::tbs_cert_list(
        CA,
        &key,
        testkit::day(THIS_UPDATE),
        Some(testkit::day(NEXT_UPDATE)),
        &[],
        testkit::day(THIS_UPDATE),
    );

    // Trailing TLV inside CertificateList SEQUENCE is rejected.
    let mut outer = tbs;
    outer.extend_from_slice(&key.algorithm_identifier());
    outer.extend_from_slice(&testkit::bit_string(&[1_u8]));
    outer.extend_from_slice(&testkit::tlv(testkit::NULL, &[]));
    let trailing_der = testkit::tlv(testkit::SEQUENCE, &outer);
    assert_eq!(
        OwnedCrl::from_der(&trailing_der).map(|_list| ()),
        Err(CrlError::Malformed(X509Error::UnexpectedStructure(
            "trailing fields in CertificateList"
        )))
    );

    // Duplicate CRL extension OID is rejected.
    let crl_num = testkit::extension(
        crate::oids::CRL_NUMBER,
        false,
        &testkit::positive_integer(&[testkit::TOKEN_SERIAL]),
    );
    let mut dup_crl_ext_tbs = testkit::tlv(testkit::INTEGER, &[testkit::CRL_VERSION_2]);
    dup_crl_ext_tbs.extend_from_slice(&key.algorithm_identifier());
    dup_crl_ext_tbs.extend_from_slice(&testkit::name(CA));
    dup_crl_ext_tbs.extend_from_slice(&testkit::utc_time(testkit::day(THIS_UPDATE)));
    dup_crl_ext_tbs.extend_from_slice(&testkit::utc_time(testkit::day(NEXT_UPDATE)));
    dup_crl_ext_tbs.extend_from_slice(&testkit::tlv(
        testkit::CONTEXT_0,
        &testkit::tlv(
            testkit::SEQUENCE,
            &[crl_num.as_slice(), crl_num.as_slice()].concat(),
        ),
    ));
    let dup_crl_ext_der = testkit::signed(&testkit::tlv(testkit::SEQUENCE, &dup_crl_ext_tbs), &key);
    assert_eq!(
        OwnedCrl::from_der(&dup_crl_ext_der).map(|_list| ()),
        Err(CrlError::Malformed(X509Error::UnexpectedStructure(
            "duplicate CRL extension"
        )))
    );

    // Duplicate CRL entry extension OID is rejected.
    let reason_ext = testkit::extension(
        refineid_cms::oid::known::CRL_REASON,
        false,
        &testkit::tlv(
            testkit::ENUMERATED,
            &[super::CrlReason::KeyCompromise.code()],
        ),
    );
    let mut entry = testkit::positive_integer(&[REVOKED_SERIAL]);
    entry.extend_from_slice(&testkit::utc_time(testkit::day(THIS_UPDATE)));
    entry.extend_from_slice(&testkit::tlv(
        testkit::SEQUENCE,
        &[reason_ext.as_slice(), reason_ext.as_slice()].concat(),
    ));
    let mut dup_entry_tbs = testkit::tlv(testkit::INTEGER, &[testkit::CRL_VERSION_2]);
    dup_entry_tbs.extend_from_slice(&key.algorithm_identifier());
    dup_entry_tbs.extend_from_slice(&testkit::name(CA));
    dup_entry_tbs.extend_from_slice(&testkit::utc_time(testkit::day(THIS_UPDATE)));
    dup_entry_tbs.extend_from_slice(&testkit::utc_time(testkit::day(NEXT_UPDATE)));
    dup_entry_tbs.extend_from_slice(&testkit::tlv(
        testkit::SEQUENCE,
        &testkit::tlv(testkit::SEQUENCE, &entry),
    ));
    let dup_entry_der = testkit::signed(&testkit::tlv(testkit::SEQUENCE, &dup_entry_tbs), &key);
    assert_eq!(
        OwnedCrl::from_der(&dup_entry_der).map(|_list| ()),
        Err(CrlError::Malformed(X509Error::UnexpectedStructure(
            "duplicate CRL entry extension"
        )))
    );
}
