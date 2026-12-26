// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Certificate, X509Error, strictness_fixture};

#[test]
fn certificate_rejects_trailing_outer_fields() {
    use crate::testkit;

    let (key, tbs) = strictness_fixture();
    let mut body = tbs.clone();
    body.extend_from_slice(&key.algorithm_identifier());
    body.extend_from_slice(&testkit::bit_string(&key.sign(&tbs)));
    body.extend_from_slice(&testkit::tlv(testkit::NULL, &[]));
    let with_trailing = testkit::tlv(testkit::SEQUENCE, &body);
    assert_eq!(
        Certificate::from_der(&with_trailing).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure(
            "Certificate trailing fields"
        ))
    );
}

#[test]
fn certificate_signature_algorithm_validates_sequence_oid_and_arity() {
    use crate::oid::known;
    use crate::testkit;

    /// Serial value octet of the fixture certificate.
    const SERIAL: u8 = 9;
    /// First validity day.
    const FIRST_DAY: u8 = 1;
    /// Last validity day.
    const LAST_DAY: u8 = 28;

    let (key, _tbs) = strictness_fixture();
    let cert_with_sig_alg = |sig_alg: &[u8]| {
        let mut tbs = testkit::tlv(
            testkit::CONTEXT_0,
            &testkit::tlv(testkit::INTEGER, &[testkit::X509_VERSION_3]),
        );
        tbs.extend_from_slice(&testkit::tlv(testkit::INTEGER, &[SERIAL]));
        tbs.extend_from_slice(sig_alg);
        tbs.extend_from_slice(&testkit::name("SigAlg Test"));
        let mut validity = testkit::utc_time(testkit::day(FIRST_DAY));
        validity.extend_from_slice(&testkit::utc_time(testkit::day(LAST_DAY)));
        tbs.extend_from_slice(&testkit::tlv(testkit::SEQUENCE, &validity));
        tbs.extend_from_slice(&testkit::name("SigAlg Test"));
        tbs.extend_from_slice(&key.spki());
        let tbs_seq = testkit::tlv(testkit::SEQUENCE, &tbs);
        let mut cert_body = tbs_seq.clone();
        cert_body.extend_from_slice(sig_alg);
        cert_body.extend_from_slice(&testkit::bit_string(&key.sign(&tbs_seq)));
        testkit::tlv(testkit::SEQUENCE, &cert_body)
    };

    let non_sequence = testkit::tlv(
        testkit::OCTET_STRING,
        &testkit::tlv(
            testkit::OBJECT_IDENTIFIER,
            known::ECDSA_WITH_SHA256.as_bytes(),
        ),
    );
    assert_eq!(
        Certificate::from_der(&cert_with_sig_alg(&non_sequence)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure(
            "signatureAlgorithm not SEQUENCE"
        ))
    );

    let non_oid = testkit::tlv(
        testkit::SEQUENCE,
        &testkit::tlv(testkit::OCTET_STRING, known::ECDSA_WITH_SHA256.as_bytes()),
    );
    assert_eq!(
        Certificate::from_der(&cert_with_sig_alg(&non_oid)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure(
            "signatureAlgorithm OID not OBJECT IDENTIFIER"
        ))
    );

    let mut with_null_param_body = testkit::tlv(
        testkit::OBJECT_IDENTIFIER,
        known::SHA256_WITH_RSA.as_bytes(),
    );
    with_null_param_body.extend_from_slice(&testkit::tlv(testkit::NULL, &[]));
    let with_null_param = testkit::tlv(testkit::SEQUENCE, &with_null_param_body);
    Certificate::from_der(&cert_with_sig_alg(&with_null_param))
        .expect("single optional parameter parses");

    let mut extra_field_body = with_null_param_body;
    extra_field_body.extend_from_slice(&testkit::tlv(testkit::NULL, &[]));
    let extra_field = testkit::tlv(testkit::SEQUENCE, &extra_field_body);
    assert_eq!(
        Certificate::from_der(&cert_with_sig_alg(&extra_field)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure(
            "signatureAlgorithm trailing fields"
        ))
    );
}

#[test]
fn certificate_issuer_and_subject_must_be_sequences() {
    use crate::testkit;

    /// Serial value octet of the fixture certificate.
    const SERIAL: u8 = 11;
    /// First validity day.
    const FIRST_DAY: u8 = 1;
    /// Last validity day.
    const LAST_DAY: u8 = 28;

    let (key, _tbs) = strictness_fixture();
    let cert_with_names = |issuer: &[u8], subject: &[u8]| {
        let mut tbs = testkit::tlv(
            testkit::CONTEXT_0,
            &testkit::tlv(testkit::INTEGER, &[testkit::X509_VERSION_3]),
        );
        tbs.extend_from_slice(&testkit::tlv(testkit::INTEGER, &[SERIAL]));
        tbs.extend_from_slice(&key.algorithm_identifier());
        tbs.extend_from_slice(issuer);
        let mut validity = testkit::utc_time(testkit::day(FIRST_DAY));
        validity.extend_from_slice(&testkit::utc_time(testkit::day(LAST_DAY)));
        tbs.extend_from_slice(&testkit::tlv(testkit::SEQUENCE, &validity));
        tbs.extend_from_slice(subject);
        tbs.extend_from_slice(&key.spki());
        testkit::signed(&testkit::tlv(testkit::SEQUENCE, &tbs), &key)
    };

    let valid_name = testkit::name("Valid Name");
    let bad_name = testkit::tlv(testkit::OCTET_STRING, b"Not a SEQUENCE");

    assert_eq!(
        Certificate::from_der(&cert_with_names(&bad_name, &valid_name)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("Name not SEQUENCE"))
    );
    assert_eq!(
        Certificate::from_der(&cert_with_names(&valid_name, &bad_name)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("Name not SEQUENCE"))
    );
}

#[test]
fn certificate_tbs_version_and_trailing_fields_are_validated() {
    use crate::testkit;

    /// Serial value octet of the fixture certificate.
    const SERIAL: u8 = 13;
    /// First validity day.
    const FIRST_DAY: u8 = 1;
    /// Last validity day.
    const LAST_DAY: u8 = 28;

    let (key, _tbs) = strictness_fixture();
    let cert_with_version_and_tail = |version_tlv: &[u8], tail: &[u8]| {
        let mut tbs = version_tlv.to_vec();
        tbs.extend_from_slice(&testkit::tlv(testkit::INTEGER, &[SERIAL]));
        tbs.extend_from_slice(&key.algorithm_identifier());
        tbs.extend_from_slice(&testkit::name("Tail Test"));
        let mut validity = testkit::utc_time(testkit::day(FIRST_DAY));
        validity.extend_from_slice(&testkit::utc_time(testkit::day(LAST_DAY)));
        tbs.extend_from_slice(&testkit::tlv(testkit::SEQUENCE, &validity));
        tbs.extend_from_slice(&testkit::name("Tail Test"));
        tbs.extend_from_slice(&key.spki());
        tbs.extend_from_slice(tail);
        testkit::signed(&testkit::tlv(testkit::SEQUENCE, &tbs), &key)
    };

    let v3 = testkit::tlv(
        testkit::CONTEXT_0,
        &testkit::tlv(testkit::INTEGER, &[testkit::X509_VERSION_3]),
    );
    let bad_version = testkit::tlv(
        testkit::CONTEXT_0,
        &testkit::tlv(testkit::OCTET_STRING, &[testkit::X509_VERSION_3]),
    );
    assert_eq!(
        Certificate::from_der(&cert_with_version_and_tail(&bad_version, &[])).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("TBS version"))
    );

    let issuer_uid = testkit::tlv(
        testkit::CONTEXT_1_PRIMITIVE,
        &[testkit::NO_UNUSED_BITS, b'I'],
    );
    let subject_uid = testkit::tlv(
        testkit::CONTEXT_2_PRIMITIVE,
        &[testkit::NO_UNUSED_BITS, b'S'],
    );
    let ext_inner = testkit::ca_basic_constraints();
    let ext_wrapped = testkit::tlv(
        testkit::CONTEXT_3,
        &testkit::tlv(testkit::SEQUENCE, &ext_inner),
    );

    let mut valid_tail = issuer_uid.clone();
    valid_tail.extend_from_slice(&subject_uid);
    valid_tail.extend_from_slice(&ext_wrapped);
    let parsed_cert = cert_with_version_and_tail(&v3, &valid_tail);
    let parsed =
        Certificate::from_der(&parsed_cert).expect("ordered unique IDs and extensions parse");
    assert_eq!(
        parsed.extensions_der().as_deref(),
        Some(ext_inner.as_slice())
    );

    let non_seq_ext = testkit::tlv(
        testkit::CONTEXT_3,
        &testkit::tlv(testkit::OCTET_STRING, &ext_inner),
    );
    assert_eq!(
        Certificate::from_der(&cert_with_version_and_tail(&v3, &non_seq_ext)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("extensions not SEQUENCE"))
    );

    let mut dup_ext = ext_wrapped.clone();
    dup_ext.extend_from_slice(&ext_wrapped);
    assert_eq!(
        Certificate::from_der(&cert_with_version_and_tail(&v3, &dup_ext)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("TBS trailing field"))
    );

    let mut reversed_uids = subject_uid;
    reversed_uids.extend_from_slice(&issuer_uid);
    assert_eq!(
        Certificate::from_der(&cert_with_version_and_tail(&v3, &reversed_uids)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("TBS trailing field"))
    );

    /// Out-of-range X.509 version integer (`v3` is encoded as `2`).
    const OUT_OF_RANGE_VERSION: u8 = 3;
    /// Non-zero unused-bits count for testing X.690 §11.2.1 padding.
    const ONE_UNUSED_BIT: u8 = 1;
    /// Final octet with the single unused trailing bit set (`1`).
    const UNCLEARED_LOW_BIT: u8 = 1;

    let out_of_range_version = testkit::tlv(
        testkit::CONTEXT_0,
        &testkit::tlv(testkit::INTEGER, &[OUT_OF_RANGE_VERSION]),
    );
    assert_eq!(
        Certificate::from_der(&cert_with_version_and_tail(&out_of_range_version, &[]))
            .map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("TBS version"))
    );

    assert_eq!(
        Certificate::from_der(&cert_with_version_and_tail(&[], &ext_wrapped)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("TBS trailing field"))
    );

    let empty_ext = testkit::tlv(testkit::CONTEXT_3, &testkit::tlv(testkit::SEQUENCE, &[]));
    assert_eq!(
        Certificate::from_der(&cert_with_version_and_tail(&v3, &empty_ext)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("empty extensions"))
    );

    let unpadded_uid = testkit::tlv(
        testkit::CONTEXT_1_PRIMITIVE,
        &[ONE_UNUSED_BIT, UNCLEARED_LOW_BIT],
    );
    assert_eq!(
        Certificate::from_der(&cert_with_version_and_tail(&v3, &unpadded_uid)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("issuerUniqueID"))
    );

    let empty_uid = testkit::tlv(testkit::CONTEXT_1_PRIMITIVE, &[]);
    assert_eq!(
        Certificate::from_der(&cert_with_version_and_tail(&v3, &empty_uid)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("issuerUniqueID"))
    );

    let unknown_tail = testkit::tlv(testkit::NULL, &[]);
    assert_eq!(
        Certificate::from_der(&cert_with_version_and_tail(&v3, &unknown_tail)).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("TBS trailing field"))
    );
}

#[test]
fn name_extracts_citizen_and_organization_subject_attributes() {
    use super::super::{Name, Oid, known};
    use spki::der::asn1::{ObjectIdentifier, Utf8StringRef};
    use spki::der::{Encode as _, Header, Length, Tag};

    fn der_tlv(tag: Tag, value: &[u8]) -> Vec<u8> {
        let len = Length::try_from(value.len()).expect("fixture length fits in DER Length");
        let mut out = Header::new(tag, len).to_der().expect("header encodes");
        out.extend_from_slice(value);
        out
    }

    fn utf8_rdn(oid: Oid<'_>, value: &str) -> Vec<u8> {
        let mut atv_body = ObjectIdentifier::from_bytes(oid.as_bytes())
            .expect("fixture OID is valid")
            .to_der()
            .expect("OID encodes");
        atv_body.extend(
            Utf8StringRef::new(value)
                .expect("fixture value is UTF-8")
                .to_der()
                .expect("UTF8String encodes"),
        );
        der_tlv(Tag::Set, &der_tlv(Tag::Sequence, &atv_body))
    }

    fn bmp_rdn(oid: Oid<'_>, value: &str) -> Vec<u8> {
        let mut atv_body = ObjectIdentifier::from_bytes(oid.as_bytes())
            .expect("fixture OID is valid")
            .to_der()
            .expect("OID encodes");
        let mut bmp_bytes = Vec::new();
        for unit in value.encode_utf16() {
            bmp_bytes.extend_from_slice(&unit.to_be_bytes());
        }
        atv_body.extend(der_tlv(Tag::BmpString, &bmp_bytes));
        der_tlv(Tag::Set, &der_tlv(Tag::Sequence, &atv_body))
    }

    let org_dn = der_tlv(
        Tag::Sequence,
        &[
            utf8_rdn(known::COUNTRY_NAME, "FI"),
            utf8_rdn(known::ORGANIZATION_NAME, "Testiorganisaatio Oy"),
            utf8_rdn(known::GIVEN_NAME, "Denis Emil"),
            utf8_rdn(known::SURNAME, "Juutilainen"),
            utf8_rdn(known::SERIAL_NUMBER, "99905322A"),
            utf8_rdn(known::COMMON_NAME, "Juutilainen Denis 99905322A"),
        ]
        .concat(),
    );
    let org_name = Name::try_from(org_dn.as_slice()).expect("org Name parses");
    assert_eq!(
        org_name.organization_name().as_deref(),
        Some("Testiorganisaatio Oy")
    );
    assert_eq!(
        org_name.common_name().as_deref(),
        Some("Juutilainen Denis 99905322A")
    );
    assert_eq!(org_name.surname().as_deref(), Some("Juutilainen"));
    assert_eq!(org_name.given_names().first.as_deref(), Some("Denis"));
    assert_eq!(org_name.given_names().second.as_deref(), Some("Emil"));
    assert_eq!(org_name.peuin().as_deref(), Some("99905322A"));
    assert_eq!(
        org_name.subject_identity().holder_line(),
        "Juutilainen Denis Emil, Testiorganisaatio Oy"
    );

    let citizen_dn = der_tlv(
        Tag::Sequence,
        &[
            utf8_rdn(known::COUNTRY_NAME, "FI"),
            bmp_rdn(known::SURNAME, "MEIKALAINEN"),
            utf8_rdn(known::COMMON_NAME, ""),
        ]
        .concat(),
    );
    let citizen_name = Name::try_from(citizen_dn.as_slice()).expect("citizen Name parses");
    assert_eq!(citizen_name.organization_name(), None);
    assert_eq!(citizen_name.surname().as_deref(), Some("MEIKALAINEN"));
    assert_eq!(citizen_name.common_name(), None);

    // Reject control characters in PrintableString and UTF-16 surrogate
    // pairs in BMPString (UCS-2 forbids surrogate code points).
    /// UTF-16 high/low surrogate pair for U+1F600 encoded big-endian.
    const BMP_SURROGATE_PAIR: &[u8] = &[0xD8, 0x3D, 0xDE, 0x00];
    let mut printable_ctl_atv = ObjectIdentifier::from_bytes(known::COMMON_NAME.as_bytes())
        .expect("CN OID is valid")
        .to_der()
        .expect("OID encodes");
    printable_ctl_atv.extend(der_tlv(Tag::PrintableString, b"Line1\nLine2"));
    let mut surrogate_bmp_atv = ObjectIdentifier::from_bytes(known::SURNAME.as_bytes())
        .expect("surname OID is valid")
        .to_der()
        .expect("OID encodes");
    surrogate_bmp_atv.extend(der_tlv(Tag::BmpString, BMP_SURROGATE_PAIR));
    let rejected_dn = der_tlv(
        Tag::Sequence,
        &[
            der_tlv(Tag::Set, &der_tlv(Tag::Sequence, &printable_ctl_atv)),
            der_tlv(Tag::Set, &der_tlv(Tag::Sequence, &surrogate_bmp_atv)),
        ]
        .concat(),
    );
    let rejected_name = Name::try_from(rejected_dn.as_slice()).expect("rejected Name parses");
    assert_eq!(rejected_name.common_name(), None);
    assert_eq!(rejected_name.surname(), None);
}

#[test]
fn ca_discovery_does_not_authorize_an_issuer_without_key_cert_sign() {
    use crate::testkit::{self, CertificateSpec};
    use crate::x509::OwnedCert;
    const LAST_DAY: u8 = 2;
    const DIGITAL_SIGNATURE: u8 = 0x80;
    const UNUSED_BITS: u8 = 7;
    let (key, _) = strictness_fixture();
    let mut spec = CertificateSpec {
        serial: 1,
        subject: "Discovery",
        issuer: "Discovery",
        not_before: testkit::day(1),
        not_after: testkit::day(LAST_DAY),
        extensions: vec![
            testkit::ca_basic_constraints(),
            testkit::key_usage(UNUSED_BITS, DIGITAL_SIGNATURE),
        ],
    };
    let parse = |spec: &CertificateSpec<'_>| {
        OwnedCert::from_der(&testkit::certificate(spec, &key, &key)).expect("fixture")
    };
    let declared = parse(&spec);
    assert!(declared.declares_ca());
    assert!(declared.issuer_constraints().is_none());
    spec.extensions = testkit::ca_extensions();
    let eligible = parse(&spec);
    assert!(eligible.declares_ca());
    assert!(eligible.issuer_constraints().is_some());
}
