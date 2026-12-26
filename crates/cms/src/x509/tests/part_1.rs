// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CertFixture, Certificate, DateTime, TAG_UTC_TIME, TlvFixture, VERSION_V3_EXPLICIT, X509Error,
    build_cert, certificate_with_signature_encoding, dt, gen_time, name_cn_hello, name_cn_sample,
    parse_path_basic_constraints, strictness_fixture, utc_time, wrap,
};

#[test]
fn path_constraints_accept_dvv_explicit_false_without_ca_authority() {
    /// Basic Constraints `SEQUENCE { BOOLEAN FALSE }` -- the
    /// deployed DVV cardholder encoding writes out the
    /// RFC 5280 sec.4.2.1.9 DEFAULT FALSE cA value.
    const EXPLICIT_FALSE_BASIC_CONSTRAINTS: &[u8] = &[0x30, 0x03, 0x01, 0x01, 0x00];
    let constraints = parse_path_basic_constraints(EXPLICIT_FALSE_BASIC_CONSTRAINTS, true)
        .expect("deployed DVV cardholder encoding is accepted");
    assert!(constraints.present);
    assert!(constraints.critical);
    assert!(!constraints.ca);
    assert_eq!(constraints.path_len, None);
}

#[test]
fn path_constraints_reject_noncanonical_true() {
    /// Basic Constraints whose cA BOOLEAN carries the
    /// non-canonical TRUE value one instead of the all-ones
    /// octet DER requires (X.690 sec.11.1).
    const NONCANONICAL_TRUE_BASIC_CONSTRAINTS: &[u8] = &[0x30, 0x03, 0x01, 0x01, 0x01];
    let error = parse_path_basic_constraints(NONCANONICAL_TRUE_BASIC_CONSTRAINTS, true)
        .expect_err("TRUE other than ff must remain rejected");
    assert_eq!(
        error,
        super::super::PathExtensionError::Malformed(
            "Basic Constraints cA is not a canonical DER BOOLEAN"
        )
    );
}

#[test]
fn path_constraints_reject_path_length_after_false() {
    /// Basic Constraints with cA FALSE followed by
    /// `pathLenConstraint 0` -- RFC 5280 sec.4.2.1.9 gives
    /// pathLen meaning only when cA is asserted.
    const FALSE_WITH_PATH_LEN_BASIC_CONSTRAINTS: &[u8] =
        &[0x30, 0x06, 0x01, 0x01, 0x00, 0x02, 0x01, 0x00];
    let error = parse_path_basic_constraints(FALSE_WITH_PATH_LEN_BASIC_CONSTRAINTS, true)
        .expect_err("a non-CA cannot carry pathLen");
    assert_eq!(
        error,
        super::super::PathExtensionError::Malformed("Basic Constraints pathLen without cA")
    );
}

#[test]
fn extracts_subject_and_authority_key_identifiers() {
    use crate::oid::known;
    use crate::testkit::{self, CertificateSpec, TestCurve, TestKey};

    const SKI_BYTES: &[u8] = &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    const AKI_BYTES: &[u8] = &[0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8];
    const FIRST_DAY: u8 = 1;
    const LAST_DAY: u8 = 28;
    const SERIAL_WITH_IDS: u8 = 7;
    const SERIAL_WITHOUT_IDS: u8 = 8;

    let key = TestKey::derive(TestCurve::P256, b"cms-x509-ski-aki");
    let ski_ext = testkit::extension(
        known::SUBJECT_KEY_IDENTIFIER,
        false,
        &testkit::tlv(testkit::OCTET_STRING, SKI_BYTES),
    );
    let aki_ext = testkit::extension(
        known::AUTHORITY_KEY_IDENTIFIER,
        false,
        &testkit::tlv(
            testkit::SEQUENCE,
            &testkit::tlv(testkit::CONTEXT_0_PRIMITIVE, AKI_BYTES),
        ),
    );
    let with_ids_der = testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_WITH_IDS,
            subject: "SKI AKI Test",
            issuer: "SKI AKI Test",
            not_before: testkit::day(FIRST_DAY),
            not_after: testkit::day(LAST_DAY),
            extensions: vec![ski_ext, aki_ext],
        },
        &key,
        &key,
    );
    let with_ids = Certificate::from_der(&with_ids_der).expect("valid cert");
    assert_eq!(with_ids.subject_key_identifier(), Some(SKI_BYTES));
    assert_eq!(with_ids.authority_key_identifier_key_id(), Some(AKI_BYTES));

    let without_ids_der = testkit::certificate(
        &CertificateSpec {
            serial: SERIAL_WITHOUT_IDS,
            subject: "No Key IDs",
            issuer: "No Key IDs",
            not_before: testkit::day(FIRST_DAY),
            not_after: testkit::day(LAST_DAY),
            extensions: Vec::new(),
        },
        &key,
        &key,
    );
    let without_ids = Certificate::from_der(&without_ids_der).expect("valid cert");
    assert_eq!(without_ids.subject_key_identifier(), None);
    assert_eq!(without_ids.authority_key_identifier_key_id(), None);
}

#[test]
fn name_semantic_equality_handles_reencoded_strings_whitespace_case_and_rdn_sets() {
    use super::super::Name;
    use crate::oid::known;
    use crate::testkit;

    let utf8_dn = testkit::name_of(&[
        (known::COUNTRY_NAME, testkit::PRINTABLE_STRING, "FI"),
        (known::COMMON_NAME, testkit::UTF8_STRING, "Example   CA"),
    ]);
    let printable_dn = testkit::name_of(&[
        (known::COUNTRY_NAME, testkit::PRINTABLE_STRING, "fi"),
        (
            known::COMMON_NAME,
            testkit::PRINTABLE_STRING,
            "  example ca ",
        ),
    ]);
    let lhs = Name::try_from(utf8_dn.as_slice()).expect("valid UTF8 DN");
    let rhs = Name::try_from(printable_dn.as_slice()).expect("valid PrintableString DN");
    assert!(lhs != rhs, "raw DER differs");
    assert!(lhs.semantically_eq(rhs), "semantically equal per RFC 5280");

    // Reordered multi-valued RDN (SET OF AttributeTypeAndValue) matches.
    let mut atv_c = testkit::tlv(testkit::OBJECT_IDENTIFIER, known::COUNTRY_NAME.as_bytes());
    atv_c.extend_from_slice(&testkit::tlv(testkit::PRINTABLE_STRING, b"FI"));
    let atv_c = testkit::tlv(testkit::SEQUENCE, &atv_c);

    let mut atv_cn = testkit::tlv(testkit::OBJECT_IDENTIFIER, known::COMMON_NAME.as_bytes());
    atv_cn.extend_from_slice(&testkit::tlv(testkit::UTF8_STRING, b"Multi RDN"));
    let atv_cn = testkit::tlv(testkit::SEQUENCE, &atv_cn);

    let mut set_ab = atv_c.clone();
    set_ab.extend_from_slice(&atv_cn);
    let dn_ab = testkit::tlv(testkit::SEQUENCE, &testkit::tlv(testkit::SET, &set_ab));

    let mut set_ba = atv_cn;
    set_ba.extend_from_slice(&atv_c);
    let dn_ba = testkit::tlv(testkit::SEQUENCE, &testkit::tlv(testkit::SET, &set_ba));

    let name_ab = Name::try_from(dn_ab.as_slice()).expect("valid multi-RDN");
    let name_ba = Name::try_from(dn_ba.as_slice()).expect("valid reordered multi-RDN");
    assert!(name_ab.semantically_eq(name_ba));

    // Different RDN sequence order must NOT match.
    let reversed_seq = testkit::name_of(&[
        (known::COMMON_NAME, testkit::UTF8_STRING, "Example CA"),
        (known::COUNTRY_NAME, testkit::PRINTABLE_STRING, "FI"),
    ]);
    let reversed = Name::try_from(reversed_seq.as_slice()).expect("valid reversed DN");
    assert!(!lhs.semantically_eq(reversed));
}

#[test]
fn parses_minimal_v3_cert_without_extensions() {
    /// Three-byte fixture serial number INTEGER value.
    const FIXTURE_SERIAL: &[u8] = &[0x01, 0x23, 0x45];
    /// Fixture notBefore year, inside the UTCTime window.
    const NOT_BEFORE_YEAR: u16 = 2026;
    /// Fixture notAfter year, inside the UTCTime window.
    const NOT_AFTER_YEAR: u16 = 2031;
    let cert = build_cert(CertFixture {
        version_explicit: Some(VERSION_V3_EXPLICIT),
        serial: FIXTURE_SERIAL,
        issuer: &name_cn_hello(),
        not_before: &utc_time(dt(NOT_BEFORE_YEAR, 1, 1, 0, 0, 0)),
        not_after: &utc_time(dt(NOT_AFTER_YEAR, 1, 1, 0, 0, 0)),
        subject: &name_cn_sample(),
        extensions: None,
    });
    let parsed = Certificate::from_der(&cert).expect("parses");
    assert_eq!(parsed.serial_der.as_bytes(), FIXTURE_SERIAL);
    assert_eq!(
        parsed.not_before,
        DateTime::new(NOT_BEFORE_YEAR, 1, 1, 0, 0, 0).expect("valid notBefore")
    );
    assert_eq!(
        parsed.not_after,
        DateTime::new(NOT_AFTER_YEAR, 1, 1, 0, 0, 0).expect("valid notAfter")
    );
    assert!(parsed.extensions_der().as_deref().is_none());
}

#[test]
fn parses_generalized_time() {
    /// A notBefore year past the UTCTime window (which ends
    /// at 2049 per RFC 5280 sec.4.1.2.5), forcing
    /// GeneralizedTime encoding.
    const NOT_BEFORE_YEAR: u16 = 2100;
    /// GeneralizedTime notAfter fixture year.
    const NOT_AFTER_YEAR: u16 = 2150;
    /// Fixture hour, asserting time-of-day fields decode.
    const FIXTURE_HOUR: u8 = 12;
    let cert = build_cert(CertFixture {
        version_explicit: Some(VERSION_V3_EXPLICIT),
        serial: &[1],
        issuer: &name_cn_hello(),
        not_before: &gen_time(dt(NOT_BEFORE_YEAR, 1, 1, FIXTURE_HOUR, 0, 0)),
        not_after: &gen_time(dt(NOT_AFTER_YEAR, 1, 1, FIXTURE_HOUR, 0, 0)),
        subject: &name_cn_sample(),
        extensions: None,
    });
    let parsed = Certificate::from_der(&cert).expect("parses");
    assert_eq!(parsed.not_before.year(), NOT_BEFORE_YEAR);
    assert_eq!(parsed.not_before.hour(), FIXTURE_HOUR);
    assert_eq!(parsed.not_after.year(), NOT_AFTER_YEAR);
}

#[test]
fn utc_time_yy_below_50_is_2000s() {
    /// The last year the RFC 5280 sec.4.1.2.5.1 two-digit
    /// mapping reads as 20YY (YY below 50).
    const LAST_2000S_UTC_YEAR: u16 = 2049;
    /// A 19YY mapping fixture: two-digit 99 decodes as 1999.
    const UTC_1900S_YEAR: u16 = 1999;
    let cert = build_cert(CertFixture {
        version_explicit: None,
        serial: &[1],
        issuer: &name_cn_hello(),
        not_before: &utc_time(dt(LAST_2000S_UTC_YEAR, 1, 1, 0, 0, 0)),
        // YY >= 50 -> 19YY; 99 -> 1999, which stays within
        // der::DateTime's 1970 floor (X.509 postdates 1970).
        not_after: &utc_time(dt(UTC_1900S_YEAR, 1, 1, 0, 0, 0)),
        subject: &name_cn_sample(),
        extensions: None,
    });
    let parsed = Certificate::from_der(&cert).expect("parses");
    assert_eq!(parsed.not_before.year(), LAST_2000S_UTC_YEAR);
    assert_eq!(parsed.not_after.year(), UTC_1900S_YEAR);
}

#[test]
fn rejects_garbage_time() {
    /// Fixture notAfter year, inside the UTCTime window.
    const NOT_AFTER_YEAR: u16 = 2031;
    // A UTCTime whose body has the right 13-char length but
    // non-digit characters.
    let bad_time = wrap(TlvFixture {
        tag: TAG_UTC_TIME,
        value: b"YYMMDDHHMMSSZ",
    });
    let cert = build_cert(CertFixture {
        version_explicit: None,
        serial: &[1],
        issuer: &name_cn_hello(),
        not_before: &bad_time,
        not_after: &utc_time(dt(NOT_AFTER_YEAR, 1, 1, 0, 0, 0)),
        subject: &name_cn_sample(),
        extensions: None,
    });
    let err = Certificate::from_der(&cert).expect_err("non-digit time body is rejected");
    assert!(matches!(err, X509Error::InvalidTime));
}

#[test]
fn datetime_ordering_matches_lex_order() {
    /// Year of the base instant the ordering fixtures share.
    const BASE_YEAR: u16 = 2026;
    /// Month of the base instant.
    const BASE_MONTH: u8 = 5;
    /// Day of the base instant.
    const BASE_DAY: u8 = 23;
    /// Hour of the base instant.
    const BASE_HOUR: u8 = 12;
    /// A later year, dominating every smaller field.
    const LATER_YEAR: u16 = 2027;
    let a = DateTime::new(BASE_YEAR, BASE_MONTH, BASE_DAY, BASE_HOUR, 0, 0).expect("valid a");
    let b = DateTime::new(BASE_YEAR, BASE_MONTH, BASE_DAY, BASE_HOUR, 0, 1).expect("valid b");
    let c = DateTime::new(LATER_YEAR, 1, 1, 0, 0, 0).expect("valid c");
    assert!(a < b);
    assert!(b < c);
    assert!(a < c);
}

#[test]
fn outer_signature_algorithm_must_equal_the_tbs_one() {
    use crate::testkit::{self, CertificateSpec, TestCurve, TestKey};

    /// Serial of the fixture certificate.
    const SERIAL: u8 = 3;
    /// First validity day.
    const FIRST_DAY: u8 = 1;
    /// Last validity day.
    const LAST_DAY: u8 = 28;

    let key = TestKey::derive(TestCurve::P256, b"x509 algorithm");
    let other = TestKey::derive(TestCurve::P384, b"x509 algorithm");
    let spec = CertificateSpec {
        serial: SERIAL,
        subject: "Algorithm Test",
        issuer: "Algorithm Test",
        not_before: testkit::day(FIRST_DAY),
        not_after: testkit::day(LAST_DAY),
        extensions: Vec::new(),
    };
    let matching = testkit::certificate(&spec, &key, &key);
    let parsed =
        super::super::Certificate::from_der(&matching).expect("matching identifiers parse");
    parsed
        .verify_signed_by(parsed)
        .expect("the kit signature verifies");

    let tbs = testkit::tbs_certificate(&spec, &key, &key);
    let mut body = tbs.clone();
    body.extend_from_slice(&other.algorithm_identifier());
    body.extend_from_slice(&testkit::bit_string(&key.sign(&tbs)));
    let mismatched = testkit::tlv(testkit::SEQUENCE, &body);
    assert_eq!(
        super::super::Certificate::from_der(&mismatched).map(|_parsed| ()),
        Err(super::super::X509Error::UnexpectedStructure(
            "signatureAlgorithm differs from tbsCertificate.signature"
        ))
    );
}

#[test]
fn signature_octets_need_zero_unused_bits_and_content() {
    let unused = super::super::SIGNATURE_BIT_STRING_UNUSED_BITS;
    assert_eq!(
        super::super::SignatureOctets::parse(&[unused, b's'], "test")
            .map(|octets| octets.as_bytes()),
        Ok(&b"s"[..])
    );
    assert!(super::super::SignatureOctets::parse(&[unused], "test").is_err());
    assert!(super::super::SignatureOctets::parse(&[], "test").is_err());
    assert!(super::super::SignatureOctets::parse(&[unused + 1, b's'], "test").is_err());
}

#[test]
fn certificate_signature_must_be_a_bit_string_without_unused_bits() {
    use crate::testkit;

    let (key, tbs) = strictness_fixture();
    let canonical = certificate_with_signature_encoding(
        &key,
        &tbs,
        testkit::BIT_STRING,
        super::super::SIGNATURE_BIT_STRING_UNUSED_BITS,
    );
    let parsed = Certificate::from_der(&canonical).expect("the canonical encoding parses");
    parsed
        .verify_signed_by(parsed)
        .expect("the kit signature verifies");

    let unused_bits = certificate_with_signature_encoding(
        &key,
        &tbs,
        testkit::BIT_STRING,
        super::super::SIGNATURE_BIT_STRING_UNUSED_BITS + 1,
    );
    assert_eq!(
        Certificate::from_der(&unused_bits).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("signature BIT STRING"))
    );

    let octet_string = certificate_with_signature_encoding(
        &key,
        &tbs,
        testkit::OCTET_STRING,
        super::super::SIGNATURE_BIT_STRING_UNUSED_BITS,
    );
    assert_eq!(
        Certificate::from_der(&octet_string).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("signature not BIT STRING"))
    );
}

#[test]
fn certificate_serial_number_must_be_an_integer() {
    use crate::testkit;

    /// Serial value octet of the fixture certificate.
    const SERIAL: u8 = 7;
    /// First validity day.
    const FIRST_DAY: u8 = 1;
    /// Last validity day.
    const LAST_DAY: u8 = 28;

    let (key, _tbs) = strictness_fixture();
    // A v3 TBSCertificate as the kit writes it, with the serial
    // value carried under `serial_tag`.
    let tbs_with_serial_tag = |serial_tag: u8| {
        let mut tbs = testkit::tlv(
            testkit::CONTEXT_0,
            &testkit::tlv(testkit::INTEGER, &[testkit::X509_VERSION_3]),
        );
        tbs.extend_from_slice(&testkit::tlv(serial_tag, &[SERIAL]));
        tbs.extend_from_slice(&key.algorithm_identifier());
        tbs.extend_from_slice(&testkit::name("Serial Test"));
        let mut validity = testkit::utc_time(testkit::day(FIRST_DAY));
        validity.extend_from_slice(&testkit::utc_time(testkit::day(LAST_DAY)));
        tbs.extend_from_slice(&testkit::tlv(testkit::SEQUENCE, &validity));
        tbs.extend_from_slice(&testkit::name("Serial Test"));
        tbs.extend_from_slice(&key.spki());
        testkit::tlv(testkit::SEQUENCE, &tbs)
    };

    let integer = testkit::signed(&tbs_with_serial_tag(testkit::INTEGER), &key);
    let parsed = Certificate::from_der(&integer).expect("an INTEGER serial parses");
    assert_eq!(parsed.serial_der.as_bytes(), [SERIAL]);

    let octet_string = testkit::signed(&tbs_with_serial_tag(testkit::OCTET_STRING), &key);
    assert_eq!(
        Certificate::from_der(&octet_string).map(|_parsed| ()),
        Err(X509Error::UnexpectedStructure("serialNumber not INTEGER"))
    );
}
