// Copyright Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

#[test]
fn find_extension_with_meta_skips_malformed_siblings_and_rejects_malformed_match() {
    use super::super::{
        DER_BOOLEAN_FALSE, DER_BOOLEAN_TRUE, OID_KEY_USAGE, find_extension_with_meta,
    };

    const DER_TAG_BOOLEAN: u8 = 0x01;
    const DER_TAG_OCTET_STRING: u8 = 0x04;
    const DER_TAG_NULL: u8 = 0x05;
    const DER_TAG_OID: u8 = 0x06;
    const DER_TAG_SEQUENCE: u8 = 0x30;
    const TRUNCATED_OID_LEN: u8 = 5;
    const TRUNCATED_INNER_TLV: &[u8] = &[DER_TAG_OID, TRUNCATED_OID_LEN];
    const NON_DER_BOOLEAN: &[u8] = &[0x01];
    const OVERLONG_BOOLEAN: &[u8] = &[0x00, 0x00];
    const SAMPLE_VALUE: &[u8] = &[0x03, 0x02, 0x07, 0x80];

    let der_tlv =
        |tag: u8, value: &[u8]| -> Vec<u8> { refineid_ber::tlv(tag, value).expect("test TLV") };
    let build_ext = |critical: Option<&[u8]>, trailing: Option<&[u8]>| -> Vec<u8> {
        let mut body = der_tlv(DER_TAG_OID, OID_KEY_USAGE.as_bytes());
        if let Some(flag) = critical {
            body.extend_from_slice(&der_tlv(DER_TAG_BOOLEAN, flag));
        }
        body.extend_from_slice(&der_tlv(DER_TAG_OCTET_STRING, SAMPLE_VALUE));
        if let Some(extra) = trailing {
            body.extend_from_slice(extra);
        }
        der_tlv(DER_TAG_SEQUENCE, &body)
    };

    // Empty and malformed siblings preceding the target OID are skipped.
    let mut with_siblings = der_tlv(DER_TAG_SEQUENCE, &[]);
    with_siblings.extend_from_slice(&der_tlv(DER_TAG_SEQUENCE, TRUNCATED_INNER_TLV));
    with_siblings.extend_from_slice(&build_ext(Some(&[DER_BOOLEAN_TRUE]), None));
    let found = find_extension_with_meta(&with_siblings, OID_KEY_USAGE)
        .expect("target extension found after malformed siblings");
    assert!(found.critical);
    assert_eq!(found.value, SAMPLE_VALUE);

    // Explicit DER FALSE decodes as non-critical.
    let explicit_false = build_ext(Some(&[DER_BOOLEAN_FALSE]), None);
    let found_false = find_extension_with_meta(&explicit_false, OID_KEY_USAGE)
        .expect("explicit DER FALSE parses");
    assert!(!found_false.critical);
    assert_eq!(found_false.value, SAMPLE_VALUE);

    // Non-DER BOOLEAN payloads fail closed.
    for bad_bool in [NON_DER_BOOLEAN, OVERLONG_BOOLEAN, &[][..]] {
        let malformed = build_ext(Some(bad_bool), None);
        assert!(
            find_extension_with_meta(&malformed, OID_KEY_USAGE).is_none(),
            "non-DER critical BOOLEAN must be rejected"
        );
    }

    // Trailing TLV inside matched Extension fails closed without falling
    // through to a subsequent valid duplicate extension.
    let trailing_null = der_tlv(DER_TAG_NULL, &[]);
    let mut dup_stream = build_ext(Some(&[DER_BOOLEAN_TRUE]), Some(&trailing_null));
    dup_stream.extend_from_slice(&build_ext(None, None));
    assert!(
        find_extension_with_meta(&dup_stream, OID_KEY_USAGE).is_none(),
        "trailing TLV inside matched extension must fail closed"
    );

    // Two extensions carrying the same OID fail closed in either order
    // (RFC 5280 §4.2), even if the second is malformed.
    let mut valid_dup = build_ext(Some(&[DER_BOOLEAN_TRUE]), None);
    valid_dup.extend_from_slice(&build_ext(None, None));
    assert!(
        find_extension_with_meta(&valid_dup, OID_KEY_USAGE).is_none(),
        "duplicate OID must fail closed"
    );

    let mut valid_then_malformed = build_ext(Some(&[DER_BOOLEAN_TRUE]), None);
    valid_then_malformed.extend_from_slice(&build_ext(None, Some(&trailing_null)));
    assert!(
        find_extension_with_meta(&valid_then_malformed, OID_KEY_USAGE).is_none(),
        "valid extension followed by malformed duplicate OID must fail closed"
    );

    // Truncated trailing outer extension framing cannot prove uniqueness.
    let mut valid_then_truncated = build_ext(Some(&[DER_BOOLEAN_TRUE]), None);
    valid_then_truncated.extend_from_slice(&[DER_TAG_SEQUENCE, TRUNCATED_OID_LEN]);
    assert!(
        find_extension_with_meta(&valid_then_truncated, OID_KEY_USAGE).is_none(),
        "truncated trailing outer extension framing must fail closed"
    );
}

#[test]
fn algorithm_identifier_parameters_are_enforced() {
    use crate::oid::{Oid, known};
    use crate::x509::{parse_hash_algorithm_identifier, parse_signature_algorithm_identifier};

    const DER_TAG_INTEGER: u8 = 0x02;
    const DER_TAG_NULL: u8 = 0x05;
    const DER_TAG_OID: u8 = 0x06;
    const DER_TAG_SEQUENCE: u8 = 0x30;
    let tlv =
        |tag: u8, value: &[u8]| refineid_ber::tlv(tag, value).expect("short DER test TLV encodes");
    let alg = |oid: Oid<'_>, params: &[u8]| {
        let mut body = tlv(DER_TAG_OID, oid.as_bytes());
        body.extend_from_slice(params);
        tlv(DER_TAG_SEQUENCE, &body)
    };
    let null_tlv = tlv(DER_TAG_NULL, &[]);
    let int_tlv = tlv(DER_TAG_INTEGER, &[1]);

    // RSASSA-PKCS1-v1_5 accepts NULL or absent, refuses non-NULL or trailing fields.
    assert!(
        parse_signature_algorithm_identifier(&alg(known::SHA256_WITH_RSA, &null_tlv), "test")
            .is_ok()
    );
    assert!(
        parse_signature_algorithm_identifier(&alg(known::SHA256_WITH_RSA, &[]), "test").is_ok()
    );
    assert!(
        parse_signature_algorithm_identifier(&alg(known::SHA256_WITH_RSA, &int_tlv), "test")
            .is_err()
    );
    let mut two_nulls = null_tlv.clone();
    two_nulls.extend_from_slice(&null_tlv);
    assert!(
        parse_signature_algorithm_identifier(&alg(known::SHA256_WITH_RSA, &two_nulls), "test")
            .is_err()
    );

    // ECDSA requires absent parameters (RFC 5758 sec.3.2), refusing even NULL.
    assert!(
        parse_signature_algorithm_identifier(&alg(known::ECDSA_WITH_SHA256, &[]), "test").is_ok()
    );
    assert!(
        parse_signature_algorithm_identifier(&alg(known::ECDSA_WITH_SHA256, &null_tlv), "test")
            .is_err()
    );
    assert!(
        parse_signature_algorithm_identifier(&alg(known::ECDSA_WITH_SHA384, &null_tlv), "test")
            .is_err()
    );

    // Hash AlgorithmIdentifier accepts NULL or absent, refuses non-NULL.
    assert!(parse_hash_algorithm_identifier(&alg(known::SHA256, &null_tlv), "test").is_ok());
    assert!(parse_hash_algorithm_identifier(&alg(known::SHA256, &[]), "test").is_ok());
    assert!(parse_hash_algorithm_identifier(&alg(known::SHA256, &int_tlv), "test").is_err());
}

#[test]
fn extension_value_extractors_reject_trailing_and_malformed_fields() {
    use crate::oid::known;
    use crate::testkit;
    use crate::x509::{
        extract_basic_constraints, extract_extended_key_usage, extract_extended_key_usage_meta,
        extract_key_usage, extract_key_usage_meta,
    };

    /// Trailing garbage byte appended after a valid inner DER TLV.
    const TRAILING_BYTE: u8 = 0x00;
    /// Five-byte positive pathLen integer (overflows `u32`).
    const OVERFLOW_PATH_LEN: &[u8] = &[0x01, 0x00, 0x00, 0x00, 0x00];

    // KeyUsage with trailing byte after BIT STRING is rejected.
    let mut ku_val = testkit::tlv(
        testkit::BIT_STRING,
        &[
            testkit::KEY_USAGE_DIGITAL_SIGNATURE_UNUSED,
            testkit::KEY_USAGE_DIGITAL_SIGNATURE,
        ],
    );
    ku_val.push(TRAILING_BYTE);
    let ku_ext = testkit::extension(known::KEY_USAGE, true, &ku_val);
    assert!(extract_key_usage(&ku_ext).is_none());
    assert!(extract_key_usage_meta(&ku_ext).is_none());

    // ExtendedKeyUsage with trailing byte or non-OID entry fails closed.
    let mut eku_trailing = testkit::tlv(
        testkit::SEQUENCE,
        &testkit::tlv(
            testkit::OBJECT_IDENTIFIER,
            known::KP_TIME_STAMPING.as_bytes(),
        ),
    );
    eku_trailing.push(TRAILING_BYTE);
    let eku_trailing_ext = testkit::extension(known::EXT_KEY_USAGE, true, &eku_trailing);
    assert!(extract_extended_key_usage(&eku_trailing_ext).is_empty());
    assert!(extract_extended_key_usage_meta(&eku_trailing_ext).is_none());

    let eku_non_oid = testkit::tlv(
        testkit::SEQUENCE,
        &[
            testkit::tlv(
                testkit::OBJECT_IDENTIFIER,
                known::KP_TIME_STAMPING.as_bytes(),
            ),
            testkit::tlv(testkit::NULL, &[]),
        ]
        .concat(),
    );
    let eku_non_oid_ext = testkit::extension(known::EXT_KEY_USAGE, true, &eku_non_oid);
    assert!(extract_extended_key_usage(&eku_non_oid_ext).is_empty());
    assert!(extract_extended_key_usage_meta(&eku_non_oid_ext).is_none());

    let eku_empty = testkit::extension(
        known::EXT_KEY_USAGE,
        false,
        &testkit::tlv(testkit::SEQUENCE, &[]),
    );
    assert!(extract_extended_key_usage_meta(&eku_empty).is_none());

    let eku_valid = testkit::extension(
        known::EXT_KEY_USAGE,
        false,
        &testkit::tlv(
            testkit::SEQUENCE,
            &testkit::tlv(
                testkit::OBJECT_IDENTIFIER,
                known::KP_TIME_STAMPING.as_bytes(),
            ),
        ),
    );
    let parsed_eku = extract_extended_key_usage_meta(&eku_valid).expect("valid EKU parses");
    assert!(!parsed_eku.is_critical());
    assert!(parsed_eku.contains(known::KP_TIME_STAMPING));
    assert_eq!(parsed_eku.oids().len(), 1);
    assert_eq!(parsed_eku.oids()[0], known::KP_TIME_STAMPING);
    assert!(crate::x509::OwnedSpki::new(&[]).is_err());
    let spki_der = testkit::TestKey::derive(testkit::TestCurve::P256, b"owned-spki").spki();
    let owned_spki = crate::x509::OwnedSpki::new(&spki_der).expect("valid SPKI parses");
    assert_eq!(owned_spki.to_der(), spki_der.as_slice());
    assert_eq!(owned_spki.view().to_der(), spki_der.as_slice());

    // BasicConstraints rejects trailing bytes, duplicate cA, and overflowing pathLen.
    let mut bc_trailing = testkit::tlv(
        testkit::SEQUENCE,
        &testkit::tlv(testkit::BOOLEAN, &[testkit::DER_TRUE]),
    );
    bc_trailing.push(TRAILING_BYTE);
    let bc_trailing_ext = testkit::extension(known::BASIC_CONSTRAINTS, true, &bc_trailing);
    assert!(!extract_basic_constraints(&bc_trailing_ext).present);

    let bc_dup_ca = testkit::tlv(
        testkit::SEQUENCE,
        &[
            testkit::tlv(testkit::BOOLEAN, &[testkit::DER_TRUE]),
            testkit::tlv(testkit::BOOLEAN, &[testkit::DER_TRUE]),
        ]
        .concat(),
    );
    let bc_dup_ca_ext = testkit::extension(known::BASIC_CONSTRAINTS, true, &bc_dup_ca);
    assert!(!extract_basic_constraints(&bc_dup_ca_ext).present);

    let bc_overflow = testkit::tlv(
        testkit::SEQUENCE,
        &[
            testkit::tlv(testkit::BOOLEAN, &[testkit::DER_TRUE]),
            testkit::tlv(testkit::INTEGER, OVERFLOW_PATH_LEN),
        ]
        .concat(),
    );
    let bc_overflow_ext = testkit::extension(known::BASIC_CONSTRAINTS, true, &bc_overflow);
    assert!(!extract_basic_constraints(&bc_overflow_ext).present);
}

#[test]
fn owned_certificate_reconstructs_signed_fields_after_input_is_dropped() {
    use crate::testkit::{CertificateSpec, TestCurve, TestKey, ca_extensions, certificate, day};
    const HIGH_BIT: u8 = 0x80;
    const LAST_DAY: u8 = 28;
    for key in [
        TestKey::derive(TestCurve::P256, b"owned p256"),
        TestKey::derive(TestCurve::P384, b"owned p384"),
        TestKey::rsa_2048(),
    ] {
        let wire = certificate(
            &CertificateSpec {
                serial: HIGH_BIT,
                subject: "Example CA",
                issuer: "Example CA",
                not_before: day(1),
                not_after: day(LAST_DAY),
                extensions: ca_extensions(),
            },
            &key,
            &key,
        );
        let owned = crate::x509::OwnedCert::from_der(&wire.clone()).expect("certificate");
        let input = crate::x509::Certificate::from_der(&wire).expect("input view");
        let view = owned.view();
        assert_eq!(view.serial_der.as_bytes(), &[0, HIGH_BIT]);
        assert_eq!(view.tbs_der(), input.tbs_der());
        assert_eq!(view.extensions_der(), input.extensions_der());
        assert_eq!(view.subject, input.subject);
        assert!(view.issuer.semantically_eq(input.subject));
        assert_eq!(view.spki.to_der(), input.spki.to_der());
        assert_eq!(view.spki.algorithm(), input.spki.algorithm());
        assert_eq!(view.signature_alg_oid, input.signature_alg_oid);
        assert_eq!(owned.to_der(), wire);
        assert!(view.verify_signed_by(view).is_ok());
        assert!(!format!("{owned:?}").contains("Example"));
    }
}

#[test]
fn duplicate_extensions_fail_closed_across_certificate_and_owned_views() {
    use crate::oid::known;
    use crate::testkit::{self, CertificateSpec, TestCurve, TestKey, certificate, day};

    const SERIAL: u8 = 7;
    const LAST_DAY: u8 = 28;
    const SKI_FIRST: &[u8] = b"first-ski-bytes!";
    const SKI_SECOND: &[u8] = b"second-ski-byte!";

    let key = TestKey::derive(TestCurve::P256, b"dup ext cert");
    let bc_true = testkit::tlv(
        testkit::SEQUENCE,
        &testkit::tlv(testkit::BOOLEAN, &[testkit::DER_TRUE]),
    );
    let bc_false = testkit::tlv(testkit::SEQUENCE, &[]);
    let ski_first = testkit::tlv(testkit::OCTET_STRING, SKI_FIRST);
    let ski_second = testkit::tlv(testkit::OCTET_STRING, SKI_SECOND);
    let extensions = vec![
        testkit::extension(known::BASIC_CONSTRAINTS, true, &bc_true),
        testkit::extension(known::BASIC_CONSTRAINTS, true, &bc_false),
        testkit::extension(known::SUBJECT_KEY_IDENTIFIER, false, &ski_first),
        testkit::extension(known::SUBJECT_KEY_IDENTIFIER, false, &ski_second),
    ];

    let wire = certificate(
        &CertificateSpec {
            serial: SERIAL,
            subject: "Dup Ext",
            issuer: "Dup Ext",
            not_before: day(1),
            not_after: day(LAST_DAY),
            extensions,
        },
        &key,
        &key,
    );
    assert!(crate::x509::Certificate::from_der(&wire).is_err());
    assert!(crate::x509::OwnedCert::from_der(&wire).is_err());
}
