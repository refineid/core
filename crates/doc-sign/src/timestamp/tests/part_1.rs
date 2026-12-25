// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    BER_FALSE, BerOid, DER_TRUE, DateTime, DigestAlgorithm, EMPTY_SHA384_HEX, FIXTURE_DAY,
    FIXTURE_HOUR, FIXTURE_MINUTE, FIXTURE_MONTH, FIXTURE_YEAR, SignedData, SignerIdentifier,
    TAG_BOOLEAN, TAG_OCTET_STRING, TAG_SEQUENCE, TIMESTAMP_CERTIFICATE_HEX, TIMESTAMP_NONCE_HEX,
    TIMESTAMP_TOKEN_HEX, TimestampError, certificate_extension, fixture_time, granted_response,
    intermediate_certificate_der, kit, kit_certificate, known, parse_basic_constraints,
    parse_extensions, parse_timestamp_extensions, parse_tst_info, positive_integer, request,
    select_signer_certificate, tlv, token, token_with_extra_certificate, tsa_certificate_is_usable,
    tsa_name_matches_certificate, tst_info, tst_info_with_tsa, unhex, verified_token,
    verify_signing_certificate_attribute,
};

const EXPECTED_EMBEDDED_CERT_COUNT: usize = 2;
const TRAILING_ZERO_BYTE: u8 = 0x00;
const SINGLE_BIT_FLIP: u8 = 0x01;
const BEFORE_VALIDITY_SECOND: u8 = 24;
const FIXTURE_KEY_USAGE_TLV: &[u8] = &[0x03, 0x02, 0x06, 0xC0];
const KEY_USAGE_UNUSED_BITS_OFFSET: usize = 2;
const KEY_USAGE_BITS_OFFSET: usize = 3;
const KEY_CERT_SIGN_UNUSED_BITS: u8 = 0x01;
const KEY_CERT_SIGN_BITS: u8 = 0x04;
const EKU_TIME_STAMPING_OID_TLV: &[u8] =
    &[0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];
const EKU_LAST_ARC_OFFSET: usize = 9;
const EKU_OCSP_SIGNING_LAST_ARC: u8 = 0x09;
const SAMPLE_NONCE: &[u8] = &[0x01, 0x02];
const DER_CERT_REQ_TRUE: &[u8] = &[0x01, 0x01, 0xFF];
const ZERO_SHA256_DIGEST: &[u8] = &[0; 32];
const HIGH_BIT_NONCE: &[u8] = &[0xFF, 0x01];
const EXPECTED_POSITIVE_NONCE_TLV: &[u8] = &[0x02, 0x03, 0x00, 0xFF, 0x01];
const PKI_STATUS_REJECTION: u64 = 2;
const REJECTED_RESPONSE_DER: &[u8] = &[0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02];
const GRANTED_NO_TOKEN_DER: &[u8] = &[0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00];
const MALFORMED_INTEGER_RESPONSE: &[u8] = &[0x02, 0x01, 0x00];
const GRANTED_HEADER_WITH_STAND_IN_LEN: &[u8] = &[0x30, 0x0B, 0x30, 0x03, 0x02, 0x01, 0x00];
const STAND_IN_TOKEN_TLV: &[u8] = &[0x30, 0x04, 0x04, 0x02, 0xAA, 0xBB];
const STAND_IN_IMPRINT: &[u8] = &[0xAA, 0xBB];
const PARSED_NONCE_BYTES: &[u8] = &[0x80, 0x01];
const TAG_GENERAL_NAME_DIR_NAME: u8 = 0xA4;
const TAG_GENERAL_NAME_URI: u8 = 0x86;

#[test]
fn returned_token_signature_sid_ess_profile_and_time_are_verified() {
    let token_der = unhex(TIMESTAMP_TOKEN_HEX);
    let response = granted_response(&token_der);
    let digest = unhex(EMPTY_SHA384_HEX);
    let nonce = unhex(TIMESTAMP_NONCE_HEX);

    let verified = verified_token(&response, &digest, DigestAlgorithm::Sha384, Some(&nonce))
        .expect("fixture token verifies");
    assert_eq!(verified.token, token_der);
    assert_eq!(
        verified.signer_certificate.to_der(),
        unhex(TIMESTAMP_CERTIFICATE_HEX)
    );
    assert_eq!(
        verified
            .embedded_certificates
            .iter()
            .map(refineid_cms::x509::OwnedCert::to_der)
            .collect::<Vec<_>>(),
        vec![unhex(TIMESTAMP_CERTIFICATE_HEX)],
        "duplicate signer DER is retained once"
    );
    assert_eq!(verified.generated_at, fixture_time());
    assert_eq!(
        token(&response, &digest, DigestAlgorithm::Sha384, Some(&nonce))
            .expect("compatibility wrapper verifies"),
        verified.token
    );
}

#[test]
fn embedded_signer_and_intermediate_certificates_are_retained_once() {
    let intermediate_der = intermediate_certificate_der();
    let token_der = token_with_extra_certificate(&unhex(TIMESTAMP_TOKEN_HEX), &intermediate_der);
    let response = granted_response(&token_der);
    let verified = verified_token(
        &response,
        &unhex(EMPTY_SHA384_HEX),
        DigestAlgorithm::Sha384,
        Some(&unhex(TIMESTAMP_NONCE_HEX)),
    )
    .expect("token with an embedded intermediate verifies");

    let signer = unhex(TIMESTAMP_CERTIFICATE_HEX);
    assert_eq!(verified.signer_certificate.to_der(), signer);
    assert_eq!(
        verified.embedded_certificates.len(),
        EXPECTED_EMBEDDED_CERT_COUNT
    );
    assert!(
        verified
            .embedded_certificates
            .iter()
            .any(|certificate| certificate == &verified.signer_certificate),
        "signer certificate is retained"
    );
    assert!(
        verified
            .embedded_certificates
            .iter()
            .any(|certificate| certificate.to_der() == intermediate_der.as_slice()),
        "intermediate certificate is retained"
    );
}

#[test]
fn response_and_tst_info_require_complete_der_consumption() {
    let token_der = unhex(TIMESTAMP_TOKEN_HEX);
    let mut response = granted_response(&token_der);
    response.push(TRAILING_ZERO_BYTE);
    assert!(matches!(
        verified_token(&response, &[], DigestAlgorithm::Sha384, None),
        Err(TimestampError::Malformed(
            "trailing bytes after TimeStampResp"
        ))
    ));

    let signed_data = SignedData::parse(&token_der).expect("fixture CMS parses");
    let mut tst_info = signed_data
        .econtent()
        .expect("token carries TSTInfo")
        .to_vec();
    tst_info.push(TRAILING_ZERO_BYTE);
    assert!(matches!(
        parse_tst_info(&tst_info),
        Err(TimestampError::Malformed("trailing bytes after TSTInfo"))
    ));
}

#[test]
fn tampered_timestamp_signature_is_rejected() {
    let mut token_der = unhex(TIMESTAMP_TOKEN_HEX);
    let last = token_der.last_mut().expect("signature byte exists");
    *last ^= SINGLE_BIT_FLIP;
    let response = granted_response(&token_der);
    assert_eq!(
        verified_token(
            &response,
            &unhex(EMPTY_SHA384_HEX),
            DigestAlgorithm::Sha384,
            Some(&unhex(TIMESTAMP_NONCE_HEX)),
        ),
        Err(TimestampError::TokenSignatureInvalid)
    );
}

#[test]
fn sid_must_select_one_distinct_embedded_certificate() {
    let token_der = unhex(TIMESTAMP_TOKEN_HEX);
    let signed_data = SignedData::parse(&token_der).expect("fixture CMS parses");
    // The fixture embeds the same DER twice. That is one distinct
    // certificate, not an ambiguity.
    select_signer_certificate(&signed_data).expect("duplicate DER is de-duplicated");

    // A structure whose certificates do not include the one its
    // signer identifier names.
    let key = kit::TestKey::derive(kit::TestCurve::P256, b"identified signer");
    let signer = kit_certificate(&key, "Identified Signer");
    let bystander = kit_certificate(&key, "Bystander");
    let mut parts = kit::CmsParts::attached(&key, &signer, b"content");
    parts.certificates = vec![bystander];
    let der = kit::cms(&parts);
    let unmatched = SignedData::parse(&der).expect("kit CMS parses");
    assert!(matches!(
        unmatched.signer().signer_identifier(),
        SignerIdentifier::IssuerAndSerialNumber { .. }
    ));
    assert!(matches!(
        select_signer_certificate(&unmatched),
        Err(TimestampError::NoMatchingTsaCertificate)
    ));
}

#[test]
fn two_instances_of_one_ess_attribute_are_refused() {
    let key = kit::TestKey::derive(kit::TestCurve::P256, b"twice-bound signer");
    let signer = kit_certificate(&key, "Twice Bound Signer");
    let mut attributes = kit::content_attributes(known::DATA, key.hash(), b"content");
    attributes.push(kit::signing_certificate_v2(&signer));
    let once = kit::cms(&kit::CmsParts {
        signed_attributes: Some(kit::attribute_set(&attributes)),
        ..kit::CmsParts::attached(&key, &signer, b"content")
    });
    let other_key = kit::TestKey::derive(kit::TestCurve::P256, b"twice-bound other signer");
    let other = kit_certificate(&other_key, "Twice Bound Other Signer");
    attributes.push(kit::signing_certificate_v2(&other));
    let twice = kit::cms(&kit::CmsParts {
        signed_attributes: Some(kit::attribute_set(&attributes)),
        ..kit::CmsParts::attached(&key, &signer, b"content")
    });
    let certificate = crate::test_support::parse_certificate_for_test(&signer);
    let parsed = SignedData::parse(&once).expect("kit CMS parses");
    verify_signing_certificate_attribute(&parsed, &certificate).expect("one instance binds");
    let parsed = SignedData::parse(&twice).expect("kit CMS parses");
    assert_eq!(
        verify_signing_certificate_attribute(&parsed, &certificate),
        Err(TimestampError::SigningCertificateAttributeInvalid)
    );
}

#[test]
fn signed_ess_attribute_must_hash_the_selected_certificate() {
    let token_der = unhex(TIMESTAMP_TOKEN_HEX);
    let signed_data = SignedData::parse(&token_der).expect("fixture CMS parses");
    let signer = select_signer_certificate(&signed_data).expect("signer selected");
    let certificate = signer.view();
    verify_signing_certificate_attribute(&signed_data, &certificate)
        .expect("fixture ESS binding matches");

    let mut different_der = unhex(TIMESTAMP_CERTIFICATE_HEX);
    let last = different_der
        .last_mut()
        .expect("certificate signature byte");
    *last ^= SINGLE_BIT_FLIP;
    let different = crate::test_support::parse_certificate_for_test(&different_der);
    assert_eq!(
        verify_signing_certificate_attribute(&signed_data, &different),
        Err(TimestampError::SigningCertificateAttributeInvalid)
    );

    // A structure whose signed attributes carry no ESS binding.
    let key = kit::TestKey::derive(kit::TestCurve::P256, b"unbound signer");
    let unbound_signer = kit_certificate(&key, "Unbound Signer");
    let der = kit::cms(&kit::CmsParts::attached(&key, &unbound_signer, b"content"));
    let missing = SignedData::parse(&der).expect("kit CMS parses");
    assert!(
        missing
            .signer()
            .signed_attributes()
            .iter()
            .all(|attribute| {
                attribute.oid != crate::oids::SIGNING_CERTIFICATE
                    && attribute.oid != crate::oids::SIGNING_CERTIFICATE_V2
            })
    );
    let unbound = crate::test_support::parse_certificate_for_test(&unbound_signer);
    assert_eq!(
        verify_signing_certificate_attribute(&missing, &unbound),
        Err(TimestampError::SigningCertificateAttributeInvalid)
    );
}

#[test]
fn tsa_profile_enforces_end_entity_key_purpose_usage_and_gen_time() {
    let certificate_der = unhex(TIMESTAMP_CERTIFICATE_HEX);
    let certificate = crate::test_support::parse_certificate_for_test(&certificate_der);
    tsa_certificate_is_usable(&certificate, fixture_time()).expect("fixture profile is valid");

    let before_validity = DateTime::new(
        FIXTURE_YEAR,
        FIXTURE_MONTH,
        FIXTURE_DAY,
        FIXTURE_HOUR,
        FIXTURE_MINUTE,
        BEFORE_VALIDITY_SECOND,
    )
    .expect("valid time");
    assert_eq!(
        tsa_certificate_is_usable(&certificate, before_validity),
        Err(TimestampError::NoUsableTsaCertificate)
    );

    let ca_constraints = tlv(TAG_SEQUENCE, &tlv(TAG_BOOLEAN, &[DER_TRUE]));
    assert!(parse_basic_constraints(&ca_constraints).expect("CA constraints parse"));

    // Replace digitalSignature|contentCommitment with keyCertSign,
    // retaining the same DER width so the surrounding certificate
    // remains parseable.
    let mut ca_usage_der = certificate_der.clone();
    let usage_at = ca_usage_der
        .windows(FIXTURE_KEY_USAGE_TLV.len())
        .position(|window| window == FIXTURE_KEY_USAGE_TLV)
        .expect("fixture Key Usage found");
    ca_usage_der[usage_at.saturating_add(KEY_USAGE_UNUSED_BITS_OFFSET)] = KEY_CERT_SIGN_UNUSED_BITS;
    ca_usage_der[usage_at.saturating_add(KEY_USAGE_BITS_OFFSET)] = KEY_CERT_SIGN_BITS;
    let ca_usage = crate::test_support::parse_certificate_for_test(&ca_usage_der);
    assert_eq!(
        tsa_certificate_is_usable(&ca_usage, fixture_time()),
        Err(TimestampError::NoUsableTsaCertificate)
    );

    // Change id-kp-timeStamping to the adjacent OCSP-signing OID.
    let mut wrong_eku_der = certificate_der;
    let eku_at = wrong_eku_der
        .windows(EKU_TIME_STAMPING_OID_TLV.len())
        .position(|window| window == EKU_TIME_STAMPING_OID_TLV)
        .expect("fixture EKU found");
    wrong_eku_der[eku_at.saturating_add(EKU_LAST_ARC_OFFSET)] = EKU_OCSP_SIGNING_LAST_ARC;
    let wrong_eku = crate::test_support::parse_certificate_for_test(&wrong_eku_der);
    assert_eq!(
        tsa_certificate_is_usable(&wrong_eku, fixture_time()),
        Err(TimestampError::NoUsableTsaCertificate)
    );
}

#[test]
fn tsa_certificate_parser_rejects_unknown_critical_extensions() {
    let private_extension = const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.1");
    let noncritical = certificate_extension(private_extension, false);
    parse_extensions(&noncritical).expect("unknown non-critical extension may be ignored");

    let critical = certificate_extension(private_extension, true);
    assert_eq!(
        parse_extensions(&critical).err(),
        Some(TimestampError::Malformed(
            "unsupported critical TSA certificate extension"
        ))
    );
}

#[test]
fn tst_info_accepts_sectigo_explicit_false_without_weakening_certificates() {
    let private_extension = const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.32473.2");
    let oid_tag = u8::try_from(<BerOid as crate::ber::BerTag>::TAG)
        .expect("universal OID tag fits in one octet");
    let mut body = tlv(oid_tag, private_extension.as_bytes());
    body.extend_from_slice(&tlv(TAG_BOOLEAN, &[BER_FALSE]));
    body.extend_from_slice(&tlv(TAG_OCTET_STRING, &tlv(TAG_SEQUENCE, &[])));
    let extension = tlv(TAG_SEQUENCE, &body);

    parse_timestamp_extensions(&extension)
        .expect("deployed TSTInfo explicit FALSE is semantically non-critical");
    assert_eq!(
        parse_extensions(&extension).err(),
        Some(TimestampError::Malformed(
            "extension critical flag is not canonical DER TRUE"
        )),
        "certificate extension parsing remains strict DER"
    );
}

#[test]
fn a_request_carries_the_digest_and_asks_for_the_certificate() {
    let digest = DigestAlgorithm::Sha256.digest(b"a signature value");
    let der = request(&digest, DigestAlgorithm::Sha256, Some(SAMPLE_NONCE), true);
    assert_eq!(
        der.first(),
        Some(&TAG_SEQUENCE),
        "a TimeStampReq is a SEQUENCE"
    );
    // The digest travels verbatim inside the message imprint.
    assert!(
        der.windows(digest.len()).any(|window| window == digest),
        "the digest must be in the request"
    );
    // certReq TRUE is DER 01 01 FF.
    assert!(
        der.windows(DER_CERT_REQ_TRUE.len())
            .any(|window| window == DER_CERT_REQ_TRUE),
        "certReq must be asserted"
    );
    // Omitting it entirely is also legal; DEFAULT FALSE is not written.
    let without = request(&digest, DigestAlgorithm::Sha256, None, false);
    assert!(
        !without
            .windows(DER_CERT_REQ_TRUE.len())
            .any(|window| window == DER_CERT_REQ_TRUE)
    );
}

/// A nonce is random, so half the time its top bit is set. Written
/// raw, DER would read that as a negative integer.
#[test]
fn a_high_nonce_stays_positive() {
    let der = request(
        ZERO_SHA256_DIGEST,
        DigestAlgorithm::Sha256,
        Some(HIGH_BIT_NONCE),
        false,
    );
    assert!(
        der.windows(EXPECTED_POSITIVE_NONCE_TLV.len())
            .any(|window| window == EXPECTED_POSITIVE_NONCE_TLV),
        "a leading zero keeps the nonce non-negative"
    );
}

#[test]
fn a_rejection_is_not_mistaken_for_a_token() {
    // TimeStampResp { PKIStatusInfo { status 2 } }, no token.
    assert_eq!(
        token(REJECTED_RESPONSE_DER, &[], DigestAlgorithm::Sha256, None),
        Err(TimestampError::Rejected {
            status: PKI_STATUS_REJECTION
        })
    );

    // Granted, but nothing followed.
    assert_eq!(
        token(GRANTED_NO_TOKEN_DER, &[], DigestAlgorithm::Sha256, None),
        Err(TimestampError::NoToken)
    );

    assert!(matches!(
        token(
            MALFORMED_INTEGER_RESPONSE,
            &[],
            DigestAlgorithm::Sha256,
            None
        ),
        Err(TimestampError::Malformed(_))
    ));
}

#[test]
fn a_granted_response_must_carry_a_real_token() {
    // Granted, followed by a stand-in token TLV.
    let mut response = GRANTED_HEADER_WITH_STAND_IN_LEN.to_vec();
    response.extend_from_slice(STAND_IN_TOKEN_TLV);
    assert!(matches!(
        token(&response, STAND_IN_IMPRINT, DigestAlgorithm::Sha256, None),
        Err(TimestampError::Malformed(_))
    ));
}

#[test]
fn tst_info_is_parsed_for_imprint_algorithm_and_nonce() {
    let digest = DigestAlgorithm::Sha256.digest(b"signature value");
    let der = tst_info(&digest, DigestAlgorithm::Sha256, Some(PARSED_NONCE_BYTES));
    let parsed = parse_tst_info(&der).expect("TSTInfo parses");
    assert_eq!(parsed.imprint_algorithm_oid, known::SHA256.as_bytes());
    assert_eq!(parsed.message_imprint, digest);
    let expected_nonce = positive_integer(PARSED_NONCE_BYTES);
    assert_eq!(parsed.nonce, Some(expected_nonce.as_slice()));
}

#[test]
fn tst_info_tsa_directory_name_is_exactly_bound_to_signer_subject() {
    let certificate_der = unhex(TIMESTAMP_CERTIFICATE_HEX);
    let certificate = crate::test_support::parse_certificate_for_test(&certificate_der);
    let digest = DigestAlgorithm::Sha256.digest(b"signature value");
    let matching_name = tlv(TAG_GENERAL_NAME_DIR_NAME, &certificate.subject.to_der());
    let der = tst_info_with_tsa(&digest, DigestAlgorithm::Sha256, None, Some(&matching_name));
    let parsed = parse_tst_info(&der).expect("TSTInfo parses");
    assert!(
        tsa_name_matches_certificate(parsed.tsa.expect("tsa name"), certificate)
            .expect("certificate extensions parse")
    );

    let different_name = tlv(TAG_GENERAL_NAME_DIR_NAME, &tlv(TAG_SEQUENCE, &[]));
    let der = tst_info_with_tsa(
        &digest,
        DigestAlgorithm::Sha256,
        None,
        Some(&different_name),
    );
    let parsed = parse_tst_info(&der).expect("different valid Name parses");
    let certificate = crate::test_support::parse_certificate_for_test(&certificate_der);
    assert!(
        !tsa_name_matches_certificate(parsed.tsa.expect("tsa name"), certificate)
            .expect("certificate extensions parse")
    );
}

#[test]
fn unsupported_tst_info_tsa_general_name_fails_closed() {
    let digest = DigestAlgorithm::Sha256.digest(b"signature value");
    let uri_name = tlv(TAG_GENERAL_NAME_URI, b"https://tsa.invalid/");
    let der = tst_info_with_tsa(&digest, DigestAlgorithm::Sha256, None, Some(&uri_name));
    assert!(matches!(
        parse_tst_info(&der),
        Err(TimestampError::Malformed(
            "unsupported TSTInfo tsa GeneralName"
        ))
    ));
}
