// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Oid, OidError, OwnedOid, known};

/// Content-byte length of a three-arc DN attribute OID.
const DN_OID_BODY_LEN: usize = 3;
/// DER content bytes of `2.5.4.3` (id-at-commonName).
const COMMON_NAME_BODY: [u8; DN_OID_BODY_LEN] = [0x55, 0x04, 0x03];
/// `COMMON_NAME_BODY` with the final byte's continuation bit set:
/// an unterminated arc, malformed per X.690 section 8.19.
const UNTERMINATED_BODY: [u8; DN_OID_BODY_LEN] = [0x55, 0x04, 0x83];
/// Length of the non-minimal and valid multi-byte subidentifier fixtures.
const MULTI_ARC_LEN: usize = 3;
/// Leading zero continuation octet starting the second subidentifier
/// (malformed per X.690 section 8.19.2).
const NON_MINIMAL_ARC_BODY: [u8; MULTI_ARC_LEN] = [0x2A, 0x80, 0x03];
/// Valid interior zero-payload continuation octet in the middle of a
/// subidentifier (X.690 section 8.19.2).
const VALID_INTERIOR_ZERO_BODY: [u8; MULTI_ARC_LEN + 1] = [0x2A, 0x81, 0x80, 0x01];
/// Length of a single non-minimal two-byte subidentifier fixture.
const TWO_BYTE_ARC_LEN: usize = 2;
/// Non-minimal first subidentifier (X.690 section 8.19.2).
const NON_MINIMAL_FIRST_ARC_BODY: [u8; TWO_BYTE_ARC_LEN] = [0x80, 0x01];
/// Valid zero subidentifier followed by a non-minimal subidentifier (X.690 section 8.19.2).
const NON_MINIMAL_AFTER_ZERO_BODY: [u8; MULTI_ARC_LEN + 1] = [0x2A, 0x00, 0x80, 0x03];
/// Length of a multi-byte subidentifier followed by a non-minimal subidentifier.
const MULTI_THEN_NON_MINIMAL_LEN: usize = 5;
/// Valid multi-byte subidentifier followed by a non-minimal subidentifier (X.690 section 8.19.2).
const NON_MINIMAL_AFTER_MULTI_BODY: [u8; MULTI_THEN_NON_MINIMAL_LEN] =
    [0x2A, 0x81, 0x01, 0x80, 0x02];

#[test]
fn rejects_empty() {
    assert_eq!(Oid::new(&[]), Err(OidError::Empty));
}

#[test]
fn rejects_unterminated_arc() {
    assert_eq!(Oid::new(&UNTERMINATED_BODY), Err(OidError::UnterminatedArc));
}

#[test]
fn accepts_three_arc_dn_oid() {
    let oid = Oid::new(&COMMON_NAME_BODY).expect("commonName DER encoding parses");
    assert_eq!(oid.as_bytes(), &COMMON_NAME_BODY);
}

#[test]
fn partialeq_against_byte_slice() {
    let oid = Oid::new(&COMMON_NAME_BODY).expect("commonName DER encoding parses");
    let bytes: &[u8] = &COMMON_NAME_BODY;
    assert_eq!(oid, bytes);
    assert_eq!(bytes, oid);
}

#[test]
fn display_dn_common_name() {
    assert_eq!(format!("{}", known::COMMON_NAME), "2.5.4.3");
}

#[test]
fn display_dn_country_name() {
    assert_eq!(format!("{}", known::COUNTRY_NAME), "2.5.4.6");
}

#[test]
fn display_dn_organization_name() {
    assert_eq!(format!("{}", known::ORGANIZATION_NAME), "2.5.4.10");
}

#[test]
fn display_dn_given_name() {
    // A single-byte arc value past forty renders directly in
    // the dotted form.
    assert_eq!(format!("{}", known::GIVEN_NAME), "2.5.4.42");
}

#[test]
fn display_rsa_signature() {
    assert_eq!(
        format!("{}", known::SHA512_WITH_RSA),
        "1.2.840.113549.1.1.13"
    );
}

#[test]
fn display_rsa_encryption() {
    assert_eq!(format!("{}", known::RSA_ENCRYPTION), "1.2.840.113549.1.1.1");
}

#[test]
fn display_ecdsa_signature() {
    assert_eq!(
        format!("{}", known::ECDSA_WITH_SHA384),
        "1.2.840.10045.4.3.3"
    );
}

#[test]
fn display_ec_public_key() {
    assert_eq!(format!("{}", known::EC_PUBLIC_KEY), "1.2.840.10045.2.1");
}

#[test]
fn display_secp256r1() {
    assert_eq!(format!("{}", known::SECP256R1), "1.2.840.10045.3.1.7");
}

#[test]
fn display_secp384r1() {
    assert_eq!(format!("{}", known::SECP384R1), "1.3.132.0.34");
}

#[test]
fn display_key_usage() {
    assert_eq!(format!("{}", known::KEY_USAGE), "2.5.29.15");
}

#[test]
fn display_basic_constraints() {
    assert_eq!(format!("{}", known::BASIC_CONSTRAINTS), "2.5.29.19");
}

#[test]
fn display_authority_key_identifier() {
    assert_eq!(format!("{}", known::AUTHORITY_KEY_IDENTIFIER), "2.5.29.35");
}

#[test]
fn display_aia() {
    assert_eq!(
        format!("{}", known::AUTHORITY_INFO_ACCESS),
        "1.3.6.1.5.5.7.1.1"
    );
}

#[test]
fn display_ad_ocsp() {
    assert_eq!(format!("{}", known::AD_OCSP), "1.3.6.1.5.5.7.48.1");
}

#[test]
fn display_archive_time_stamps() {
    assert_eq!(
        format!("{}", known::ARCHIVE_TIME_STAMP_V2),
        "1.2.840.113549.1.9.16.2.48"
    );
    assert_eq!(
        format!("{}", known::ARCHIVE_TIME_STAMP_V3),
        "0.4.0.1733.2.4"
    );
}

#[test]
fn display_extended_key_usages() {
    assert_eq!(format!("{}", known::ANY_EXTENDED_KEY_USAGE), "2.5.29.37.0");
    assert_eq!(
        format!("{}", known::KP_DOCUMENT_SIGNING),
        "1.3.6.1.4.1.311.10.3.12"
    );
    assert_eq!(
        format!("{}", known::KP_ADOBE_AUTHENTIC_DOCUMENTS),
        "1.2.840.113583.1.1.5"
    );
}

#[test]
fn const_new_byte_equality() {
    // Bytes match between const_new and runtime new of the
    // same OID -- the const constructor doesn't mangle.
    let runtime = Oid::new(&COMMON_NAME_BODY).expect("commonName DER encoding parses");
    assert_eq!(known::COMMON_NAME.as_bytes(), runtime.as_bytes());
}

#[test]
fn owned_oid_validates_and_matches_borrowed_oid() {
    assert_eq!(OwnedOid::new(&[]), Err(OidError::Empty));
    assert_eq!(
        OwnedOid::new(&UNTERMINATED_BODY),
        Err(OidError::UnterminatedArc)
    );
    assert_eq!(
        Oid::new(&NON_MINIMAL_ARC_BODY),
        Err(OidError::NonMinimalArc)
    );
    assert_eq!(
        OwnedOid::new(&NON_MINIMAL_ARC_BODY),
        Err(OidError::NonMinimalArc)
    );
    for invalid in [
        NON_MINIMAL_FIRST_ARC_BODY.as_slice(),
        NON_MINIMAL_AFTER_ZERO_BODY.as_slice(),
        NON_MINIMAL_AFTER_MULTI_BODY.as_slice(),
    ] {
        assert_eq!(Oid::new(invalid), Err(OidError::NonMinimalArc));
        assert_eq!(OwnedOid::new(invalid), Err(OidError::NonMinimalArc));
    }
    assert!(OwnedOid::new(&VALID_INTERIOR_ZERO_BODY).is_ok());
    let owned = OwnedOid::new(&COMMON_NAME_BODY).expect("commonName DER encoding parses");
    assert_eq!(owned.as_bytes(), &COMMON_NAME_BODY);
    assert_eq!(owned.as_oid(), known::COMMON_NAME);
    assert_eq!(owned, known::COMMON_NAME);
    assert_eq!(known::COMMON_NAME, owned);
    let bytes: &[u8] = &COMMON_NAME_BODY;
    assert_eq!(owned, bytes);
    assert_eq!(bytes, owned);
    assert_eq!(format!("{owned}"), "2.5.4.3");
}
