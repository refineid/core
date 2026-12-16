// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Oid, OidError, known};

/// Content-byte length of a three-arc DN attribute OID.
const DN_OID_BODY_LEN: usize = 3;
/// DER content bytes of `2.5.4.3` (id-at-commonName).
const COMMON_NAME_BODY: [u8; DN_OID_BODY_LEN] = [0x55, 0x04, 0x03];
/// `COMMON_NAME_BODY` with the final byte's continuation bit set:
/// an unterminated arc, malformed per X.690 section 8.19.
const UNTERMINATED_BODY: [u8; DN_OID_BODY_LEN] = [0x55, 0x04, 0x83];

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
