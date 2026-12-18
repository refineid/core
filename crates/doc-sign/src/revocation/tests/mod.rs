// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::{
    RevocationCache, RevocationEvidence, RevocationSource, RevocationStatus, check_against_crl,
    check_against_ocsp_response,
};

pub(super) use crate::ber::{BerTag as _, Oid, Sequence, Set, Utf8String};

pub(super) use crate::crl::{Crl, VerifiedCrl};

pub(super) use crate::ocsp::{OcspResponse, OcspResponseStatus, VerifiedOcspResponse};

pub(super) use crate::x509::{Certificate, DateTime};

mod part_1;

/// Wrap a parsed synthetic OCSP response as
/// [`VerifiedOcspResponse`] WITHOUT a real signature check --
/// these tests exercise the status-translation logic in
/// isolation (the signature path has its own tests). Panics if
/// the response carries no basic body.
fn verified_for_test(resp: OcspResponse<'_>) -> VerifiedOcspResponse<'_> {
    let basic = resp.basic.expect("basic OCSP body");
    VerifiedOcspResponse::from_unverified_basic_for_test(
        basic,
        &issuer_name(),
        [FIXTURE_KEY_HASH_OCTET; crate::digest::SHA1_LEN],
        [FIXTURE_KEY_HASH_OCTET; crate::digest::SHA256_LEN],
    )
}

/// Every octet of the fixture `CertID.issuerKeyHash`.
const FIXTURE_KEY_HASH_OCTET: u8 = 0xBB;

/// Universal OCTET STRING, the tag of both `CertID` hashes.
const TAG_OCTET_STRING: u8 = 0x04;

// BER universal-class tag bytes the fixture builders below
// splat into Vec<u8>.  The structural tags are derived from the
// `BerTag` marker impls in `ber.rs` so the fixture wire-shape
// stays in lockstep with the parser the tests exercise; the two
// time tags are X.690 universal primitives (UTCTime and
// GeneralizedTime) now decoded by x509-cert, so they are
// named directly here.
const TAG_INTEGER: u8 = 0x02;
const TAG_ENUMERATED: u8 = 0x0A;
const TAG_OID: u8 = single_byte_tag(Oid::TAG);
const TAG_UTF8STRING: u8 = single_byte_tag(Utf8String::TAG);
const TAG_UTCTIME: u8 = 0x17;
const TAG_GENERALIZEDTIME: u8 = 0x18;
const TAG_SEQUENCE: u8 = single_byte_tag(Sequence::TAG);
const TAG_SET: u8 = single_byte_tag(Set::TAG);
const TAG_CONTEXT_0_EXPLICIT: u8 = 0xA0;
const TAG_CONTEXT_2_EXPLICIT: u8 = 0xA2;

/// Convert a `BerTag::TAG` (`u16`) to its single-byte wire form.
/// Panics at compile time (when used in a const initialiser) if
/// the tag does not fit in one byte.
const fn single_byte_tag(tag: u16) -> u8 {
    let [high_byte, low_byte] = tag.to_be_bytes();
    assert!(high_byte == 0, "BER tag does not fit in a single byte");
    low_byte
}

// OID value bytes for `id-at-commonName` (2.5.4.3) per
// RFC 5280 §A.1.  Bare value -- no tag, no length prefix.
const OID_AT_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

const DER_SHORT_FORM_CEILING: u8 = 0x80;
const DER_LONG_FORM_ONE_BYTE: u8 = 0x81;
const DER_LONG_FORM_TWO_BYTES: u8 = 0x82;
const TLV_HEADER_CAPACITY_SLACK: usize = 4;
const UTC_TIME_LEN: u8 = 13;
const GEN_TIME_LEN: u8 = 15;

const SHA256_WITH_RSA_ALG_ID: &[u8] = &[
    0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
];
const SYNTHETIC_SPKI_BIT_STRING: &[u8] = &[0x03, 0x05, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];
const X509_V3_VERSION_TLV: &[u8] = &[0xA0, 0x03, 0x02, 0x01, 0x02];
const SYNTHETIC_SIGNATURE_BIT_STRING: &[u8] = &[0x03, 0x05, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
const CRL_V2_VERSION_TLV: &[u8] = &[0x02, 0x01, 0x01];
const SHA1_OID_TLV: &[u8] = &[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A];
const DER_NULL_TLV: &[u8] = &[0x05, 0x00];
const RESPONDER_KEY_HASH: &[u8] = &[0xCC; 20];
const OID_PKIX_OCSP_BASIC_TLV: &[u8] = &[
    0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
];

const SERIAL_ONE: &[u8] = &[0x01];
const SERIAL_0123: &[u8] = &[0x01, 0x23];
const OCSP_STATUS_GOOD_TAG: u8 = 0x80;

const TEST_YEAR: u16 = 2026;
const TEST_MAY: u8 = 5;
const TEST_JULY: u8 = 7;
const NOW_DAY: u8 = 23;
const BEFORE_THIS_UPDATE_DAY: u8 = 19;
const NOON_HOUR: u8 = 12;

/// Certificate validity start (`notBefore`, UTCTime: 2026-01-01 00:00:00Z).
const CERT_NOT_BEFORE_UTC: &str = "260101000000";
/// Certificate validity end (`notAfter`, UTCTime: 2031-01-01 00:00:00Z).
const CERT_NOT_AFTER_UTC: &str = "310101000000";
/// Fixture CRL `thisUpdate` (UTCTime: 2026-05-20 12:00:00Z).
const CRL_THIS_UPDATE_UTC: &str = "260520120000";
/// Fixture CRL entry `revocationDate` (UTCTime: 2026-03-01 00:00:00Z).
const CRL_REVOCATION_DATE_UTC: &str = "260301000000";
/// Fixture CRL `nextUpdate` inside the validity window (UTCTime: 2026-06-20 12:00:00Z).
const CRL_FRESH_NEXT_UPDATE_UTC: &str = "260620120000";
/// Fixture OCSP `thisUpdate` and `producedAt` (GeneralizedTime: 2026-05-20 12:00:00Z).
const OCSP_THIS_UPDATE_GEN: &str = "20260520120000";
/// Fixture OCSP `nextUpdate` inside the validity window (GeneralizedTime: 2026-06-22 12:00:00Z).
const OCSP_FRESH_NEXT_UPDATE_GEN: &str = "20260622120000";

fn push_len(out: &mut Vec<u8>, n: usize) {
    match u8::try_from(n) {
        Ok(short) if short < DER_SHORT_FORM_CEILING => out.push(short),
        Ok(short) => {
            out.push(DER_LONG_FORM_ONE_BYTE);
            out.push(short);
        }
        Err(_) => {
            let long = u16::try_from(n).expect("test TLV lengths fit in u16");
            let [high_byte, low_byte] = long.to_be_bytes();
            out.push(DER_LONG_FORM_TWO_BYTES);
            out.push(high_byte);
            out.push(low_byte);
        }
    }
}

fn wrap(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(value.len() + TLV_HEADER_CAPACITY_SLACK);
    v.push(tag);
    push_len(&mut v, value.len());
    v.extend_from_slice(value);
    v
}

fn utc_time(yymmddhhmmss: &str) -> Vec<u8> {
    let mut v = vec![TAG_UTCTIME, UTC_TIME_LEN];
    v.extend_from_slice(yymmddhhmmss.as_bytes());
    v.push(b'Z');
    v
}

fn gen_time(yyyymmddhhmmss: &str) -> Vec<u8> {
    let mut v = vec![TAG_GENERALIZEDTIME, GEN_TIME_LEN];
    v.extend_from_slice(yyyymmddhhmmss.as_bytes());
    v.push(b'Z');
    v
}

/// Build an `AttributeTypeAndValue` for
/// `id-at-commonName = <utf8>` per RFC 5280 §A.1, then wrap it
/// in a one-entry RDN SET inside the outer Name SEQUENCE.  The
/// `cn_utf8` parameter is the UTF-8 bytes of the common name
/// (e.g. `b"Issuer"`).
fn cn_rdn_sequence(cn_utf8: &[u8]) -> Vec<u8> {
    let cn_value_tlv = wrap(TAG_UTF8STRING, cn_utf8);
    let oid_tlv = wrap(TAG_OID, OID_AT_COMMON_NAME);
    let mut atv_body = oid_tlv;
    atv_body.extend_from_slice(&cn_value_tlv);
    let atv = wrap(TAG_SEQUENCE, &atv_body);
    let rdn = wrap(TAG_SET, &atv);
    wrap(TAG_SEQUENCE, &rdn)
}

/// `CN=Issuer`.
fn issuer_name() -> Vec<u8> {
    cn_rdn_sequence(b"Issuer")
}

/// `CN=Different`.
fn different_issuer() -> Vec<u8> {
    cn_rdn_sequence(b"Different")
}

fn subject_name() -> Vec<u8> {
    cn_rdn_sequence(b"Alice")
}

fn build_cert(serial: &[u8], issuer: &[u8]) -> Vec<u8> {
    let spki = wrap(TAG_SEQUENCE, &{
        let mut b = SHA256_WITH_RSA_ALG_ID.to_vec();
        b.extend_from_slice(SYNTHETIC_SPKI_BIT_STRING);
        b
    });
    let validity = {
        let mut body = Vec::new();
        body.extend_from_slice(&utc_time(CERT_NOT_BEFORE_UTC));
        body.extend_from_slice(&utc_time(CERT_NOT_AFTER_UTC));
        wrap(TAG_SEQUENCE, &body)
    };
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(X509_V3_VERSION_TLV);
    tbs_body.extend_from_slice(&wrap(TAG_INTEGER, serial));
    tbs_body.extend_from_slice(SHA256_WITH_RSA_ALG_ID);
    tbs_body.extend_from_slice(issuer);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&subject_name());
    tbs_body.extend_from_slice(&spki);
    let tbs = wrap(TAG_SEQUENCE, &tbs_body);
    let mut outer_body = Vec::new();
    outer_body.extend_from_slice(&tbs);
    outer_body.extend_from_slice(SHA256_WITH_RSA_ALG_ID);
    outer_body.extend_from_slice(SYNTHETIC_SIGNATURE_BIT_STRING);
    wrap(TAG_SEQUENCE, &outer_body)
}

fn build_crl(revoked_serial: Option<&[u8]>, issuer: &[u8], next_update: Option<&str>) -> Vec<u8> {
    let this_update = utc_time(CRL_THIS_UPDATE_UTC);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(CRL_V2_VERSION_TLV);
    tbs_body.extend_from_slice(SHA256_WITH_RSA_ALG_ID);
    tbs_body.extend_from_slice(issuer);
    tbs_body.extend_from_slice(&this_update);
    if let Some(nu) = next_update {
        tbs_body.extend_from_slice(&utc_time(nu));
    }
    if let Some(serial) = revoked_serial {
        let mut entry_body = Vec::new();
        entry_body.extend_from_slice(&wrap(TAG_INTEGER, serial));
        entry_body.extend_from_slice(&utc_time(CRL_REVOCATION_DATE_UTC));
        let entry = wrap(TAG_SEQUENCE, &entry_body);
        let revoked_seq = wrap(TAG_SEQUENCE, &entry);
        tbs_body.extend_from_slice(&revoked_seq);
    }
    let tbs = wrap(TAG_SEQUENCE, &tbs_body);
    let mut outer_body = Vec::new();
    outer_body.extend_from_slice(&tbs);
    outer_body.extend_from_slice(SHA256_WITH_RSA_ALG_ID);
    outer_body.extend_from_slice(SYNTHETIC_SIGNATURE_BIT_STRING);
    wrap(TAG_SEQUENCE, &outer_body)
}

fn build_ocsp_response(
    serial: &[u8],
    status_tag: u8,
    status_value: &[u8],
    next_update: Option<&str>,
    top_status: u8,
) -> Vec<u8> {
    // Build a SingleResponse and wrap up through the basic-OCSP
    // hierarchy. Reuses the synthetic builder logic from
    // ocsp::tests by re-implementing it locally.
    let alg = {
        let mut b = SHA1_OID_TLV.to_vec();
        b.extend_from_slice(DER_NULL_TLV);
        wrap(TAG_SEQUENCE, &b)
    };
    let cert_id = {
        let name_hash = wrap(
            TAG_OCTET_STRING,
            &crate::digest::Sha1::of(&issuer_name()).into_bytes(),
        );
        let key_hash = wrap(
            TAG_OCTET_STRING,
            &[FIXTURE_KEY_HASH_OCTET; crate::digest::SHA1_LEN],
        );
        let serial_int = wrap(TAG_INTEGER, serial);
        let mut body = Vec::new();
        body.extend_from_slice(&alg);
        body.extend_from_slice(&name_hash);
        body.extend_from_slice(&key_hash);
        body.extend_from_slice(&serial_int);
        wrap(TAG_SEQUENCE, &body)
    };
    let mut cert_status = vec![status_tag];
    push_len(&mut cert_status, status_value.len());
    cert_status.extend_from_slice(status_value);
    let this_update = gen_time(OCSP_THIS_UPDATE_GEN);
    let mut sr_body = Vec::new();
    sr_body.extend_from_slice(&cert_id);
    sr_body.extend_from_slice(&cert_status);
    sr_body.extend_from_slice(&this_update);
    if let Some(nu) = next_update {
        let nu_time = gen_time(nu);
        let wrapped = wrap(TAG_CONTEXT_0_EXPLICIT, &nu_time);
        sr_body.extend_from_slice(&wrapped);
    }
    let single = wrap(TAG_SEQUENCE, &sr_body);

    let responder_id_by_key = {
        let key_octet = wrap(TAG_OCTET_STRING, RESPONDER_KEY_HASH);
        wrap(TAG_CONTEXT_2_EXPLICIT, &key_octet)
    };
    let produced_at = gen_time(OCSP_THIS_UPDATE_GEN);
    let responses_seq = wrap(TAG_SEQUENCE, &single);
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&responder_id_by_key);
    tbs_body.extend_from_slice(&produced_at);
    tbs_body.extend_from_slice(&responses_seq);
    let tbs_response_data = wrap(TAG_SEQUENCE, &tbs_body);

    let mut basic_body = Vec::new();
    basic_body.extend_from_slice(&tbs_response_data);
    basic_body.extend_from_slice(SHA256_WITH_RSA_ALG_ID);
    basic_body.extend_from_slice(SYNTHETIC_SIGNATURE_BIT_STRING);
    let basic = wrap(TAG_SEQUENCE, &basic_body);

    let response_octet = wrap(TAG_OCTET_STRING, &basic);
    let mut rb_body = Vec::new();
    rb_body.extend_from_slice(OID_PKIX_OCSP_BASIC_TLV);
    rb_body.extend_from_slice(&response_octet);
    let rb_seq = wrap(TAG_SEQUENCE, &rb_body);
    let rb_explicit = wrap(TAG_CONTEXT_0_EXPLICIT, &rb_seq);

    let status_enum = [TAG_ENUMERATED, 1, top_status];
    let mut body = Vec::new();
    body.extend_from_slice(&status_enum);
    body.extend_from_slice(&rb_explicit);
    wrap(TAG_SEQUENCE, &body)
}

fn now() -> DateTime {
    DateTime::new(TEST_YEAR, TEST_MAY, NOW_DAY, 0, 0, 0).expect("valid test instant")
}

/// A certificate and a CRL from its issuer that does not list it:
/// `(certificate DER, CRL DER)`.
fn unlisted_cert_and_crl() -> (Vec<u8>, Vec<u8>) {
    (
        build_cert(SERIAL_ONE, &issuer_name()),
        build_crl(None, &issuer_name(), Some(CRL_FRESH_NEXT_UPDATE_UTC)),
    )
}

/// A certificate and an OCSP response answering `good` for it:
/// `(certificate DER, response DER)`.
fn good_cert_and_response() -> (Vec<u8>, Vec<u8>) {
    (
        build_cert(SERIAL_0123, &issuer_name()),
        build_ocsp_response(
            SERIAL_0123,
            OCSP_STATUS_GOOD_TAG,
            &[],
            Some(OCSP_FRESH_NEXT_UPDATE_GEN),
            0,
        ),
    )
}

/// One day before the fixtures' `thisUpdate` of 2026-05-20 12:00.
fn before_this_update() -> DateTime {
    DateTime::new(TEST_YEAR, TEST_MAY, BEFORE_THIS_UPDATE_DAY, NOON_HOUR, 0, 0)
        .expect("valid test instant")
}

// A date after the fixtures' 2026-06-22 nextUpdate windows.
fn after_window() -> DateTime {
    DateTime::new(TEST_YEAR, TEST_JULY, 1, 0, 0, 0).expect("valid test instant")
}
