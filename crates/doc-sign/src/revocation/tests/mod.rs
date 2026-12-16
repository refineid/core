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
        vec![FIXTURE_KEY_HASH_OCTET; crate::digest::SHA1_LEN],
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
// time tags are X.690 universal primitives (UTCTime 0x17,
// GeneralizedTime 0x18) now decoded by x509-cert, so they are
// named directly here.
const TAG_OID: u8 = single_byte_tag(Oid::TAG);

const TAG_UTF8STRING: u8 = single_byte_tag(Utf8String::TAG);

const TAG_UTCTIME: u8 = 0x17;

const TAG_GENERALIZEDTIME: u8 = 0x18;

const TAG_SEQUENCE: u8 = single_byte_tag(Sequence::TAG);

const TAG_SET: u8 = single_byte_tag(Set::TAG);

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
const OID_AT_COMMON_NAME: [u8; 3] = [0x55, 0x04, 0x03];

const DER_SHORT_FORM_CEILING: u8 = 0x80;

fn push_len(out: &mut Vec<u8>, n: usize) {
    match u8::try_from(n) {
        Ok(short) if short < DER_SHORT_FORM_CEILING => out.push(short),
        Ok(short) => {
            out.push(0x81);
            out.push(short);
        }
        Err(_) => {
            let long = u16::try_from(n).expect("test TLV lengths fit in u16");
            let [high_byte, low_byte] = long.to_be_bytes();
            out.push(0x82);
            out.push(high_byte);
            out.push(low_byte);
        }
    }
}

fn wrap(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(value.len() + 4);
    v.push(tag);
    push_len(&mut v, value.len());
    v.extend_from_slice(value);
    v
}

fn utc_time(yymmddhhmmss: &str) -> Vec<u8> {
    let mut v = vec![TAG_UTCTIME, 13];
    v.extend_from_slice(yymmddhhmmss.as_bytes());
    v.push(b'Z');
    v
}

fn gen_time(yyyymmddhhmmss: &str) -> Vec<u8> {
    let mut v = vec![TAG_GENERALIZEDTIME, 15];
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
    let oid_tlv = wrap(TAG_OID, &OID_AT_COMMON_NAME);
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
    let sig_alg: Vec<u8> = vec![
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
    ];
    let spki = wrap(0x30, &{
        let mut b = sig_alg.clone();
        b.extend_from_slice(&[0x03, 0x05, 0x00, 0xAA, 0xBB, 0xCC, 0xDD]);
        b
    });
    let validity = {
        let mut body = Vec::new();
        body.extend_from_slice(&utc_time("260101000000"));
        body.extend_from_slice(&utc_time("310101000000"));
        wrap(0x30, &body)
    };
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]);
    tbs_body.extend_from_slice(&wrap(0x02, serial));
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(issuer);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&subject_name());
    tbs_body.extend_from_slice(&spki);
    let tbs = wrap(0x30, &tbs_body);
    let signature: Vec<u8> = vec![0x03, 0x05, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
    let mut outer_body = Vec::new();
    outer_body.extend_from_slice(&tbs);
    outer_body.extend_from_slice(&sig_alg);
    outer_body.extend_from_slice(&signature);
    wrap(0x30, &outer_body)
}

fn build_crl(revoked_serial: Option<&[u8]>, issuer: &[u8], next_update: Option<&str>) -> Vec<u8> {
    let version = vec![0x02, 0x01, 0x01];
    let sig_alg: Vec<u8> = vec![
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
    ];
    let this_update = utc_time("260520120000");

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(issuer);
    tbs_body.extend_from_slice(&this_update);
    if let Some(nu) = next_update {
        tbs_body.extend_from_slice(&utc_time(nu));
    }
    if let Some(serial) = revoked_serial {
        let mut entry_body = Vec::new();
        entry_body.extend_from_slice(&wrap(0x02, serial));
        entry_body.extend_from_slice(&utc_time("260301000000"));
        let entry = wrap(0x30, &entry_body);
        let revoked_seq = wrap(0x30, &entry);
        tbs_body.extend_from_slice(&revoked_seq);
    }
    let tbs = wrap(0x30, &tbs_body);
    let signature: Vec<u8> = vec![0x03, 0x05, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
    let mut outer_body = Vec::new();
    outer_body.extend_from_slice(&tbs);
    outer_body.extend_from_slice(&sig_alg);
    outer_body.extend_from_slice(&signature);
    wrap(0x30, &outer_body)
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
        let mut b = vec![0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A];
        b.extend_from_slice(&[0x05, 0x00]);
        wrap(0x30, &b)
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
        let serial_int = wrap(0x02, serial);
        let mut body = Vec::new();
        body.extend_from_slice(&alg);
        body.extend_from_slice(&name_hash);
        body.extend_from_slice(&key_hash);
        body.extend_from_slice(&serial_int);
        wrap(0x30, &body)
    };
    let mut cert_status = vec![status_tag];
    push_len(&mut cert_status, status_value.len());
    cert_status.extend_from_slice(status_value);
    let this_update = gen_time("20260520120000");
    let mut sr_body = Vec::new();
    sr_body.extend_from_slice(&cert_id);
    sr_body.extend_from_slice(&cert_status);
    sr_body.extend_from_slice(&this_update);
    if let Some(nu) = next_update {
        let nu_time = gen_time(nu);
        let wrapped = wrap(0xA0, &nu_time);
        sr_body.extend_from_slice(&wrapped);
    }
    let single = wrap(0x30, &sr_body);

    let responder_id_by_key = {
        let key = [0xCC; 20];
        let key_octet = wrap(0x04, &key);
        wrap(0xA2, &key_octet)
    };
    let produced_at = gen_time("20260520120000");
    let responses_seq = wrap(0x30, &single);
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&responder_id_by_key);
    tbs_body.extend_from_slice(&produced_at);
    tbs_body.extend_from_slice(&responses_seq);
    let tbs_response_data = wrap(0x30, &tbs_body);

    let sig_alg: Vec<u8> = vec![
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
    ];
    let signature: Vec<u8> = vec![0x03, 0x05, 0x00, 0xDE, 0xAD, 0xBE, 0xEF];
    let mut basic_body = Vec::new();
    basic_body.extend_from_slice(&tbs_response_data);
    basic_body.extend_from_slice(&sig_alg);
    basic_body.extend_from_slice(&signature);
    let basic = wrap(0x30, &basic_body);

    let response_type: Vec<u8> = vec![
        0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
    ];
    let response_octet = wrap(0x04, &basic);
    let mut rb_body = Vec::new();
    rb_body.extend_from_slice(&response_type);
    rb_body.extend_from_slice(&response_octet);
    let rb_seq = wrap(0x30, &rb_body);
    let rb_explicit = wrap(0xA0, &rb_seq);

    let status_enum = vec![0x0A, 0x01, top_status];
    let mut body = Vec::new();
    body.extend_from_slice(&status_enum);
    body.extend_from_slice(&rb_explicit);
    wrap(0x30, &body)
}

fn now() -> DateTime {
    DateTime::new(2026, 5, 23, 0, 0, 0).expect("valid test instant")
}

/// A certificate and a CRL from its issuer that does not list it:
/// `(certificate DER, CRL DER)`.
fn unlisted_cert_and_crl() -> (Vec<u8>, Vec<u8>) {
    (
        build_cert(&[0x01], &issuer_name()),
        build_crl(None, &issuer_name(), Some("260620120000")),
    )
}

/// A certificate and an OCSP response answering `good` for it:
/// `(certificate DER, response DER)`.
fn good_cert_and_response() -> (Vec<u8>, Vec<u8>) {
    (
        build_cert(&[0x01, 0x23], &issuer_name()),
        build_ocsp_response(&[0x01, 0x23], 0x80, &[], Some("20260622120000"), 0),
    )
}

/// One day before the fixtures' `thisUpdate` of 2026-05-20 12:00.
fn before_this_update() -> DateTime {
    DateTime::new(2026, 5, 19, 12, 0, 0).expect("valid test instant")
}

// A date after the fixtures' 2026-06-22 nextUpdate windows.
fn after_window() -> DateTime {
    DateTime::new(2026, 7, 1, 0, 0, 0).expect("valid test instant")
}
