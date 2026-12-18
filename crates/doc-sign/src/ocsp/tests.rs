// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CertStatus, IssuerKeyHash, IssuerNameHash, OID_OCSP_NONCE, OID_SHA1, ObjectIdentifier,
    OcspHelpers, OcspNonce, OcspResponseStatus, TAG_CONTEXT_0, TAG_CONTEXT_0_PRIMITIVE,
    TAG_CONTEXT_1, TAG_CONTEXT_2, TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_NULL, TAG_OCTET_STRING,
    TAG_OID, TAG_SEQUENCE, build_request, build_request_with_nonce,
};

/// `BIT STRING` -- only the fixtures write one.
const TAG_BIT_STRING: u8 = 0x03;
/// `ENUMERATED` -- `responseStatus` and `CRLReason`, likewise.
const TAG_ENUMERATED: u8 = 0x0A;
/// `[2]` primitive -- `certStatus` `unknown`. The parser reaches
/// `Unknown` through its fallback arm rather than by naming this,
/// so only a fixture writes it.
const TAG_CONTEXT_2_PRIMITIVE: u8 = 0x82;
use crate::ber::tlv;
use crate::identity::CertSerial;
use refineid_cms::x509::SIGNATURE_BIT_STRING_UNUSED_BITS;
use spki::der::{DateTime, Reader as _};

const SHA1_HASH_LEN: usize = 20;
const ROUNDTRIP_SERIAL_LEN: usize = 3;
/// Arbitrary distinct issuer hashes -- the values are irrelevant
/// here; only name-vs-key distinctness matters.
const FILL_NAME_HASH: [u8; SHA1_HASH_LEN] = [0xAA; SHA1_HASH_LEN];
const FILL_KEY_HASH: [u8; SHA1_HASH_LEN] = [0xBB; SHA1_HASH_LEN];
/// Serial the round-trip tests follow through the encoding.
const ROUNDTRIP_SERIAL: [u8; ROUNDTRIP_SERIAL_LEN] = [0x12, 0x34, 0x56];
/// `id-pkix-ocsp-basic`, the only responseType this crate reads.
const OID_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";

const FIXTURE_YEAR: u16 = 2026;
const FIXTURE_MONTH: u8 = 5;
const FIXTURE_NEXT_UPDATE_MONTH: u8 = 6;
const FIXTURE_DAY: u8 = 20;
const FIXTURE_HOUR: u8 = 12;
const REVOKED_HOUR: u8 = 8;
const OCSP_REQUEST_CERT_ID_DEPTH: u8 = 4;
const OCSP_STATUS_SUCCESSFUL: u8 = 0x00;
const OCSP_STATUS_TRY_LATER: u8 = 3;
const CRL_REASON_KEY_COMPROMISE: u8 = 0x01;
const SERIAL_ID_REVOKED: u8 = 2;
const SERIAL_ID_UNKNOWN: u8 = 3;
const SERIAL_ID_NEXT_UPDATE: u8 = 4;
const SERIAL_ID_NONCE: u8 = 5;
const SERIAL_ID_RESPONDER_ID: u8 = 6;
const SERIAL_ID_ABSENT: u8 = 9;
const RESPONDER_NONCE_BYTES: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF];
const SHORT_NONCE_BYTES: &[u8] = &[0x01, 0x02];

/// A distinct cert serial for fixtures. The value is arbitrary
/// -- only uniqueness matters; OCSP matching keys on serial
/// equality.
fn fixture_serial(n: u8) -> CertSerial {
    CertSerial::from_bytes(vec![n])
}

/// A `GeneralizedTime` TLV for a civil time, `YYYYMMDDHHMMSSZ`.
fn gtime(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Vec<u8> {
    let text = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
    tlv(TAG_GENERALIZED_TIME, text.as_bytes())
}

/// A `CertID` about `serial`.
fn cert_id_der(serial: &CertSerial) -> Vec<u8> {
    let mut algorithm = tlv(TAG_OID, OID_SHA1.as_bytes());
    algorithm.extend_from_slice(&tlv(TAG_NULL, &[]));
    let mut body = tlv(TAG_SEQUENCE, &algorithm);
    body.extend_from_slice(&tlv(TAG_OCTET_STRING, &FILL_NAME_HASH));
    body.extend_from_slice(&tlv(TAG_OCTET_STRING, &FILL_KEY_HASH));
    body.extend_from_slice(&tlv(TAG_INTEGER, serial.as_bytes()));
    tlv(TAG_SEQUENCE, &body)
}

/// One `SingleResponse`; `status` is the `certStatus` alternative.
fn single_response_der(serial: &CertSerial, status: &[u8]) -> Vec<u8> {
    let mut body = cert_id_der(serial);
    body.extend_from_slice(status);
    body.extend_from_slice(&gtime(
        FIXTURE_YEAR,
        FIXTURE_MONTH,
        FIXTURE_DAY,
        FIXTURE_HOUR,
        0,
        0,
    ));
    tlv(TAG_SEQUENCE, &body)
}

/// A successful `OCSPResponse` around one `ResponseData` body.
///
/// The signature is never checked here -- `parse` reads bytes and
/// `verify` is a separate door -- so it is three filler octets.
fn wrap_response(response_data: Vec<u8>) -> Vec<u8> {
    wrap_response_with_unused_bits(response_data, SIGNATURE_BIT_STRING_UNUSED_BITS)
}

/// [`wrap_response`] with the signature BIT STRING declaring
/// `unused_bits` unused bits.
fn wrap_response_with_unused_bits(response_data: Vec<u8>, unused_bits: u8) -> Vec<u8> {
    let mut basic = tlv(TAG_SEQUENCE, &response_data);
    basic.extend_from_slice(&tlv(TAG_SEQUENCE, &tlv(TAG_OID, OID_SHA1.as_bytes())));
    basic.extend_from_slice(&tlv(TAG_BIT_STRING, &[unused_bits, b's', b'i', b'g']));
    let basic = tlv(TAG_SEQUENCE, &basic);

    let mut response_bytes = tlv(TAG_OID, ObjectIdentifier::new_unwrap(OID_BASIC).as_bytes());
    response_bytes.extend_from_slice(&tlv(TAG_OCTET_STRING, &basic));
    let mut outer = tlv(TAG_ENUMERATED, &[OCSP_STATUS_SUCCESSFUL]);
    outer.extend_from_slice(&tlv(TAG_CONTEXT_0, &tlv(TAG_SEQUENCE, &response_bytes)));
    tlv(TAG_SEQUENCE, &outer)
}

/// `ResponseData` carrying `singles`, plus optional extensions.
fn response_data(singles: &[u8], extensions: Option<Vec<u8>>) -> Vec<u8> {
    // responderID byName [1], empty Name -- never read.
    let mut body = tlv(TAG_CONTEXT_1, &tlv(TAG_SEQUENCE, &[]));
    body.extend_from_slice(&gtime(
        FIXTURE_YEAR,
        FIXTURE_MONTH,
        FIXTURE_DAY,
        FIXTURE_HOUR,
        0,
        0,
    ));
    body.extend_from_slice(&tlv(TAG_SEQUENCE, singles));
    if let Some(extensions) = extensions {
        body.extend_from_slice(&tlv(TAG_CONTEXT_1, &extensions));
    }
    body
}

/// A successful response carrying exactly one `SingleResponse`,
/// built by hand so the parser is checked against an encoder that
/// is not the one under test.
fn build_response(single: &[u8]) -> Vec<u8> {
    wrap_response(response_data(single, None))
}

/// A bare `OCSPResponse` SEQUENCE { responseStatus }.
fn status_only_response(status_byte: u8) -> Vec<u8> {
    tlv(TAG_SEQUENCE, &tlv(TAG_ENUMERATED, &[status_byte]))
}

/// The `CertID` bytes out of a built request.
///
/// `OCSPRequest > tbsRequest > requestList > Request > CertID`,
/// every layer a SEQUENCE taking the first element.
fn cert_id_of(request_der: &[u8]) -> Vec<u8> {
    let mut current = request_der.to_vec();
    for _ in 0_u8..OCSP_REQUEST_CERT_ID_DEPTH {
        let mut reader =
            OcspHelpers::sequence_reader(&current, "test").expect("each layer is a SEQUENCE");
        current = reader.tlv_bytes().expect("a first element").to_vec();
    }
    current
}

#[test]
fn a_built_request_parses_back_to_what_went_in() {
    // Deconstruct what the encoder constructed. The two are
    // separate code, so their agreement is evidence about both.
    let serial = CertSerial::from_bytes(ROUNDTRIP_SERIAL.to_vec());
    let request = build_request(
        IssuerNameHash::new(FILL_NAME_HASH),
        IssuerKeyHash::new(FILL_KEY_HASH),
        &serial,
    );
    let parsed = OcspHelpers::parse_cert_id(&cert_id_of(request.as_der()))
        .expect("the encoder's CertID parses");
    assert_eq!(
        parsed.hashes(),
        &super::CertIdHashes::Sha1 {
            issuer_name_hash: FILL_NAME_HASH,
            issuer_key_hash: FILL_KEY_HASH,
        }
    );
    assert_eq!(parsed.serial().as_bytes(), ROUNDTRIP_SERIAL);
}

#[test]
fn a_parsed_cert_id_re_encodes_to_the_same_bytes() {
    // ...and reconstruct it. Byte equality after the round trip
    // catches what field-by-field equality cannot: a field read
    // into the right place from the wrong offset.
    let serial = CertSerial::from_bytes(ROUNDTRIP_SERIAL.to_vec());
    let original = cert_id_der(&serial);
    let parsed = OcspHelpers::parse_cert_id(&original).expect("parses");
    let (issuer_name_hash, issuer_key_hash) = match parsed.hashes() {
        super::CertIdHashes::Sha1 {
            issuer_name_hash,
            issuer_key_hash,
        } => Some((*issuer_name_hash, *issuer_key_hash)),
        super::CertIdHashes::Sha256 { .. } | super::CertIdHashes::Unsupported { .. } => None,
    }
    .expect("expected SHA-1 CertID hashes");
    let mut algorithm = tlv(TAG_OID, OID_SHA1.as_bytes());
    algorithm.extend_from_slice(&tlv(TAG_NULL, &[]));
    let mut body = tlv(TAG_SEQUENCE, &algorithm);
    body.extend_from_slice(&tlv(TAG_OCTET_STRING, &issuer_name_hash));
    body.extend_from_slice(&tlv(TAG_OCTET_STRING, &issuer_key_hash));
    body.extend_from_slice(&tlv(TAG_INTEGER, parsed.serial().as_bytes()));
    assert_eq!(
        tlv(TAG_SEQUENCE, &body),
        original,
        "CertID did not survive a decode-then-encode round trip"
    );
}

#[test]
fn cert_id_enforces_known_hash_lengths_and_preserves_unsupported_hashes() {
    let build = |oid: &[u8], name_hash: &[u8], key_hash: &[u8]| {
        let mut algorithm = tlv(TAG_OID, oid);
        algorithm.extend_from_slice(&tlv(TAG_NULL, &[]));
        let mut body = tlv(TAG_SEQUENCE, &algorithm);
        body.extend_from_slice(&tlv(TAG_OCTET_STRING, name_hash));
        body.extend_from_slice(&tlv(TAG_OCTET_STRING, key_hash));
        body.extend_from_slice(&tlv(TAG_INTEGER, &ROUNDTRIP_SERIAL));
        tlv(TAG_SEQUENCE, &body)
    };
    const SHA1_TOO_LONG_BYTE: u8 = 0xAA;
    const SHA256_FILL_BYTE: u8 = 0xCC;
    let sha1_too_long = [SHA1_TOO_LONG_BYTE; SHA1_HASH_LEN + 1];
    assert_eq!(
        OcspHelpers::parse_cert_id(&build(
            OID_SHA1.as_bytes(),
            &FILL_NAME_HASH[..SHA1_HASH_LEN - 1],
            &FILL_KEY_HASH
        )),
        Err(super::X509Error::UnexpectedStructure(
            "CertID SHA-1 name hash"
        ))
    );
    assert_eq!(
        OcspHelpers::parse_cert_id(&build(OID_SHA1.as_bytes(), &sha1_too_long, &FILL_KEY_HASH)),
        Err(super::X509Error::UnexpectedStructure(
            "CertID SHA-1 name hash"
        ))
    );
    assert_eq!(
        OcspHelpers::parse_cert_id(&build(
            OID_SHA1.as_bytes(),
            &FILL_NAME_HASH,
            &FILL_KEY_HASH[..SHA1_HASH_LEN - 1]
        )),
        Err(super::X509Error::UnexpectedStructure(
            "CertID SHA-1 key hash"
        ))
    );
    let sha256_oid = refineid_cms::oid::known::SHA256.as_bytes();
    assert_eq!(
        OcspHelpers::parse_cert_id(&build(sha256_oid, &FILL_NAME_HASH, &FILL_KEY_HASH)),
        Err(super::X509Error::UnexpectedStructure(
            "CertID SHA-256 name hash"
        ))
    );
    let sha256_name = [SHA256_FILL_BYTE; crate::digest::SHA256_LEN];
    assert_eq!(
        OcspHelpers::parse_cert_id(&build(sha256_oid, &sha256_name, &FILL_KEY_HASH)),
        Err(super::X509Error::UnexpectedStructure(
            "CertID SHA-256 key hash"
        ))
    );
    let sha384_oid = refineid_cms::oid::known::SHA384.as_bytes();
    let first = OcspHelpers::parse_cert_id(&build(sha384_oid, b"issuer-a", b"key-a"))
        .expect("unsupported OID parses");
    let second = OcspHelpers::parse_cert_id(&build(sha384_oid, b"issuer-b", b"key-b"))
        .expect("unsupported OID parses");
    assert!(first != second);
    assert_eq!(
        first.hashes(),
        &super::CertIdHashes::Unsupported {
            algorithm: ObjectIdentifier::from_bytes(sha384_oid).expect("valid OID"),
            issuer_name_hash: b"issuer-a".to_vec(),
            issuer_key_hash: b"key-a".to_vec(),
        }
    );
}

#[test]
fn a_requested_nonce_comes_back_out_of_the_request() {
    let nonce = OcspNonce::random().expect("the test host has randomness");
    let request = build_request_with_nonce(
        IssuerNameHash::new(FILL_NAME_HASH),
        IssuerKeyHash::new(FILL_KEY_HASH),
        &CertSerial::from_bytes(ROUNDTRIP_SERIAL.to_vec()),
        &nonce,
    );
    let mut outer = OcspHelpers::sequence_reader(request.as_der(), "OCSPRequest")
        .expect("OCSPRequest is a SEQUENCE");
    let tbs = outer.tlv_bytes().expect("tbsRequest");
    let mut fields =
        OcspHelpers::sequence_reader(tbs, "tbsRequest").expect("tbsRequest is a SEQUENCE");
    let mut found = None;
    while !fields.is_finished() {
        let field = fields.tlv_bytes().expect("a field");
        if field.first() == Some(&TAG_CONTEXT_2) {
            let extensions = OcspHelpers::value_of(field, "extensions").expect("[2] has a value");
            found = OcspHelpers::nonce_from_extensions(extensions).expect("parses");
        }
    }
    assert_eq!(
        found.as_ref().map(super::ResponseNonce::as_bytes),
        Some(nonce.as_bytes()),
        "the nonce did not survive encode then decode"
    );
}

#[test]
fn a_request_without_a_nonce_names_no_nonce_extension() {
    let request = build_request(
        IssuerNameHash::new(FILL_NAME_HASH),
        IssuerKeyHash::new(FILL_KEY_HASH),
        &CertSerial::from_bytes(ROUNDTRIP_SERIAL.to_vec()),
    );
    let needle = OID_OCSP_NONCE.as_bytes();
    assert!(
        !request.as_der().windows(needle.len()).any(|w| w == needle),
        "a request built without a nonce named the nonce extension"
    );
}

#[test]
fn nonzero_unused_bits_is_refused() {
    let single = single_response_der(&fixture_serial(1), &tlv(TAG_CONTEXT_0_PRIMITIVE, &[]));
    let whole = wrap_response(response_data(&single, None));
    super::OcspResponse::parse(&whole).expect("whole octets parse");
    let partial = wrap_response_with_unused_bits(
        response_data(&single, None),
        SIGNATURE_BIT_STRING_UNUSED_BITS + 1,
    );
    assert!(matches!(
        super::OcspResponse::parse(&partial),
        Err(super::X509Error::UnexpectedStructure(_))
    ));
}

#[test]
fn parse_response_decodes_good_status() {
    let serial = fixture_serial(1);
    let der = build_response(&single_response_der(
        &serial,
        &tlv(TAG_CONTEXT_0_PRIMITIVE, &[]),
    ));
    let resp = super::OcspResponse::parse(&der).expect("parses");
    assert_eq!(resp.status, OcspResponseStatus::Successful);
    let basic = resp.basic.expect("basic present");
    assert_eq!(
        basic.produced_at,
        DateTime::new(FIXTURE_YEAR, FIXTURE_MONTH, FIXTURE_DAY, FIXTURE_HOUR, 0, 0).expect("valid")
    );
    let single = basic.find_serial(&serial).expect("serial found");
    assert!(matches!(single.status, CertStatus::Good));
    let absent = fixture_serial(SERIAL_ID_ABSENT);
    assert!(basic.find_serial(&absent).is_none());
}

#[test]
fn parse_response_decodes_revoked_status_with_reason() {
    // RevokedInfo ::= SEQUENCE { revocationTime GeneralizedTime,
    //   revocationReason [0] EXPLICIT CRLReason OPTIONAL }
    let mut revoked_info = gtime(FIXTURE_YEAR, FIXTURE_MONTH, 1, REVOKED_HOUR, 0, 0);
    revoked_info.extend_from_slice(&tlv(
        TAG_CONTEXT_0,
        &tlv(TAG_ENUMERATED, &[CRL_REASON_KEY_COMPROMISE]),
    ));
    let serial = fixture_serial(SERIAL_ID_REVOKED);
    let der = build_response(&single_response_der(
        &serial,
        &tlv(TAG_CONTEXT_1, &revoked_info),
    ));
    let resp = super::OcspResponse::parse(&der).expect("parses");
    let basic = resp.basic.expect("basic present");
    let sr = basic.find_serial(&serial).expect("serial found");
    assert!(
        matches!(
            sr.status,
            CertStatus::Revoked {
                revoked_at,
                reason: Some(crate::crl::CrlReason::KeyCompromise),
            } if revoked_at.year() == FIXTURE_YEAR
        ),
        "expected Revoked with KeyCompromise in {FIXTURE_YEAR}, got {:?}",
        sr.status
    );
}

#[test]
fn parse_response_decodes_unknown_status() {
    let serial = fixture_serial(SERIAL_ID_UNKNOWN);
    let der = build_response(&single_response_der(
        &serial,
        &tlv(TAG_CONTEXT_2_PRIMITIVE, &[]),
    ));
    let resp = super::OcspResponse::parse(&der).expect("parses");
    let basic = resp.basic.expect("basic present");
    let sr = basic.find_serial(&serial).expect("serial found");
    assert!(matches!(sr.status, CertStatus::Unknown));
}

#[test]
fn parse_response_handles_try_later() {
    let der = status_only_response(OCSP_STATUS_TRY_LATER);
    let resp = super::OcspResponse::parse(&der).expect("parses");
    assert_eq!(resp.status, OcspResponseStatus::TryLater);
    assert!(resp.basic.is_none());
}

#[test]
fn a_next_update_is_read_when_the_responder_gives_one() {
    let serial = fixture_serial(SERIAL_ID_NEXT_UPDATE);
    let mut body = cert_id_der(&serial);
    body.extend_from_slice(&tlv(TAG_CONTEXT_0_PRIMITIVE, &[]));
    body.extend_from_slice(&gtime(
        FIXTURE_YEAR,
        FIXTURE_MONTH,
        FIXTURE_DAY,
        FIXTURE_HOUR,
        0,
        0,
    ));
    body.extend_from_slice(&tlv(
        TAG_CONTEXT_0,
        &gtime(
            FIXTURE_YEAR,
            FIXTURE_NEXT_UPDATE_MONTH,
            FIXTURE_DAY,
            FIXTURE_HOUR,
            0,
            0,
        ),
    ));
    let der = build_response(&tlv(TAG_SEQUENCE, &body));
    let resp = super::OcspResponse::parse(&der).expect("parses");
    let basic = resp.basic.expect("basic present");
    let sr = basic.find_serial(&serial).expect("serial found");
    assert_eq!(
        sr.next_update,
        Some(
            DateTime::new(
                FIXTURE_YEAR,
                FIXTURE_NEXT_UPDATE_MONTH,
                FIXTURE_DAY,
                FIXTURE_HOUR,
                0,
                0
            )
            .expect("valid")
        )
    );
}

#[test]
fn a_responder_nonce_is_read_back_from_the_response() {
    let serial = fixture_serial(SERIAL_ID_NONCE);
    let single = single_response_der(&serial, &tlv(TAG_CONTEXT_0_PRIMITIVE, &[]));
    let mut extension = tlv(TAG_OID, OID_OCSP_NONCE.as_bytes());
    extension.extend_from_slice(&tlv(
        TAG_OCTET_STRING,
        &tlv(TAG_OCTET_STRING, RESPONDER_NONCE_BYTES),
    ));
    let extensions = tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &extension));
    let der = wrap_response(response_data(&single, Some(extensions)));
    let resp = super::OcspResponse::parse(&der).expect("parses");
    let basic = resp.basic.expect("basic present");
    assert_eq!(
        basic.nonce.as_ref().map(super::ResponseNonce::as_bytes),
        Some(RESPONDER_NONCE_BYTES)
    );
}

#[test]
fn a_responder_id_before_produced_at_is_not_read_as_extensions() {
    // Both are [1]; only position separates them. A parser that
    // matched on the tag alone would read the responder's name as
    // an extension list and lose the nonce.
    let serial = fixture_serial(SERIAL_ID_RESPONDER_ID);
    let single = single_response_der(&serial, &tlv(TAG_CONTEXT_0_PRIMITIVE, &[]));
    let mut extension = tlv(TAG_OID, OID_OCSP_NONCE.as_bytes());
    extension.extend_from_slice(&tlv(
        TAG_OCTET_STRING,
        &tlv(TAG_OCTET_STRING, SHORT_NONCE_BYTES),
    ));
    let extensions = tlv(TAG_SEQUENCE, &tlv(TAG_SEQUENCE, &extension));
    let der = wrap_response(response_data(&single, Some(extensions)));
    let basic = super::OcspResponse::parse(&der)
        .expect("parses")
        .basic
        .expect("basic present");
    assert_eq!(
        basic.nonce.as_ref().map(super::ResponseNonce::as_bytes),
        Some(SHORT_NONCE_BYTES)
    );
}
