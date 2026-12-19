// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    OID_OCSP_NONCE, RESPONDER_NONCE_BYTES, SERIAL_ID_NONCE, SERIAL_ID_RESPONDER_ID,
    SHORT_NONCE_BYTES, TAG_CONTEXT_0_PRIMITIVE, TAG_CONTEXT_1, TAG_CONTEXT_2_PRIMITIVE,
    TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, fixture_serial, response_data, single_response_der,
    tlv, wrap_response,
};
use crate::ocsp::{OcspResponse, ResponseNonce};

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
    let resp = OcspResponse::parse(&der).expect("parses");
    let basic = resp.basic.expect("basic present");
    assert_eq!(
        basic.nonce.as_ref().map(ResponseNonce::as_bytes),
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
    let basic = OcspResponse::parse(&der)
        .expect("parses")
        .basic
        .expect("basic present");
    assert_eq!(
        basic.nonce.as_ref().map(ResponseNonce::as_bytes),
        Some(SHORT_NONCE_BYTES)
    );
}

#[test]
fn rejects_malformed_cert_status_and_duplicate_single_extensions() {
    /// Non-empty octet payload illegal in IMPLICIT NULL CertStatus (RFC 6960 sec.4.2.1).
    const NON_EMPTY_NULL_PAYLOAD: &[u8] = &[0x00];
    /// Undefined context-specific primitive tag [3] (not in RFC 6960 CertStatus CHOICE).
    const UNKNOWN_CHOICE_TAG: u8 = 0x83;

    let serial = fixture_serial(SERIAL_ID_NONCE);
    for bad_status in [
        tlv(TAG_CONTEXT_0_PRIMITIVE, NON_EMPTY_NULL_PAYLOAD),
        tlv(TAG_CONTEXT_2_PRIMITIVE, NON_EMPTY_NULL_PAYLOAD),
        tlv(UNKNOWN_CHOICE_TAG, &[]),
    ] {
        let single = single_response_der(&serial, &bad_status);
        let der = wrap_response(response_data(&single, None));
        assert!(
            OcspResponse::parse(&der).is_err(),
            "malformed CertStatus must be rejected"
        );
    }

    // Duplicate extension OID inside singleExtensions must be rejected (RFC 5280 sec.4.2).
    let mut ext = tlv(TAG_OID, OID_OCSP_NONCE.as_bytes());
    ext.extend_from_slice(&tlv(TAG_OCTET_STRING, SHORT_NONCE_BYTES));
    let one_ext = tlv(TAG_SEQUENCE, &ext);
    let mut dup_body = one_ext.clone();
    dup_body.extend_from_slice(&one_ext);
    let dup_exts = tlv(TAG_CONTEXT_1, &tlv(TAG_SEQUENCE, &dup_body));
    let mut single_with_dup = single_response_der(&serial, &tlv(TAG_CONTEXT_0_PRIMITIVE, &[]));
    let baseline = wrap_response(response_data(&single_with_dup, None));
    assert!(OcspResponse::parse(&baseline).is_ok());
    let seq = refineid_ber::BerTlvAny::parse_exact(&single_with_dup).expect("single seq");
    let mut new_single_body = seq.value().to_vec();
    new_single_body.extend_from_slice(&dup_exts);
    single_with_dup = tlv(TAG_SEQUENCE, &new_single_body);
    let dup_der = wrap_response(response_data(&single_with_dup, None));
    assert!(
        OcspResponse::parse(&dup_der).is_err(),
        "duplicate singleExtension OID must be rejected"
    );
}
