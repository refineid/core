// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    DER_SEQUENCE_TAG, Duration, KeyAlgorithm, ORIGIN, ScriptedBackend, TEST_NOW_SECONDS,
    TransactionManager, UNIX_EPOCH, base64, body_json, dispatch, mint_certificate, request, values,
};

/// ECDSA answers carry DER; RSA answers carry the raw bytes.
#[test]
fn json_ecdsa_answers_der() {
    let minted = mint_certificate();
    let backend = ScriptedBackend::answering(
        [minted.der].into(),
        KeyAlgorithm::Ecdsa,
        b"card-signature".to_vec(),
    );
    let manager = TransactionManager::new();
    let now = UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS);
    let nonce = "n".repeat(values::NONCE_MINIMUM_LENGTH);
    let body = format!(
        "{{\"content\":\"{}\",\"contentType\":\"data\"}}",
        base64::encode(format!("{ORIGIN};{nonce}").as_bytes())
    );
    let response = dispatch(
        &request("POST", "/sign", Some("application/json")),
        body.as_bytes(),
        now,
        &backend,
        &manager,
    );
    let body = body_json(&response);
    let signature = body
        .get("signature")
        .and_then(serde_json::Value::as_str)
        .expect("signature");
    /// Universal primitive INTEGER tag (ITU-T X.680 Table 1).
    const DER_INTEGER_TAG: u16 = 0x02;
    let decoded = base64::decode(signature).expect("base64");
    let seq = refineid_ber::BerTlvAny::parse_exact(&decoded).expect("exact DER SEQUENCE");
    assert_eq!(seq.tag(), u16::from(DER_SEQUENCE_TAG));
    let r = refineid_ber::BerTlvAny::parse(seq.value()).expect("valid DER INTEGER r");
    let rest = seq.value().get(r.size()..).expect("remainder after r");
    let s = refineid_ber::BerTlvAny::parse_exact(rest).expect("exact DER INTEGER s");
    assert_eq!(r.tag(), DER_INTEGER_TAG);
    assert_eq!(s.tag(), DER_INTEGER_TAG);
    assert_eq!(r.value(), b"card-si");
    assert_eq!(s.value(), b"gnature");
}
