// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::decode_cert_pem_or_der;

const SAMPLE_DER: &[u8] = &[0x30, 0x05, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];

#[test]
fn pem_with_matching_label_decodes() {
    let pem = b"-----BEGIN CERTIFICATE-----\nZm9vYmFy\n-----END CERTIFICATE-----\n";
    assert_eq!(decode_cert_pem_or_der(pem), Some(b"foobar".to_vec()));
}

#[test]
fn pem_with_wrong_label_rejected() {
    let pem = b"-----BEGIN PUBLIC KEY-----\nZm9vYmFy\n-----END PUBLIC KEY-----\n";
    assert!(decode_cert_pem_or_der(pem).is_none());
}

#[test]
fn raw_der_passes_through() {
    let der = SAMPLE_DER.to_vec();
    assert_eq!(decode_cert_pem_or_der(&der), Some(der));
}

#[test]
fn decoding_preserves_wire_form_without_claiming_x509_validity() {
    use super::UnvalidatedCertificate;
    const TAG_ONLY: &[u8] = b"\x30";
    let pem = b"-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----";
    assert!(
        matches!(UnvalidatedCertificate::decode(TAG_ONLY),Some(UnvalidatedCertificate::Der(body)) if body == TAG_ONLY)
    );
    assert!(
        matches!(UnvalidatedCertificate::decode(pem),Some(UnvalidatedCertificate::Pem(body)) if body == TAG_ONLY)
    );
}
