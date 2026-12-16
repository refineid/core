// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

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
    let der: Vec<u8> = vec![
        0x30_u8, 0x05_u8, 0xAA_u8, 0xBB_u8, 0xCC_u8, 0xDD_u8, 0xEE_u8,
    ];
    assert_eq!(decode_cert_pem_or_der(&der), Some(der));
}
