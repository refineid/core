// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AES_BLOCK, AES_KEY_LEN, Aes256Key, KdfParam, aes256_cmac, aes256_ecb_encrypt_block, kdf_aes256,
};

/// AES-256 key from NIST SP 800-38B Example 4 and SP 800-38A
/// section F.1.5.
// codeql[rust/hard-coded-cryptographic-value]: NIST SP 800-38B/38A known-answer test vector.
const NIST_KEY: [u8; AES_KEY_LEN] = [
    0x60, 0x3D, 0xEB, 0x10, 0x15, 0xCA, 0x71, 0xBE, 0x2B, 0x73, 0xAE, 0xF0, 0x85, 0x7D, 0x77, 0x81,
    0x1F, 0x35, 0x2C, 0x07, 0x3B, 0x61, 0x08, 0xD7, 0x2D, 0x98, 0x10, 0xA3, 0x09, 0x14, 0xDF, 0xF4,
];
/// First example message block from the same vector sets.
const NIST_BLOCK_M1: [u8; AES_BLOCK] = [
    0x6B, 0xC1, 0xBE, 0xE2, 0x2E, 0x40, 0x9F, 0x96, 0xE9, 0x3D, 0x7E, 0x11, 0x73, 0x93, 0x17, 0x2A,
];
/// Expected AES-256-CMAC of the empty message (SP 800-38B Example 4).
const NIST_CMAC_EMPTY: [u8; AES_BLOCK] = [
    0x02, 0x89, 0x62, 0xF6, 0x1B, 0x7B, 0xF8, 0x9E, 0xFC, 0x6B, 0x55, 0x1F, 0x46, 0x67, 0xD9, 0x83,
];
/// Expected AES-256-CMAC of the one-block message.
const NIST_CMAC_M1: [u8; AES_BLOCK] = [
    0x28, 0xA7, 0x02, 0x3F, 0x45, 0x2E, 0x8F, 0x82, 0xBD, 0x4B, 0xF2, 0x8D, 0x8C, 0x37, 0xC3, 0x5C,
];
/// Expected AES-256-ECB of the one-block message (SP 800-38A F.1.5).
const NIST_ECB_M1: [u8; AES_BLOCK] = [
    0xF3, 0xEE, 0xD1, 0xBD, 0xB5, 0xD2, 0xA0, 0x3C, 0x06, 0x4B, 0x5A, 0x7E, 0x3D, 0xB1, 0x81, 0xF8,
];

#[test]
fn cmac_matches_nist_vectors() {
    assert_eq!(aes256_cmac(&NIST_KEY, b""), NIST_CMAC_EMPTY);
    assert_eq!(aes256_cmac(&NIST_KEY, &NIST_BLOCK_M1), NIST_CMAC_M1);
}

#[test]
fn ecb_matches_the_nist_vector() {
    assert_eq!(
        aes256_ecb_encrypt_block(&NIST_KEY, &NIST_BLOCK_M1),
        NIST_ECB_M1
    );
}

#[test]
fn kdf_distinguishes_the_counters() {
    let material = b"shared secret bytes";
    let enc = kdf_aes256(material, KdfParam::Encryption);
    let mac = kdf_aes256(material, KdfParam::Mac);
    let password = kdf_aes256(material, KdfParam::Password);
    let enc_again = kdf_aes256(material, KdfParam::Encryption);
    assert_eq!(enc.as_bytes(), enc_again.as_bytes());
    let enc_differs_from_mac = enc.as_bytes() != mac.as_bytes();
    let enc_differs_from_password = enc.as_bytes() != password.as_bytes();
    let mac_differs_from_password = mac.as_bytes() != password.as_bytes();
    assert!(enc_differs_from_mac);
    assert!(enc_differs_from_password);
    assert!(mac_differs_from_password);
}

#[test]
fn from_bytes_rejects_sentinel_keys() {
    assert!(Aes256Key::from_bytes([0_u8; AES_KEY_LEN]).is_none());
    assert!(Aes256Key::from_bytes([u8::MAX; AES_KEY_LEN]).is_none());
    let mut almost_zero = [0_u8; AES_KEY_LEN];
    almost_zero[AES_KEY_LEN - 1] = 1;
    assert!(Aes256Key::from_bytes(almost_zero).is_some());
}
