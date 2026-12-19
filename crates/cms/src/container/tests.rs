// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AesCbc, Ciphertext, CmacAes, CmacAesTruncated, EcdsaP256, Mac, Nonce, RsaPkcs1Sha256, Signature,
};

/// Length of the short fixture payload.
const SAMPLE_PAYLOAD_LEN: usize = 4;
/// Arbitrary short fixture payload for container round-trips.
const SAMPLE_PAYLOAD: [u8; SAMPLE_PAYLOAD_LEN] = [1, 2, 3, 4];
/// AES-CMAC full MAC length (SP 800-38B: one block).
const CMAC_FULL_LEN: usize = 16;
/// Secure-messaging truncated MAC length (ISO 7816-4: eight bytes).
const CMAC_TRUNCATED_LEN: usize = 8;
/// AES block / IV-sized nonce length.
const NONCE_BLOCK_LEN: usize = 16;
/// Send-sequence-counter-sized nonce length.
const NONCE_SSC_LEN: usize = 8;
/// Arbitrary fixture fill byte for the block-sized nonce.
const NONCE_BLOCK_FILL: u8 = 0xAB;
/// Arbitrary fixture fill byte for the SSC-sized nonce.
const NONCE_SSC_FILL: u8 = 0xCD;
/// ECDSA P-256 raw `r || s` signature length.
const P256_RAW_SIGNATURE_LEN: usize = 64;
/// RSA-2048 signature length in bytes.
const RSA_2048_SIGNATURE_LEN: usize = 256;

#[test]
fn ciphertext_carries_algorithm_at_type_level() {
    let cbc: Ciphertext<AesCbc> = Ciphertext::new(SAMPLE_PAYLOAD.to_vec());
    // Compile-test: the two algorithms produce distinct
    // types and the compiler refuses cross-assignment.
    // (Uncommenting the next line would fail to build.)
    // let _: Ciphertext<AesEcb> = cbc;
    assert_eq!(cbc.as_bytes(), &SAMPLE_PAYLOAD);
    assert_eq!(cbc.len(), SAMPLE_PAYLOAD.len());
}

#[test]
fn mac_carries_algorithm_at_type_level() {
    let full: Mac<CmacAes> = Mac::new(vec![0_u8; CMAC_FULL_LEN]);
    let truncated: Mac<CmacAesTruncated> = Mac::new(vec![0_u8; CMAC_TRUNCATED_LEN]);
    assert_eq!(full.len(), CMAC_FULL_LEN);
    assert_eq!(truncated.len(), CMAC_TRUNCATED_LEN);
    // Compile-test: Mac<CmacAes> and Mac<CmacAesTruncated>
    // are different types; a function for one refuses the
    // other.
}

#[test]
fn nonce_length_is_part_of_the_type() {
    let block_nonce: Nonce<NONCE_BLOCK_LEN> = Nonce::new([NONCE_BLOCK_FILL; NONCE_BLOCK_LEN]);
    let ssc_nonce: Nonce<NONCE_SSC_LEN> = Nonce::new([NONCE_SSC_FILL; NONCE_SSC_LEN]);
    assert_eq!(block_nonce.len(), NONCE_BLOCK_LEN);
    assert_eq!(ssc_nonce.len(), NONCE_SSC_LEN);
    // Compile-test: the two nonce lengths are different types.
}

#[test]
fn signature_carries_algorithm() {
    let p256: Signature<EcdsaP256> = Signature::new(vec![0_u8; P256_RAW_SIGNATURE_LEN]);
    let rsa: Signature<RsaPkcs1Sha256> = Signature::new(vec![0_u8; RSA_2048_SIGNATURE_LEN]);
    assert_eq!(p256.len(), P256_RAW_SIGNATURE_LEN);
    assert_eq!(rsa.len(), RSA_2048_SIGNATURE_LEN);
}

#[test]
fn debug_and_display_redact_bytes() {
    /// Synthetic marker octet verified absent from `Debug` and `Display`.
    const MARKER: u8 = b'Q';
    let marker_dec = format!("{MARKER}");
    let marker_hex = format!("{MARKER:02x}");

    let ct: Ciphertext<AesCbc> = Ciphertext::new(vec![MARKER; CMAC_FULL_LEN]);
    let mac: Mac<CmacAesTruncated> = Mac::new(vec![MARKER; CMAC_TRUNCATED_LEN]);
    let sig: Signature<EcdsaP256> = Signature::new(vec![MARKER; P256_RAW_SIGNATURE_LEN]);
    let nonce: Nonce<NONCE_BLOCK_LEN> = Nonce::new([MARKER; NONCE_BLOCK_LEN]);

    for rendered in [
        format!("{ct:?}"),
        format!("{ct}"),
        format!("{mac:?}"),
        format!("{mac}"),
        format!("{sig:?}"),
        format!("{sig}"),
        format!("{nonce:?}"),
        format!("{nonce}"),
    ] {
        assert!(
            !rendered.contains(&marker_dec),
            "leaked decimal in {rendered}"
        );
        assert!(!rendered.contains(&marker_hex), "leaked hex in {rendered}");
    }
}
