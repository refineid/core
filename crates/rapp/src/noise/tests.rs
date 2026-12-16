// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    AssociatedData, CipherKey, CryptoError, NOISE_KEY_SIZE, NOISE_TAG_SIZE, NoiseCipherState,
    NoiseNonce, NoiseTransport,
};

const TEST_KEY_A_BYTES: [u8; NOISE_KEY_SIZE] = [0x5A; NOISE_KEY_SIZE];
const TEST_KEY_TX_BYTES: [u8; NOISE_KEY_SIZE] = [0x33; NOISE_KEY_SIZE];
const TEST_KEY_RX_BYTES: [u8; NOISE_KEY_SIZE] = [0x44; NOISE_KEY_SIZE];
const SAMPLE_CIPHERTEXT_LEN: usize = NOISE_TAG_SIZE + 5;
const SHORT_CIPHER_BUF_LEN: usize = 4;
const SHORT_PLAIN_BUF_LEN: usize = 3;
const FULL_BUF_LEN: usize = 64;

#[test]
fn cipher_state_refuses_reserved_max_nonce_without_encrypting() {
    let mut state = NoiseCipherState::new();
    state.initialize_key(CipherKey::from_bytes(TEST_KEY_A_BYTES));
    state.nonce = NoiseNonce(u64::MAX);
    assert!(matches!(
        state.encrypt(AssociatedData::EMPTY, b"hello"),
        Err(CryptoError::NoiseHandshake)
    ));
    assert_eq!(state.nonce, NoiseNonce(u64::MAX));
    assert!(matches!(
        state.decrypt(AssociatedData::EMPTY, &[0_u8; SAMPLE_CIPHERTEXT_LEN]),
        Err(CryptoError::NoiseHandshake)
    ));
    assert_eq!(state.nonce, NoiseNonce(u64::MAX));
}

#[test]
fn transport_short_buffer_preserves_nonce_state() {
    let mut send_a = NoiseCipherState::new();
    let mut recv_a = NoiseCipherState::new();
    let mut send_b = NoiseCipherState::new();
    let mut recv_b = NoiseCipherState::new();
    send_a.initialize_key(CipherKey::from_bytes(TEST_KEY_TX_BYTES));
    recv_b.initialize_key(CipherKey::from_bytes(TEST_KEY_TX_BYTES));
    send_b.initialize_key(CipherKey::from_bytes(TEST_KEY_RX_BYTES));
    recv_a.initialize_key(CipherKey::from_bytes(TEST_KEY_RX_BYTES));

    let mut tx = NoiseTransport::new(send_a, recv_a);
    let mut rx = NoiseTransport::new(send_b, recv_b);

    let mut too_small = [0_u8; SHORT_CIPHER_BUF_LEN];
    assert!(matches!(
        tx.write_message(b"payload", &mut too_small),
        Err(CryptoError::NoiseHandshake)
    ));

    let mut wire = [0_u8; FULL_BUF_LEN];
    let n = tx
        .write_message(b"payload", &mut wire)
        .expect("retry with full buffer succeeds at nonce 0");

    let mut too_small_plain = [0_u8; SHORT_PLAIN_BUF_LEN];
    assert!(matches!(
        rx.read_message(&wire[..n], &mut too_small_plain),
        Err(CryptoError::NoiseHandshake)
    ));

    let mut plain = [0_u8; FULL_BUF_LEN];
    let m = rx
        .read_message(&wire[..n], &mut plain)
        .expect("retry decrypt with full buffer succeeds at nonce 0");
    assert_eq!(&plain[..m], b"payload");
}
