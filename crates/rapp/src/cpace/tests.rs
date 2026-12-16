// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CPACE_POINT_SIZE, CPACE_RANDOM_SIZE, CPACE_STEP2_MSG_SIZE, CPACE_STEP3_MSG_SIZE, CpaceError,
    CpaceKc2Initiator, CpaceKc2Responder, OfferId, PairingCode, decode_kc2_step1_frame,
    encode_kc2_step1_frame, sample_scalar_canonical, standard_pairing_context_v2,
};
use crate::OFFER_ID_SIZE;
use curve25519_dalek::{RistrettoPoint, Scalar, traits::Identity};
use zeroize::Zeroize;

const INVALID_PAIRING_CODES_WITH_OTHER_CHARS: &[&str] =
    &["7KX4M\u{00C9}", "7KX4M_", "7KX4M\u{2014}", "7KX4\tM9"];

fn code(text: &str) -> PairingCode {
    PairingCode::parse(text).expect("a valid pairing code")
}

#[test]
fn pairing_code_accepts_the_alphabet_in_either_case() {
    let plain = code("7KX4M9");
    for entered in ["7kx4m9", "7K X4 M9", "7K-X4-M9"] {
        assert_eq!(code(entered).as_prs(), plain.as_prs());
    }
    assert_eq!(plain.as_prs(), b"7KX4M9");
}

#[test]
fn pairing_code_refuses_excluded_symbols() {
    for entered in ["7KX4MI", "7KX4ML", "7KX4MO", "7KX4MU", "7kx4mi"] {
        assert_eq!(
            PairingCode::parse(entered).err(),
            Some(CpaceError::InvalidCode)
        );
    }
}

#[test]
fn pairing_code_refuses_other_lengths() {
    for entered in ["", "7KX4M", "7KX4M9Z", "7K X4 M9 ZZ"] {
        assert_eq!(
            PairingCode::parse(entered).err(),
            Some(CpaceError::InvalidCode)
        );
    }
}

#[test]
fn pairing_code_refuses_other_characters() {
    for entered in INVALID_PAIRING_CODES_WITH_OTHER_CHARS {
        assert_eq!(
            PairingCode::parse(entered).err(),
            Some(CpaceError::InvalidCode)
        );
    }
}

#[test]
fn pairing_code_debug_is_redacted() {
    assert_eq!(format!("{:?}", code("7KX4M9")), "PairingCode([redacted])");
}

/// Not a canonical Ristretto255 encoding (RFC 9496 §4.3.1).
const NON_CANONICAL_POINT_BYTE: u8 = 0xFF;

const OFFER_HASH_SIZE: usize = 32;
const OFFER_HASH_A_FILL: u8 = 0x30;
const OFFER_HASH_B_FILL: u8 = 0x31;
const OFFER_HASH_FRAME_FILL: u8 = 0x42;
const OFFER_ID_FILL: u8 = 0x10;
const OFFER_ID_FRAME_FILL: u8 = 0x77;
const ALICE_RANDOM_FILL: u8 = 0x11;
const BOB_RANDOM_FILL: u8 = 0x22;
const FRAME_ALICE_RANDOM_FILL: u8 = 0xAA;
const FRAME_BOB_RANDOM_FILL: u8 = 0xBB;
const VALID_CANONICAL_SCALAR_FILL: u8 = 0x01;
const ZERO_BYTE: u8 = 0x00;
const SINGLE_BIT_FLIP_MASK: u8 = 0x01;
const STEP2_LAST_BYTE_INDEX: usize = CPACE_STEP2_MSG_SIZE - 1;
const STEP3_LAST_BYTE_INDEX: usize = CPACE_STEP3_MSG_SIZE - 1;
const TEST_PAIRING_CODE: &str = "7KX4M9";
const MISMATCHED_PAIRING_CODE: &str = "7KX4M8";
const SPACED_PAIRING_CODE: &str = "987 654";

fn test_offer_context(fill: u8) -> (OfferId, Vec<u8>) {
    let offer_hash = [fill; OFFER_HASH_SIZE];
    let offer_id = OfferId::from_array([OFFER_ID_FILL; OFFER_ID_SIZE]);
    let context =
        standard_pairing_context_v2(&offer_hash, crate::BLE_PROFILE, crate::BLE_CANDIDATE_ID)
            .expect("context succeeds");
    (offer_id, context)
}

#[test]
fn cpace_kc2_mismatched_code_fails_tag_b() {
    let (offer_id, context) = test_offer_context(OFFER_HASH_A_FILL);
    let alice_random = [ALICE_RANDOM_FILL; CPACE_RANDOM_SIZE];
    let bob_random = [BOB_RANDOM_FILL; CPACE_RANDOM_SIZE];

    let (alice, msg1) =
        CpaceKc2Initiator::new(&code(TEST_PAIRING_CODE), &context, &offer_id, &alice_random)
            .expect("alice init succeeds");
    let (msg2, _) = CpaceKc2Responder::process_step1(
        &code(MISMATCHED_PAIRING_CODE),
        &context,
        &offer_id,
        &msg1,
        &bob_random,
    )
    .expect("responder step1 succeeds");

    let err = alice
        .process_step2(&msg2)
        .expect_err("mismatched code must fail tag B");
    assert_eq!(err, CpaceError::ConfirmationTagMismatch);
}

#[test]
fn cpace_kc2_mismatched_context_fails_tag_b() {
    let (offer_id, context_a) = test_offer_context(OFFER_HASH_A_FILL);
    let (_, context_b) = test_offer_context(OFFER_HASH_B_FILL);
    let alice_random = [ALICE_RANDOM_FILL; CPACE_RANDOM_SIZE];
    let bob_random = [BOB_RANDOM_FILL; CPACE_RANDOM_SIZE];

    let (alice, msg1) = CpaceKc2Initiator::new(
        &code(TEST_PAIRING_CODE),
        &context_a,
        &offer_id,
        &alice_random,
    )
    .expect("alice init succeeds");
    let (msg2, _) = CpaceKc2Responder::process_step1(
        &code(TEST_PAIRING_CODE),
        &context_b,
        &offer_id,
        &msg1,
        &bob_random,
    )
    .expect("responder step1 succeeds");

    let err = alice
        .process_step2(&msg2)
        .expect_err("mismatched context must fail tag B");
    assert_eq!(err, CpaceError::ConfirmationTagMismatch);
}

#[test]
fn cpace_kc2_corrupted_step2_tag_fails() {
    let (offer_id, context) = test_offer_context(OFFER_HASH_A_FILL);
    let alice_random = [ALICE_RANDOM_FILL; CPACE_RANDOM_SIZE];
    let bob_random = [BOB_RANDOM_FILL; CPACE_RANDOM_SIZE];

    let (alice, msg1) =
        CpaceKc2Initiator::new(&code(TEST_PAIRING_CODE), &context, &offer_id, &alice_random)
            .expect("alice init succeeds");
    let (mut msg2, _) = CpaceKc2Responder::process_step1(
        &code(TEST_PAIRING_CODE),
        &context,
        &offer_id,
        &msg1,
        &bob_random,
    )
    .expect("responder step1 succeeds");

    msg2[STEP2_LAST_BYTE_INDEX] ^= SINGLE_BIT_FLIP_MASK;
    let err = alice
        .process_step2(&msg2)
        .expect_err("tampered tag B must fail");
    assert_eq!(err, CpaceError::ConfirmationTagMismatch);
}

#[test]
fn cpace_kc2_corrupted_step3_tag_fails() {
    let (offer_id, context) = test_offer_context(OFFER_HASH_A_FILL);
    let alice_random = [ALICE_RANDOM_FILL; CPACE_RANDOM_SIZE];
    let bob_random = [BOB_RANDOM_FILL; CPACE_RANDOM_SIZE];

    let (alice, msg1) =
        CpaceKc2Initiator::new(&code(TEST_PAIRING_CODE), &context, &offer_id, &alice_random)
            .expect("alice init succeeds");
    let (msg2, bob_waiting) = CpaceKc2Responder::process_step1(
        &code(TEST_PAIRING_CODE),
        &context,
        &offer_id,
        &msg1,
        &bob_random,
    )
    .expect("responder step1 succeeds");

    let (mut msg3, _) = alice.process_step2(&msg2).expect("alice step2 succeeds");
    msg3[STEP3_LAST_BYTE_INDEX] ^= SINGLE_BIT_FLIP_MASK;
    let err = bob_waiting
        .process_step3(&msg3)
        .expect_err("tampered tag A must fail");
    assert_eq!(err, CpaceError::ConfirmationTagMismatch);
}

#[test]
fn cpace_kc2_rejects_identity_peer_points() {
    let (offer_id, context) = test_offer_context(OFFER_HASH_A_FILL);
    let alice_random = [ALICE_RANDOM_FILL; CPACE_RANDOM_SIZE];
    let bob_random = [BOB_RANDOM_FILL; CPACE_RANDOM_SIZE];

    let identity_bytes = RistrettoPoint::identity().compress().to_bytes();
    let err = CpaceKc2Responder::process_step1(
        &code(TEST_PAIRING_CODE),
        &context,
        &offer_id,
        &identity_bytes,
        &bob_random,
    )
    .expect_err("identity YA must fail");
    assert_eq!(err, CpaceError::InvalidPoint);

    let (alice, _) =
        CpaceKc2Initiator::new(&code(TEST_PAIRING_CODE), &context, &offer_id, &alice_random)
            .expect("alice init succeeds");
    let mut bad_step2 = [ZERO_BYTE; CPACE_STEP2_MSG_SIZE];
    bad_step2[..CPACE_POINT_SIZE].copy_from_slice(&identity_bytes);
    let err2 = alice
        .process_step2(&bad_step2)
        .expect_err("identity YB must fail");
    assert_eq!(err2, CpaceError::InvalidPoint);
}

#[test]
fn cpace_kc2_rejects_non_canonical_point() {
    let (offer_id, context) = test_offer_context(OFFER_HASH_A_FILL);
    let alice_random = [ALICE_RANDOM_FILL; CPACE_RANDOM_SIZE];
    let bob_random = [BOB_RANDOM_FILL; CPACE_RANDOM_SIZE];

    let non_canonical = [NON_CANONICAL_POINT_BYTE; CPACE_POINT_SIZE];
    let err = CpaceKc2Responder::process_step1(
        &code(TEST_PAIRING_CODE),
        &context,
        &offer_id,
        &non_canonical,
        &bob_random,
    )
    .expect_err("non-canonical YA must fail");
    assert_eq!(err, CpaceError::InvalidPoint);

    let (alice, _) =
        CpaceKc2Initiator::new(&code(TEST_PAIRING_CODE), &context, &offer_id, &alice_random)
            .expect("alice init succeeds");
    let mut bad_step2 = [ZERO_BYTE; CPACE_STEP2_MSG_SIZE];
    bad_step2[..CPACE_POINT_SIZE].copy_from_slice(&non_canonical);
    let err2 = alice
        .process_step2(&bad_step2)
        .expect_err("non-canonical YB must fail");
    assert_eq!(err2, CpaceError::InvalidPoint);
}

#[test]
fn cpace_kc2_canonical_scalar_sampling() {
    let valid_canonical = [VALID_CANONICAL_SCALAR_FILL; CPACE_POINT_SIZE];
    let scalar = sample_scalar_canonical(&valid_canonical).expect("valid scalar");
    assert!(scalar != Scalar::ZERO);

    let zero_scalar = [ZERO_BYTE; CPACE_POINT_SIZE];
    assert_eq!(
        sample_scalar_canonical(&zero_scalar).expect_err("zero scalar must fail"),
        CpaceError::InvalidScalar
    );
}

#[test]
fn cpace_kc2_binary_frame_round_trip() {
    let offer_hash = [OFFER_HASH_FRAME_FILL; OFFER_HASH_SIZE];
    let offer_id = OfferId::from_array([OFFER_ID_FRAME_FILL; OFFER_ID_SIZE]);
    let context =
        standard_pairing_context_v2(&offer_hash, crate::BLE_PROFILE, crate::BLE_CANDIDATE_ID)
            .expect("context succeeds");
    let code = code(SPACED_PAIRING_CODE);
    let alice_random = [FRAME_ALICE_RANDOM_FILL; CPACE_RANDOM_SIZE];
    let bob_random = [FRAME_BOB_RANDOM_FILL; CPACE_RANDOM_SIZE];

    let (alice, ya) = CpaceKc2Initiator::new(&code, &context, &offer_id, &alice_random)
        .expect("alice init succeeds");
    let frame1 = encode_kc2_step1_frame(&ya).expect("frame 1 encodes");
    assert_eq!(
        decode_kc2_step1_frame(&frame1).expect("frame 1 decodes"),
        ya
    );

    let (frame2, bob_waiting) =
        CpaceKc2Responder::process_step1_frame(&code, &context, &offer_id, &frame1, &bob_random)
            .expect("bob step 1 frame succeeds");

    let (frame3, secret_a) = alice
        .process_step2_frame(&frame2)
        .expect("alice step 2 frame succeeds");
    let secret_b = bob_waiting
        .process_step3_frame(&frame3)
        .expect("bob step 3 frame succeeds");

    assert_eq!(secret_a.expose(), secret_b.expose());
}

#[test]
fn cpace_kc2_error_display() {
    assert_eq!(
        CpaceError::IdentityGenerator.to_string(),
        "derived generator point is group identity"
    );
    assert_eq!(
        CpaceError::ConfirmationTagMismatch.to_string(),
        "CPace confirmation tag mismatch"
    );
}

#[test]
fn cpace_ephemeral_states_zeroize_scalar() {
    let offer_hash = [OFFER_HASH_FRAME_FILL; OFFER_HASH_SIZE];
    let offer_id = OfferId::from_array([OFFER_ID_FRAME_FILL; OFFER_ID_SIZE]);
    let context =
        standard_pairing_context_v2(&offer_hash, crate::BLE_PROFILE, crate::BLE_CANDIDATE_ID)
            .expect("context succeeds");
    let code = code(SPACED_PAIRING_CODE);
    let alice_random = [FRAME_ALICE_RANDOM_FILL; CPACE_RANDOM_SIZE];

    let (mut alice, _) = CpaceKc2Initiator::new(&code, &context, &offer_id, &alice_random)
        .expect("alice init succeeds");
    assert!(alice.scalar != Scalar::ZERO);
    alice.zeroize();
    assert_eq!(alice.scalar, Scalar::ZERO);
}
