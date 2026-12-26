// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CPACE_POINT_SIZE, CPACE_RANDOM_SIZE, CPACE_STEP2_MSG_SIZE, CpaceKc2Initiator,
    CpaceKc2Responder, OfferId, PairingCode, calculate_generator_kc2, calculate_isk,
    calculate_transcript_hash_v2, derive_kc2_keys, generator_string, lv_cat, prepend_len,
    sample_scalar_wide, standard_pairing_context_v2,
};
use crate::OFFER_ID_SIZE;
use curve25519_dalek::{RistrettoPoint, Scalar, ristretto::CompressedRistretto, traits::Identity};
use sha2::{Digest, Sha512};

const APPENDIX_A_PREPEND_INPUT: &[u8] = b"1234";
const APPENDIX_A_LV_CAT_INPUTS: &[&[u8]] = &[APPENDIX_A_PREPEND_INPUT, b"5", b"", b"678"];
const EXPECTED_EMPTY_PREPEND_LEN: &[u8] = &[0x00];
const EXPECTED_FOUR_BYTE_PREPEND_LEN: &[u8] = &[0x04, 0x31, 0x32, 0x33, 0x34];
const EXPECTED_LV_CAT_BYTES: &[u8] = &[
    0x04, 0x31, 0x32, 0x33, 0x34, 0x01, 0x35, 0x00, 0x03, 0x36, 0x37, 0x38,
];

const APPENDIX_B3_CI: &[u8] = &[
    0x0b, 0x41, 0x5f, 0x69, 0x6e, 0x69, 0x74, 0x69, 0x61, 0x74, 0x6f, 0x72, 0x0b, 0x42, 0x5f, 0x72,
    0x65, 0x73, 0x70, 0x6f, 0x6e, 0x64, 0x65, 0x72,
];
const APPENDIX_B3_SID: &[u8] = &[
    0x7e, 0x4b, 0x47, 0x91, 0xd6, 0xa8, 0xef, 0x01, 0x9b, 0x93, 0x6c, 0x79, 0xfb, 0x7f, 0x2c, 0x57,
];
const SHA512_BLOCK_SIZE: usize = 128;
const SHA512_DIGEST_SIZE: usize = 64;
const APPENDIX_B3_GEN_STR_LEN: usize = 170;
const PREFIX_CHECK_LEN: usize = 8;
const ISK_SUFFIX_OFFSET: usize = 56;
const EXPECTED_HASH_PREFIX: &[u8] = &[0xda, 0x6d, 0x3d, 0xdc, 0x88, 0x02, 0xfc, 0xa9];
const EXPECTED_G: [u8; CPACE_POINT_SIZE] = [
    0x22, 0x2b, 0x6b, 0x19, 0x5f, 0xe8, 0x4b, 0x16, 0x52, 0xba, 0xdb, 0x6f, 0x6a, 0x3a, 0xe3, 0xd2,
    0x43, 0x41, 0xe7, 0x30, 0x69, 0x67, 0xf0, 0xb8, 0x11, 0x5b, 0x40, 0xd5, 0x69, 0x8c, 0x7e, 0x56,
];
const APPENDIX_B3_YA_SCALAR: [u8; CPACE_POINT_SIZE] = [
    0xda, 0x3d, 0x23, 0x70, 0x0a, 0x9e, 0x56, 0x99, 0x25, 0x8a, 0xef, 0x94, 0xdc, 0x06, 0x0d, 0xfd,
    0xa5, 0xeb, 0xb6, 0x1f, 0x02, 0xa5, 0xea, 0x77, 0xfa, 0xd5, 0x3f, 0x4f, 0xf0, 0x97, 0x6d, 0x08,
];
const EXPECTED_YA: [u8; CPACE_POINT_SIZE] = [
    0xd6, 0xba, 0xc4, 0x80, 0xf2, 0xc3, 0x86, 0xc3, 0x94, 0xef, 0xc7, 0xc4, 0x7a, 0xdb, 0x99, 0x25,
    0xdc, 0xd2, 0x63, 0x0b, 0x64, 0xf2, 0x40, 0xc5, 0x0f, 0x8d, 0x0e, 0xec, 0x48, 0x2b, 0x91, 0x57,
];
const APPENDIX_B3_YB_SCALAR: [u8; CPACE_POINT_SIZE] = [
    0xd2, 0x31, 0x6b, 0x45, 0x47, 0x18, 0xc3, 0x53, 0x62, 0xd8, 0x3d, 0x69, 0xdf, 0x63, 0x20, 0xf3,
    0x85, 0x78, 0xed, 0x59, 0x84, 0x65, 0x14, 0x35, 0xe2, 0x94, 0x97, 0x62, 0xd9, 0x00, 0xb8, 0x0d,
];
const EXPECTED_YB: [u8; CPACE_POINT_SIZE] = [
    0x3e, 0xa7, 0xe0, 0xb1, 0x95, 0x60, 0xd7, 0xc0, 0xb0, 0xf5, 0x73, 0x4f, 0x63, 0xb9, 0x55, 0x28,
    0x6d, 0xfa, 0x82, 0x32, 0xb5, 0xeb, 0xe6, 0x33, 0x24, 0xe2, 0xd9, 0xe7, 0x43, 0x3f, 0x72, 0x58,
];
const EXPECTED_K: [u8; CPACE_POINT_SIZE] = [
    0x80, 0xb6, 0x9a, 0x8a, 0x76, 0x45, 0x7a, 0xb6, 0xa4, 0xd7, 0xf8, 0x87, 0xa4, 0xbf, 0x6b, 0x55,
    0xa2, 0xf8, 0x0a, 0xc1, 0x9c, 0x33, 0x3f, 0x91, 0x7a, 0x05, 0xfc, 0x98, 0x87, 0xc8, 0xb4, 0x0f,
];
const EXPECTED_ISK_PREFIX: &[u8] = &[0xb6, 0x9e, 0xff, 0xbf, 0x61, 0xb5, 0x1d, 0x56];
const EXPECTED_ISK_SUFFIX: &[u8] = &[0x3f, 0xa2, 0x06, 0x8a, 0xf7, 0x90, 0x04, 0x47];

const OFFER_HASH_SIZE: usize = 32;
const GOLDEN_RANDOM_A_FILL: u8 = 0x55;
const GOLDEN_RANDOM_B_FILL: u8 = 0x66;

fn code(text: &str) -> PairingCode {
    PairingCode::parse(text).expect("a valid pairing code")
}

#[test]
fn cpace_draft_appendix_a_utility_functions() {
    // Appendix A.1.2: prepend_len(b"") -> 00
    assert_eq!(prepend_len(b""), EXPECTED_EMPTY_PREPEND_LEN);
    // prepend_len(b"1234") -> 0431323334
    assert_eq!(
        prepend_len(APPENDIX_A_PREPEND_INPUT),
        EXPECTED_FOUR_BYTE_PREPEND_LEN
    );

    // Appendix A.1.4: lv_cat(b"1234", b"5", b"", b"678") -> 043132333401350003363738
    let cat = lv_cat(APPENDIX_A_LV_CAT_INPUTS);
    assert_eq!(cat, EXPECTED_LV_CAT_BYTES);
}

#[test]
fn cpace_draft_appendix_b3_official_test_vector() {
    // draft-irtf-cfrg-cpace-21 Appendix B.3 (CPACE-RISTR255-SHA512)
    let prs = b"Password";
    let dsi = b"CPaceRistretto255";

    let gen_str = generator_string(dsi, prs, APPENDIX_B3_CI, APPENDIX_B3_SID, SHA512_BLOCK_SIZE);
    assert_eq!(gen_str.len(), APPENDIX_B3_GEN_STR_LEN);

    let mut hasher = Sha512::new();
    hasher.update(&gen_str);
    let gen_str_hash: [u8; SHA512_DIGEST_SIZE] = hasher.finalize().into();
    assert_eq!(&gen_str_hash[..PREFIX_CHECK_LEN], EXPECTED_HASH_PREFIX);

    let g = RistrettoPoint::from_uniform_bytes(&gen_str_hash);
    let encoded_g = g.compress().to_bytes();
    assert_eq!(encoded_g, EXPECTED_G);

    // Party A scalar and public point
    let ya = Scalar::from_canonical_bytes(APPENDIX_B3_YA_SCALAR).expect("canonical scalar");
    let ya_point = g * ya;
    let ya_public = ya_point.compress().to_bytes();
    assert_eq!(ya_public, EXPECTED_YA);

    // Party B scalar and public point
    let yb = Scalar::from_canonical_bytes(APPENDIX_B3_YB_SCALAR).expect("canonical scalar");
    let yb_point = g * yb;
    let yb_public = yb_point.compress().to_bytes();
    assert_eq!(yb_public, EXPECTED_YB);

    // Shared point K
    let k_a = (CompressedRistretto(yb_public).decompress().expect("valid") * ya)
        .compress()
        .to_bytes();
    let k_b = (CompressedRistretto(ya_public).decompress().expect("valid") * yb)
        .compress()
        .to_bytes();
    assert_eq!(k_a, k_b);
    assert_eq!(k_a, EXPECTED_K);

    // ISK derivation
    let ada = b"ADa";
    let adb = b"ADb";
    let isk = calculate_isk(APPENDIX_B3_SID, &k_a, &ya_public, ada, &yb_public, adb);
    assert_eq!(&isk[..PREFIX_CHECK_LEN], EXPECTED_ISK_PREFIX);
    assert_eq!(&isk[ISK_SUFFIX_OFFSET..], EXPECTED_ISK_SUFFIX);
}

#[test]
fn cpace_kc2_golden_synthetic_vectors() {
    let code = code("7KX4M9");
    let sid_bytes = hex::decode("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f")
        .expect("valid hex");
    let offer_hash_bytes: [u8; OFFER_HASH_SIZE] =
        hex::decode("303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f")
            .expect("valid hex")
            .try_into()
            .expect("offer hash is 32 bytes");

    let sid_array: [u8; OFFER_ID_SIZE] = sid_bytes.as_slice().try_into().expect("sid is 32 bytes");
    let offer_id = OfferId::from_array(sid_array);

    // 1. Context C, whose BLE length RAPP v26.12.26 section 6.1.1 states.
    const BLE_CONTEXT_LENGTH: usize = 178;
    let context = standard_pairing_context_v2(
        &offer_hash_bytes,
        crate::BLE_PROFILE,
        crate::BLE_CANDIDATE_ID,
    )
    .expect("context cbor");
    assert_eq!(context.len(), BLE_CONTEXT_LENGTH);
    let expected_context_hex = concat!(
        "8874726170702d70616972696e672d636f6e7465787483181a0c181a784543504143452d5249535452",
        "3235352d5348413531322d524150502d4b4332202b204e6f6973655f585870736b335f3235353139",
        "5f436861436861506f6c795f5348413531327466692e726566696e6569642e726170702e626c6563",
        "626c655820303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f697265",
        "7175657374657269637573746f6469616e"
    );
    assert_eq!(hex::encode(&context), expected_context_hex);

    // 2. Generator G (32 bytes)
    let g = calculate_generator_kc2(code.as_prs(), &context, &sid_bytes)
        .expect("generator computation");
    assert!(g != RistrettoPoint::identity());
    let g_bytes = g.compress().to_bytes();
    assert_eq!(
        hex::encode(g_bytes),
        "4eec638db36705fdd99ad10405dd02ad89d4750cfe4b2ec6615d3b72b9c15a16"
    );

    // 3. Option B Scalars: 64 repeated bytes
    let random_a = [GOLDEN_RANDOM_A_FILL; CPACE_RANDOM_SIZE];
    let random_b = [GOLDEN_RANDOM_B_FILL; CPACE_RANDOM_SIZE];

    let scalar_a = sample_scalar_wide(&random_a).expect("scalar A");
    assert_eq!(
        hex::encode(scalar_a.as_bytes()),
        "4ff685e0a9d1b2fe09107fae2c074f4c773fa7b2f07bf944bf886529096b8806"
    );

    let scalar_b = sample_scalar_wide(&random_b).expect("scalar B");
    assert_eq!(
        hex::encode(scalar_b.as_bytes()),
        "0006d881f4d3680e83d49bf6423e9fb9284c62d620fbc452b23de06471807001"
    );

    // 4. Step 1: Initiator computes Y_A (32 bytes)
    let (alice, msg1) =
        CpaceKc2Initiator::new(&code, &context, &offer_id, &random_a).expect("alice init succeeds");
    assert_eq!(
        hex::encode(msg1),
        "c6e59a2ad3e7d44569d6653de58bfe7b8c1ba9e6b9a9f82db861839dd3c0e61c"
    );

    // 5. Step 2: Responder processes Y_A and outputs Y_B || T_B (64 bytes)
    let (msg2, bob_waiting) =
        CpaceKc2Responder::process_step1(&code, &context, &offer_id, &msg1, &random_b)
            .expect("bob step1 succeeds");
    assert_eq!(msg2.len(), CPACE_STEP2_MSG_SIZE);
    assert_eq!(
        hex::encode(&msg2[..CPACE_POINT_SIZE]),
        "be275403d7e04b846f404128b9e67fedeb0f6bdc42c7a4403b925e34adc2a77b"
    );
    assert_eq!(
        hex::encode(&msg2[CPACE_POINT_SIZE..]),
        "b954fe6848b1151c8640dee4761910ed4446f12a341ea71fccd7518648255c98"
    );

    // 6. Step 3: Initiator verifies T_B and outputs T_A (32 bytes) + PSK
    let (msg3, alice_secret) = alice.process_step2(&msg2).expect("alice step2 succeeds");
    assert_eq!(
        hex::encode(msg3),
        "3ad7af5788ae9ff8f414734435844d750e51183b11ba6a36d072a84562b4de80"
    );
    assert_eq!(
        hex::encode(alice_secret.expose()),
        "a75e03366b2c59a1e80e18db9adcb05f74a29d4ea94b1417e8431b88f05ad195"
    );

    // 7. Responder verifies T_A and completes with PSK
    let bob_secret = bob_waiting
        .process_step3(&msg3)
        .expect("bob step3 succeeds");
    assert_eq!(
        hex::encode(bob_secret.expose()),
        "a75e03366b2c59a1e80e18db9adcb05f74a29d4ea94b1417e8431b88f05ad195"
    );
    assert_eq!(alice_secret.expose(), bob_secret.expose());

    // 8. Verify all published intermediate cryptographic values
    let yb_arr: [u8; CPACE_POINT_SIZE] = msg2[..CPACE_POINT_SIZE]
        .try_into()
        .expect("msg2 yb slice is 32 bytes");
    let ya_point = g * scalar_a;
    assert_eq!(ya_point.compress().to_bytes(), msg1);
    let yb_point = g * scalar_b;
    assert_eq!(yb_point.compress().to_bytes(), yb_arr);
    let k_point = yb_point * scalar_a;
    assert_eq!(ya_point * scalar_b, k_point);
    assert_eq!(
        hex::encode(k_point.compress().to_bytes()),
        "6cba1e859e0e4915633e77f59eaf6cb3689fc2a69bb78c2588a06a7e23145705"
    );

    let isk = calculate_isk(
        &sid_bytes,
        &k_point.compress().to_bytes(),
        &msg1,
        &[],
        &yb_arr,
        &[],
    );
    assert_eq!(
        hex::encode(isk),
        "8f78fc276b88045bf9a1e80169bf4d73da4254496975ee5885908369117ea42a62b60de15743d1c32f96b95f31aaa9a6c19a6b9a892931ecf0173b4c4db87c1b"
    );

    let th = calculate_transcript_hash_v2(&sid_bytes, &context, &msg1, &yb_arr);
    assert_eq!(
        hex::encode(th),
        "c33da8287601ca2baa7f34238bf3cb53ac82336e22be25ff30ce160a5c632a4cb18b35a156f8d737b1793467fde4eda7159ff23b2392b066cdb066645a132806"
    );

    let keys = derive_kc2_keys(&isk, &th);
    assert_eq!(
        hex::encode(keys.prk()),
        "b13c01b95c118cc155ee3c1eccac23e1e8d79d33bfd3863e655a614a283f8e210f9c93a63d4b9cf63ee686e63140a540d3301da9df8e9e716fa7eaf84ec233e2"
    );
    assert_eq!(
        hex::encode(keys.psk()),
        "a75e03366b2c59a1e80e18db9adcb05f74a29d4ea94b1417e8431b88f05ad195"
    );
    assert_eq!(
        hex::encode(keys.k_a()),
        "27eb68071077e1aff20d50e9d32728d56209efd0a7f64e06d150557c468d5bca"
    );
    assert_eq!(
        hex::encode(keys.k_b()),
        "817de82de201e5d5f75172b8e0d3c1be14b335cbf35b8baf2cad7475bb014d5e"
    );
    assert_eq!(
        hex::encode(keys.tag_a()),
        "3ad7af5788ae9ff8f414734435844d750e51183b11ba6a36d072a84562b4de80"
    );
    assert_eq!(
        hex::encode(keys.tag_b()),
        "b954fe6848b1151c8640dee4761910ed4446f12a341ea71fccd7518648255c98"
    );
}
