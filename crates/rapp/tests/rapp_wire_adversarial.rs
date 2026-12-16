// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Adversarial input against the public deterministic-CBOR decoder.

use refineid_rapp::{MAX_FRAME_PLAINTEXT, WireError, decode_deterministic_cbor};

const CLAIMED_LARGE_COLLECTION_COUNT: usize = 65_520;
const CLAIMED_LARGE_ARRAY_CBOR: &[u8] = &[0x99, 0xff, 0xf0];
const CLAIMED_LARGE_MAP_CBOR: &[u8] = &[0xb9, 0xff, 0xf0];
const CBOR_SINGLE_ELEMENT_ARRAY_BYTE: u8 = 0x81;
const OVER_LIMIT_NESTING_DEPTH: usize = 10;
const CBOR_NULL_BYTE: u8 = 0xf6;
const CLAIMED_OVERLONG_TEXT_LEN: usize = 4_097;
const CLAIMED_OVERLONG_TEXT_CBOR: &[u8] = &[0x79, 0x10, 0x01];

#[test]
fn public_decoder_rejects_input_larger_than_one_plaintext_frame() {
    let oversized = vec![0_u8; MAX_FRAME_PLAINTEXT + 1];
    assert_eq!(
        decode_deterministic_cbor(&oversized),
        Err(WireError::OversizedPlaintext {
            got: MAX_FRAME_PLAINTEXT + 1,
        })
    );
}

#[test]
fn claimed_array_capacity_is_bounded_by_remaining_input() {
    // Canonical CBOR array length 65,520, with no elements following it.
    assert_eq!(
        decode_deterministic_cbor(CLAIMED_LARGE_ARRAY_CBOR),
        Err(WireError::CollectionTooLarge {
            got: CLAIMED_LARGE_COLLECTION_COUNT,
        })
    );
}

#[test]
fn claimed_map_work_is_bounded_by_remaining_input() {
    // Canonical CBOR map length 65,520, with no key/value pairs following it.
    assert_eq!(
        decode_deterministic_cbor(CLAIMED_LARGE_MAP_CBOR),
        Err(WireError::CollectionTooLarge {
            got: CLAIMED_LARGE_COLLECTION_COUNT,
        })
    );
}

#[test]
fn nested_values_stop_at_the_protocol_depth_limit() {
    let mut nested = vec![CBOR_SINGLE_ELEMENT_ARRAY_BYTE; OVER_LIMIT_NESTING_DEPTH];
    nested.push(CBOR_NULL_BYTE);
    assert_eq!(
        decode_deterministic_cbor(&nested),
        Err(WireError::NestingTooDeep)
    );
}

#[test]
fn text_length_is_rejected_before_payload_allocation() {
    // Canonical CBOR text length 4,097, with no payload following it.
    assert_eq!(
        decode_deterministic_cbor(CLAIMED_OVERLONG_TEXT_CBOR),
        Err(WireError::TextTooLong {
            got: CLAIMED_OVERLONG_TEXT_LEN,
        })
    );
}
