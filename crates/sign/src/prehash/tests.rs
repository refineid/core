// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_digest::{EcdsaPrehash, UnvalidatedDigest};

use super::{DegeneratePrehash, P384PrehashInt};

/// Independent expected NIST P-384 subgroup order width in octets (NIST SP 800-186 section 3.2.1.4).
const EXPECTED_P384_ORDER_BYTES: usize = 48;
/// SHA-1 width used to exercise shorter-than-P-384 prehash left-padding.
const SHORT_20_LEN: usize = 20;
/// SHA-256 width used to exercise shorter-than-P-384 prehash left-padding.
const SHORT_32_LEN: usize = 32;
/// SHA-256 width as `u8` for deterministic test byte ramps.
const SHORT_32_LEN_U8: u8 = 32;
/// P-384 order width as `u8` for deterministic test byte ramps.
const EXPECTED_P384_ORDER_BYTES_U8: u8 = 48;
/// SHA-512 width used to exercise longer-than-P-384 leftmost truncation.
const LONG_64_LEN: usize = 64;
/// SHA-512 width as `u8` for deterministic test byte ramps.
const LONG_64_LEN_U8: u8 = 64;
/// Leading zero pad length when fitting a 32-byte prehash to 48 bytes.
const PAD_32_TO_48: usize = EXPECTED_P384_ORDER_BYTES - SHORT_32_LEN;
/// Leading zero pad length when fitting a 20-byte prehash to 48 bytes.
const PAD_20_TO_48: usize = EXPECTED_P384_ORDER_BYTES - SHORT_20_LEN;
/// Non-zero tail byte placed past the 48-byte truncation boundary.
const TAIL_NONZERO_BYTE: u8 = 0x5A;
/// Pattern byte for a non-degenerate 20-byte prehash.
const PATTERN_BYTE: u8 = 0x3C;

#[test]
fn equal_width_prehash_passes_through_unchanged() {
    let input: Vec<u8> = (0_u8..EXPECTED_P384_ORDER_BYTES_U8).collect();
    let prehash = EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&input))
        .expect("48-byte ramp is valid");
    let fitted = P384PrehashInt::from_ecdsa_prehash(prehash).expect("48-byte ramp fits P-384");
    assert_eq!(fitted.as_bytes().len(), EXPECTED_P384_ORDER_BYTES);
    assert_eq!(fitted.as_bytes().as_slice(), input.as_slice());
}

#[test]
fn shorter_prehash_left_pads_zeros_to_preserve_integer_value() {
    let input_32: Vec<u8> = (1_u8..=SHORT_32_LEN_U8).collect();
    let prehash_32 = EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&input_32))
        .expect("32-byte ramp is valid");
    let fitted_32 = P384PrehashInt::from_ecdsa_prehash(prehash_32).expect("32-byte ramp fits");
    assert!(fitted_32.as_bytes()[..PAD_32_TO_48].iter().all(|&b| b == 0));
    assert_eq!(&fitted_32.as_bytes()[PAD_32_TO_48..], input_32.as_slice());

    let input_20 = [PATTERN_BYTE; SHORT_20_LEN];
    let prehash_20 = EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&input_20))
        .expect("20-byte pattern is valid");
    let fitted_20 = P384PrehashInt::from_ecdsa_prehash(prehash_20).expect("20-byte pattern fits");
    assert!(fitted_20.as_bytes()[..PAD_20_TO_48].iter().all(|&b| b == 0));
    assert_eq!(&fitted_20.as_bytes()[PAD_20_TO_48..], input_20.as_slice());
}

#[test]
fn longer_prehash_retains_leftmost_384_bits() {
    let input: Vec<u8> = (0_u8..LONG_64_LEN_U8).collect();
    let prehash = EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&input))
        .expect("64-byte ramp is valid");
    let fitted = P384PrehashInt::from_ecdsa_prehash(prehash).expect("64-byte ramp fits");
    assert_eq!(
        fitted.as_bytes().as_slice(),
        &input[..EXPECTED_P384_ORDER_BYTES]
    );
}

#[test]
fn longer_prehash_whose_leftmost_48_bytes_are_degenerate_is_rejected() {
    let mut zero_prefix = [0_u8; LONG_64_LEN];
    zero_prefix[EXPECTED_P384_ORDER_BYTES] = TAIL_NONZERO_BYTE;
    let prehash = EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&zero_prefix))
        .expect("full 64-byte slice is not degenerate before truncation");
    assert_eq!(
        P384PrehashInt::from_ecdsa_prehash(prehash),
        Err(DegeneratePrehash)
    );

    let mut ones_prefix = [u8::MAX; LONG_64_LEN];
    ones_prefix[EXPECTED_P384_ORDER_BYTES] = TAIL_NONZERO_BYTE;
    let prehash_ones = EcdsaPrehash::from_unvalidated(UnvalidatedDigest::new(&ones_prefix))
        .expect("full 64-byte slice with non-FF tail is not degenerate before truncation");
    assert_eq!(
        P384PrehashInt::from_ecdsa_prehash(prehash_ones),
        Err(DegeneratePrehash)
    );
}
