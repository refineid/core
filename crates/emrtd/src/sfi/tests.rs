// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{SFI_EF_COM, SFI_EF_DG1, SFI_EF_DG2, SFI_EF_DG7, Sfi};

const FULL_MASK_INPUT: u8 = 0xFF;
const FULL_MASK_EXPECTED: u8 = 0x1F;
const DG2_RAW: u8 = 0x02;

const EXPECTED_P1_DG1: u8 = 0x81;
const EXPECTED_P1_DG2: u8 = 0x82;
const EXPECTED_P1_DG7: u8 = 0x87;
const EXPECTED_P1_COM: u8 = 0x9E;

#[test]
fn sfi_masks_to_five_bits() {
    assert_eq!(Sfi::new(FULL_MASK_INPUT).raw(), FULL_MASK_EXPECTED);
    assert_eq!(Sfi::new(DG2_RAW).raw(), DG2_RAW);
}

#[test]
fn sfi_p1_sets_highest_bit() {
    assert_eq!(SFI_EF_DG1.p1_for_read_binary(), EXPECTED_P1_DG1);
    assert_eq!(SFI_EF_DG2.p1_for_read_binary(), EXPECTED_P1_DG2);
    assert_eq!(SFI_EF_DG7.p1_for_read_binary(), EXPECTED_P1_DG7);
    assert_eq!(SFI_EF_COM.p1_for_read_binary(), EXPECTED_P1_COM);
}
