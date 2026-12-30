// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{SFI_EF_COM, SFI_EF_DG1, SFI_EF_DG2, SFI_EF_DG7, Sfi};

/// Reserved value zero (currently selected EF, ISO/IEC 7816-4 section 7.2.2).
const RESERVED_ZERO: u8 = 0x00;
/// Reserved value 31 (ISO/IEC 7816-4 section 7.2.2).
const RESERVED_MAX: u8 = 0x1F;
/// Full byte exceeding the 5-bit SFI range.
const OVERFLOW_BYTE: u8 = 0xFF;
/// Valid EF.DG2 SFI value (ICAO Doc 9303-10 section 4.2).
const DG2_VALUE: u8 = 0x02;

/// Expected `READ BINARY` P1 short-form bytes (ISO/IEC 7816-4 section 7.2.2).
const EXPECTED_P1_DG1: u8 = 0x81;
/// ISO/IEC 7816-4 READ BINARY.
const EXPECTED_P1_DG2: u8 = 0x82;
/// ISO/IEC 7816-4 READ BINARY.
const EXPECTED_P1_DG7: u8 = 0x87;
/// ISO/IEC 7816-4 READ BINARY.
const EXPECTED_P1_COM: u8 = 0x9E;

#[test]
fn sfi_rejects_reserved_and_overflow_values() {
    assert!(Sfi::new(RESERVED_ZERO).is_err());
    assert!(Sfi::new(RESERVED_MAX).is_err());
    assert!(Sfi::new(OVERFLOW_BYTE).is_err());
    assert_eq!(Sfi::new(DG2_VALUE).expect("valid SFI").value(), DG2_VALUE);
}

#[test]
fn sfi_p1_sets_highest_bit() {
    assert_eq!(SFI_EF_DG1.as_p1_short_form(), EXPECTED_P1_DG1);
    assert_eq!(SFI_EF_DG2.as_p1_short_form(), EXPECTED_P1_DG2);
    assert_eq!(SFI_EF_DG7.as_p1_short_form(), EXPECTED_P1_DG7);
    assert_eq!(SFI_EF_COM.as_p1_short_form(), EXPECTED_P1_COM);
}
