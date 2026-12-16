// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Aid, AidError, FileId, Sfi, SfiError};

/// Synthetic seven-byte AID for shape tests; the ASCII value has no
/// protocol meaning, only a valid length.
const TEST_AID: &[u8] = b"testaid";
/// One byte below the minimum AID length.
const TOO_SHORT_AID_LEN: usize = Aid::MIN_LENGTH - 1;
/// One byte above the maximum AID length.
const TOO_LONG_AID_LEN: usize = Aid::MAX_LENGTH + 1;
/// Filler byte for generated length fixtures.
const FILLER: u8 = 0x5A;

#[test]
fn aid_accepts_the_valid_length_range() -> Result<(), AidError> {
    let aid = Aid::from_slice(TEST_AID)?;
    assert_eq!(aid.len(), TEST_AID.len());
    assert!(!aid.is_empty());
    assert_eq!(aid.as_bytes(), TEST_AID);
    // The Display form is the AID bytes as colon-separated hex; here
    // the ASCII fixture `testaid` in its byte spelling.
    assert_eq!(format!("{aid}"), "74:65:73:74:61:69:64");

    assert!(Aid::new(vec![FILLER; Aid::MIN_LENGTH]).is_ok());
    assert!(Aid::new(vec![FILLER; Aid::MAX_LENGTH]).is_ok());
    Ok(())
}

#[test]
fn aid_rejects_out_of_range_lengths() {
    assert!(matches!(
        Aid::new(vec![FILLER; TOO_SHORT_AID_LEN]),
        Err(AidError::LengthOutOfRange {
            got: TOO_SHORT_AID_LEN
        })
    ));
    assert!(matches!(
        Aid::new(vec![FILLER; TOO_LONG_AID_LEN]),
        Err(AidError::LengthOutOfRange {
            got: TOO_LONG_AID_LEN
        })
    ));
    assert!(matches!(
        Aid::new(vec![]),
        Err(AidError::LengthOutOfRange { got: 0 })
    ));
}

#[test]
fn sfi_accepts_the_valid_range() -> Result<(), SfiError> {
    let lowest = Sfi::new(1)?;
    assert_eq!(lowest.value(), 1);
    assert_eq!(lowest.as_p1_short_form(), Sfi::SHORT_FORM_FLAG | 1);

    let highest = Sfi::new(Sfi::MAX)?;
    assert_eq!(highest.as_p1_short_form(), Sfi::SHORT_FORM_FLAG | Sfi::MAX);
    Ok(())
}

#[test]
fn sfi_rejects_zero_and_overflow() {
    assert!(matches!(Sfi::new(0), Err(SfiError::OutOfRange { got: 0 })));
    const ABOVE_MAX: u8 = Sfi::MAX + 1;
    assert!(matches!(
        Sfi::new(ABOVE_MAX),
        Err(SfiError::OutOfRange { got: ABOVE_MAX })
    ));
}

#[test]
fn file_id_round_trips_its_bytes() {
    let fid = FileId::new(*FileId::MF.as_bytes());
    assert_eq!(fid, FileId::MF);
    assert_eq!(fid.as_bytes().len(), FileId::LENGTH);
}
