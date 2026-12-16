// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Shared ASCII digit wire-format constants and parsing helpers.

use super::error::Iso8601Error;

/// Fixed byte length of `YYYYMMDD` wire dates (DG11 / DG12).
pub const YYYYMMDD_LEN: usize = 8;
/// Fixed byte length of `YYMMDD` MRZ wire dates (DG1).
pub const MRZ_YYMMDD_LEN: usize = 6;
/// Fixed byte length of `YYYYMMDDhhmmss` timestamps (DG12 personalisation).
pub const YYYYMMDDHHMMSS_LEN: usize = 14;

const DECIMAL_RADIX_U8: u8 = 10;
const DECIMAL_RADIX_U16: u16 = 10;

pub(super) const YEAR_SLICE_END: usize = 4;
pub(super) const MONTH_SLICE_END: usize = 6;
pub(super) const DAY_SLICE_END: usize = 8;
pub(super) const HOUR_SLICE_END: usize = 10;
pub(super) const MINUTE_SLICE_END: usize = 12;
pub(super) const SECOND_SLICE_END: usize = 14;
pub(super) const MRZ_YY_SLICE_END: usize = 2;
pub(super) const MRZ_MONTH_SLICE_END: usize = 4;
pub(super) const MRZ_DAY_SLICE_END: usize = 6;

pub(super) fn check_ascii_digits(
    bytes: &[u8],
    production: &'static str,
) -> Result<(), Iso8601Error> {
    for (at, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_digit() {
            return Err(Iso8601Error::ParseChars { production, at });
        }
    }
    Ok(())
}

pub(super) fn parse_u8_digits(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0_u8, |acc, &b| {
        acc.saturating_mul(DECIMAL_RADIX_U8)
            .saturating_add(b.saturating_sub(b'0'))
    })
}

pub(super) fn parse_u16_digits(bytes: &[u8]) -> u16 {
    bytes.iter().fold(0_u16, |acc, &b| {
        acc.saturating_mul(DECIMAL_RADIX_U16)
            .saturating_add(u16::from(b.saturating_sub(b'0')))
    })
}
