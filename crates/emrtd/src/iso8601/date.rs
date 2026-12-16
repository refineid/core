// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Validated proleptic Gregorian calendar date and wire parsers.

use core::fmt;

use super::error::Iso8601Error;
use super::wire::{
    DAY_SLICE_END, MONTH_SLICE_END, MRZ_DAY_SLICE_END, MRZ_MONTH_SLICE_END, MRZ_YY_SLICE_END,
    MRZ_YYMMDD_LEN, YEAR_SLICE_END, YYYYMMDD_LEN, check_ascii_digits, parse_u8_digits,
    parse_u16_digits,
};

/// Inclusive lower bound for accepted calendar years.
pub const YEAR_MIN: u16 = 1900;
/// Inclusive upper bound for accepted calendar years.
pub const YEAR_MAX: u16 = 2100;

const CENTURY_MODULUS: u16 = 100;
const MRZ_CENTURY_SPLIT_YY: u8 = 50;
const CENTURY_1900: u16 = 1900;
const CENTURY_2000: u16 = 2000;

const MONTH_MIN: u8 = 1;
const MONTH_MAX: u8 = 12;
const MONTH_FEBRUARY: u8 = 2;
const MONTH_APRIL: u8 = 4;
const MONTH_JUNE: u8 = 6;
const MONTH_SEPTEMBER: u8 = 9;
const MONTH_NOVEMBER: u8 = 11;

const DAYS_IN_LONG_MONTH: u8 = 31;
const DAYS_IN_SHORT_MONTH: u8 = 30;
const DAYS_IN_FEB_COMMON: u8 = 28;
const DAYS_IN_FEB_LEAP: u8 = 29;
const LEAP_DIVISOR_4: u16 = 4;
const LEAP_DIVISOR_100: u16 = 100;
const LEAP_DIVISOR_400: u16 = 400;

/// Validated proleptic Gregorian calendar date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Date {
    year: u16,
    month: u8,
    day: u8,
}

impl Ord for Date {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (self.year, self.month, self.day).cmp(&(other.year, other.month, other.day))
    }
}

impl PartialOrd for Date {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(LEAP_DIVISOR_4) && !year.is_multiple_of(LEAP_DIVISOR_100))
        || year.is_multiple_of(LEAP_DIVISOR_400)
}

const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        MONTH_FEBRUARY => {
            if is_leap_year(year) {
                DAYS_IN_FEB_LEAP
            } else {
                DAYS_IN_FEB_COMMON
            }
        }
        MONTH_APRIL | MONTH_JUNE | MONTH_SEPTEMBER | MONTH_NOVEMBER => DAYS_IN_SHORT_MONTH,
        _ => DAYS_IN_LONG_MONTH,
    }
}

const fn validate_calendar(year: u16, month: u8, day: u8) -> Result<(), Iso8601Error> {
    if year < YEAR_MIN || year > YEAR_MAX {
        return Err(Iso8601Error::YearOutOfRange {
            year,
            min: YEAR_MIN,
            max: YEAR_MAX,
        });
    }
    if month < MONTH_MIN || month > MONTH_MAX {
        return Err(Iso8601Error::MonthOutOfRange { month });
    }
    let max_day = days_in_month(year, month);
    if day < MONTH_MIN || day > max_day {
        return Err(Iso8601Error::DayOutOfRange { day, month, year });
    }
    Ok(())
}

impl Date {
    /// Construct a validated calendar date.
    ///
    /// # Errors
    /// Returns [`Iso8601Error`] when year, month, or day is out of range.
    pub const fn new(year: u16, month: u8, day: u8) -> Result<Self, Iso8601Error> {
        match validate_calendar(year, month, day) {
            Ok(()) => Ok(Self { year, month, day }),
            Err(err) => Err(err),
        }
    }

    /// Parse the ICAO 9303-10 basic date `YYYYMMDD`.
    ///
    /// # Errors
    /// Returns [`Iso8601Error`] on non-digit bytes or invalid calendar dates.
    pub fn from_yyyymmdd(bytes: [u8; YYYYMMDD_LEN]) -> Result<Self, Iso8601Error> {
        const PROD: &str = "YYYYMMDD";
        check_ascii_digits(&bytes, PROD)?;
        let year = parse_u16_digits(&bytes[0..YEAR_SLICE_END]);
        let month = parse_u8_digits(&bytes[YEAR_SLICE_END..MONTH_SLICE_END]);
        let day = parse_u8_digits(&bytes[MONTH_SLICE_END..DAY_SLICE_END]);
        Self::new(year, month, day)
    }

    /// Parse the ICAO 9303-3 MRZ date `YYMMDD`, resolving century via the 50/50
    /// split rule.
    ///
    /// # Errors
    /// Returns [`Iso8601Error`] on non-digit bytes or invalid calendar dates.
    pub fn from_mrz_yymmdd(bytes: [u8; MRZ_YYMMDD_LEN]) -> Result<Self, Iso8601Error> {
        const PROD: &str = "YYMMDD";
        check_ascii_digits(&bytes, PROD)?;
        let yy = parse_u8_digits(&bytes[0..MRZ_YY_SLICE_END]);
        let month = parse_u8_digits(&bytes[MRZ_YY_SLICE_END..MRZ_MONTH_SLICE_END]);
        let day = parse_u8_digits(&bytes[MRZ_MONTH_SLICE_END..MRZ_DAY_SLICE_END]);
        let year = if yy < MRZ_CENTURY_SPLIT_YY {
            CENTURY_2000.saturating_add(u16::from(yy))
        } else {
            CENTURY_1900.saturating_add(u16::from(yy))
        };
        Self::new(year, month, day)
    }

    /// Year component.
    #[must_use]
    pub const fn year(&self) -> u16 {
        self.year
    }

    /// Month component.
    #[must_use]
    pub const fn month(&self) -> u8 {
        self.month
    }

    /// Day component.
    #[must_use]
    pub const fn day(&self) -> u8 {
        self.day
    }

    /// Emit `YYYYMMDD`.
    #[must_use]
    pub fn to_yyyymmdd(&self) -> String {
        format!("{:04}{:02}{:02}", self.year, self.month, self.day)
    }

    /// Emit `YYMMDD` (century stripped).
    #[must_use]
    pub fn to_mrz_yymmdd(&self) -> String {
        format!(
            "{:02}{:02}{:02}",
            self.year % CENTURY_MODULUS,
            self.month,
            self.day
        )
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}
