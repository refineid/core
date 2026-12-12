// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ISO 8601-1:2019 calendar date and timestamp storage plus ICAO 9303 eMRTD
//! wire-format parsers and role wrappers (`DateOfBirth`, `IssueDate`,
//! `MrzDate`, `PersonalisationTime`).

use core::fmt;

/// Inclusive lower bound for accepted calendar years.
pub const YEAR_MIN: u16 = 1900;
/// Inclusive upper bound for accepted calendar years.
pub const YEAR_MAX: u16 = 2100;

/// Fixed byte length of `YYYYMMDD` wire dates (DG11 / DG12).
pub const YYYYMMDD_LEN: usize = 8;
/// Fixed byte length of `YYMMDD` MRZ wire dates (DG1).
pub const MRZ_YYMMDD_LEN: usize = 6;
/// Fixed byte length of `YYYYMMDDhhmmss` timestamps (DG12 personalisation).
pub const YYYYMMDDHHMMSS_LEN: usize = 14;

const DECIMAL_RADIX_U8: u8 = 10;
const DECIMAL_RADIX_U16: u16 = 10;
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

const HOUR_MAX: u8 = 23;
const MINUTE_MAX: u8 = 59;
const SECOND_MAX: u8 = 60;
const OFFSET_PLUS_HOURS_MAX: u8 = 14;
const OFFSET_MINUS_HOURS_MAX: u8 = 12;

const YEAR_SLICE_END: usize = 4;
const MONTH_SLICE_END: usize = 6;
const DAY_SLICE_END: usize = 8;
const HOUR_SLICE_END: usize = 10;
const MINUTE_SLICE_END: usize = 12;
const SECOND_SLICE_END: usize = 14;
const MRZ_YY_SLICE_END: usize = 2;
const MRZ_MONTH_SLICE_END: usize = 4;
const MRZ_DAY_SLICE_END: usize = 6;

/// Canonical ISO 8601 value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Iso8601 {
    /// Calendar date (`YYYY-MM-DD`).
    Date(Date),
    /// Date + time + offset (`YYYY-MM-DDTHH:MM:SS[Z|±HH:MM]`).
    DateTime(DateTime),
}

impl fmt::Display for Iso8601 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Date(d) => d.fmt(f),
            Self::DateTime(dt) => dt.fmt(f),
        }
    }
}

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

/// Validated calendar date + wall-clock time + timezone designator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateTime {
    date: Date,
    hour: u8,
    minute: u8,
    second: u8,
    offset: TimeOffset,
}

/// Timezone designator paired with a [`DateTime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeOffset {
    /// Naive local timestamp (no zone designator on the wire).
    Unspecified,
    /// Coordinated Universal Time (`Z`).
    Utc,
    /// East of UTC (`+HH:MM`).
    Plus {
        /// Hours east of UTC.
        hours: u8,
        /// Minutes component.
        minutes: u8,
    },
    /// West of UTC (`-HH:MM`).
    Minus {
        /// Hours west of UTC.
        hours: u8,
        /// Minutes component.
        minutes: u8,
    },
}

/// Construction or parse failure for ISO 8601 values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Iso8601Error {
    /// Year outside [`YEAR_MIN`]..=[`YEAR_MAX`].
    YearOutOfRange {
        /// Offending year.
        year: u16,
        /// Inclusive lower bound.
        min: u16,
        /// Inclusive upper bound.
        max: u16,
    },
    /// Month outside 1..=12.
    MonthOutOfRange {
        /// Offending month.
        month: u8,
    },
    /// Day outside the valid range for `(year, month)`.
    DayOutOfRange {
        /// Offending day.
        day: u8,
        /// Month context.
        month: u8,
        /// Year context.
        year: u16,
    },
    /// Hour outside 0..=23.
    HourOutOfRange {
        /// Offending hour.
        hour: u8,
    },
    /// Minute outside 0..=59.
    MinuteOutOfRange {
        /// Offending minute.
        minute: u8,
    },
    /// Second outside 0..=60.
    SecondOutOfRange {
        /// Offending second.
        second: u8,
    },
    /// Timezone offset hour out of bounds.
    OffsetHoursOutOfRange {
        /// Offending offset hour.
        hours: u8,
    },
    /// Timezone offset minute out of bounds.
    OffsetMinutesOutOfRange {
        /// Offending offset minute.
        minutes: u8,
    },
    /// Input contained a non-digit byte for a numeric wire production.
    ParseChars {
        /// Production name (for example `YYYYMMDD`).
        production: &'static str,
        /// Zero-based offending byte index.
        at: usize,
    },
}

impl fmt::Display for Iso8601Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::YearOutOfRange { year, min, max } => {
                write!(f, "year {year} outside {min}..={max}")
            }
            Self::MonthOutOfRange { month } => write!(f, "month {month} out of range"),
            Self::DayOutOfRange { day, month, year } => {
                write!(f, "day {day} outside valid range for {year:04}-{month:02}")
            }
            Self::HourOutOfRange { hour } => write!(f, "hour {hour} out of range"),
            Self::MinuteOutOfRange { minute } => write!(f, "minute {minute} out of range"),
            Self::SecondOutOfRange { second } => write!(f, "second {second} out of range"),
            Self::OffsetHoursOutOfRange { hours } => {
                write!(f, "offset hours {hours} out of range")
            }
            Self::OffsetMinutesOutOfRange { minutes } => {
                write!(f, "offset minutes {minutes} out of range")
            }
            Self::ParseChars { production, at } => {
                write!(
                    f,
                    "{production}: byte at index {at} is outside the production's character class"
                )
            }
        }
    }
}

impl core::error::Error for Iso8601Error {}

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

const fn validate_offset(offset: TimeOffset) -> Result<(), Iso8601Error> {
    match offset {
        TimeOffset::Unspecified | TimeOffset::Utc => Ok(()),
        TimeOffset::Plus { hours, minutes } => {
            if hours > OFFSET_PLUS_HOURS_MAX {
                return Err(Iso8601Error::OffsetHoursOutOfRange { hours });
            }
            if minutes > MINUTE_MAX {
                return Err(Iso8601Error::OffsetMinutesOutOfRange { minutes });
            }
            Ok(())
        }
        TimeOffset::Minus { hours, minutes } => {
            if hours > OFFSET_MINUS_HOURS_MAX {
                return Err(Iso8601Error::OffsetHoursOutOfRange { hours });
            }
            if minutes > MINUTE_MAX {
                return Err(Iso8601Error::OffsetMinutesOutOfRange { minutes });
            }
            Ok(())
        }
    }
}

fn check_ascii_digits(bytes: &[u8], production: &'static str) -> Result<(), Iso8601Error> {
    for (at, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_digit() {
            return Err(Iso8601Error::ParseChars { production, at });
        }
    }
    Ok(())
}

fn parse_u8_digits(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0_u8, |acc, &b| {
        acc.saturating_mul(DECIMAL_RADIX_U8)
            .saturating_add(b.saturating_sub(b'0'))
    })
}

fn parse_u16_digits(bytes: &[u8]) -> u16 {
    bytes.iter().fold(0_u16, |acc, &b| {
        acc.saturating_mul(DECIMAL_RADIX_U16)
            .saturating_add(u16::from(b.saturating_sub(b'0')))
    })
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

impl DateTime {
    /// Construct a validated date-time.
    ///
    /// # Errors
    /// Returns [`Iso8601Error`] when any time or offset component is invalid.
    pub const fn new(
        date: Date,
        hour: u8,
        minute: u8,
        second: u8,
        offset: TimeOffset,
    ) -> Result<Self, Iso8601Error> {
        if hour > HOUR_MAX {
            return Err(Iso8601Error::HourOutOfRange { hour });
        }
        if minute > MINUTE_MAX {
            return Err(Iso8601Error::MinuteOutOfRange { minute });
        }
        if second > SECOND_MAX {
            return Err(Iso8601Error::SecondOutOfRange { second });
        }
        if let Err(err) = validate_offset(offset) {
            return Err(err);
        }
        Ok(Self {
            date,
            hour,
            minute,
            second,
            offset,
        })
    }

    /// Parse the ICAO 9303-10 `YYYYMMDDhhmmss` naive timestamp.
    ///
    /// # Errors
    /// Returns [`Iso8601Error`] on non-digit bytes or invalid date/time fields.
    pub fn from_yyyymmddhhmmss(bytes: [u8; YYYYMMDDHHMMSS_LEN]) -> Result<Self, Iso8601Error> {
        const PROD: &str = "YYYYMMDDhhmmss";
        check_ascii_digits(&bytes, PROD)?;
        let year = parse_u16_digits(&bytes[0..YEAR_SLICE_END]);
        let month = parse_u8_digits(&bytes[YEAR_SLICE_END..MONTH_SLICE_END]);
        let day = parse_u8_digits(&bytes[MONTH_SLICE_END..DAY_SLICE_END]);
        let hour = parse_u8_digits(&bytes[DAY_SLICE_END..HOUR_SLICE_END]);
        let minute = parse_u8_digits(&bytes[HOUR_SLICE_END..MINUTE_SLICE_END]);
        let second = parse_u8_digits(&bytes[MINUTE_SLICE_END..SECOND_SLICE_END]);
        let date = Date::new(year, month, day)?;
        Self::new(date, hour, minute, second, TimeOffset::Unspecified)
    }

    /// Calendar date portion.
    #[must_use]
    pub const fn date(&self) -> Date {
        self.date
    }
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}T{:02}:{:02}:{:02}",
            self.date, self.hour, self.minute, self.second
        )?;
        match self.offset {
            TimeOffset::Unspecified => Ok(()),
            TimeOffset::Utc => f.write_str("Z"),
            TimeOffset::Plus { hours, minutes } => write!(f, "+{hours:02}:{minutes:02}"),
            TimeOffset::Minus { hours, minutes } => write!(f, "-{hours:02}:{minutes:02}"),
        }
    }
}

/// Holder date of birth (DG11 tag `5F 2B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateOfBirth(Date);

impl DateOfBirth {
    /// Construct from validated calendar components.
    ///
    /// # Errors
    /// See [`Date::new`].
    pub const fn from_calendar(year: u16, month: u8, day: u8) -> Result<Self, Iso8601Error> {
        match Date::new(year, month, day) {
            Ok(date) => Ok(Self(date)),
            Err(err) => Err(err),
        }
    }

    /// Parse the ICAO 9303-10 `YYYYMMDD` wire form.
    ///
    /// # Errors
    /// See [`Date::from_yyyymmdd`].
    pub fn from_yyyymmdd(bytes: [u8; YYYYMMDD_LEN]) -> Result<Self, Iso8601Error> {
        Date::from_yyyymmdd(bytes).map(Self)
    }

    /// Borrow the underlying validated calendar [`Date`].
    #[must_use]
    pub const fn date(&self) -> &Date {
        &self.0
    }
}

impl fmt::Display for DateOfBirth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Document issue date (DG12 tag `5F 26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IssueDate(Date);

impl IssueDate {
    /// Construct from validated calendar components.
    ///
    /// # Errors
    /// See [`Date::new`].
    pub const fn from_calendar(year: u16, month: u8, day: u8) -> Result<Self, Iso8601Error> {
        match Date::new(year, month, day) {
            Ok(date) => Ok(Self(date)),
            Err(err) => Err(err),
        }
    }

    /// Parse the ICAO 9303-10 `YYYYMMDD` wire form.
    ///
    /// # Errors
    /// See [`Date::from_yyyymmdd`].
    pub fn from_yyyymmdd(bytes: [u8; YYYYMMDD_LEN]) -> Result<Self, Iso8601Error> {
        Date::from_yyyymmdd(bytes).map(Self)
    }

    /// Borrow the underlying validated calendar [`Date`].
    #[must_use]
    pub const fn date(&self) -> &Date {
        &self.0
    }
}

impl fmt::Display for IssueDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Century-resolved MRZ calendar date (DG1 birth or expiry date).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MrzDate(Date);

impl MrzDate {
    /// Parse the MRZ `YYMMDD` wire form.
    ///
    /// # Errors
    /// See [`Date::from_mrz_yymmdd`].
    pub fn from_mrz_yymmdd(bytes: [u8; MRZ_YYMMDD_LEN]) -> Result<Self, Iso8601Error> {
        Date::from_mrz_yymmdd(bytes).map(Self)
    }

    /// Construct from validated calendar components.
    ///
    /// # Errors
    /// See [`Date::new`].
    pub const fn from_calendar(year: u16, month: u8, day: u8) -> Result<Self, Iso8601Error> {
        match Date::new(year, month, day) {
            Ok(date) => Ok(Self(date)),
            Err(err) => Err(err),
        }
    }

    /// Borrow the underlying validated calendar [`Date`].
    #[must_use]
    pub const fn date(&self) -> &Date {
        &self.0
    }

    /// Emit the on-card 6-digit `YYMMDD` wire form.
    #[must_use]
    pub fn to_mrz_yymmdd(&self) -> String {
        self.0.to_mrz_yymmdd()
    }
}

impl fmt::Display for MrzDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Document personalisation timestamp (DG12 tag `5F 55`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PersonalisationTime(DateTime);

impl PersonalisationTime {
    /// Parse the 14-digit `YYYYMMDDhhmmss` wire form.
    ///
    /// # Errors
    /// See [`DateTime::from_yyyymmddhhmmss`].
    pub fn from_yyyymmddhhmmss(bytes: [u8; YYYYMMDDHHMMSS_LEN]) -> Result<Self, Iso8601Error> {
        DateTime::from_yyyymmddhhmmss(bytes).map(Self)
    }

    /// Borrow the underlying validated [`DateTime`].
    #[must_use]
    pub const fn datetime(&self) -> &DateTime {
        &self.0
    }
}

impl fmt::Display for PersonalisationTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::{DateOfBirth, Iso8601Error, IssueDate, MrzDate, PersonalisationTime};

    #[test]
    fn wire_dates_parse_and_render_canonically() {
        let dob = DateOfBirth::from_yyyymmdd(*b"19850714").expect("dob");
        assert_eq!(dob.to_string(), "1985-07-14");
        let mrz = MrzDate::from_mrz_yymmdd(*b"850714").expect("mrz");
        assert_eq!(mrz.date(), dob.date());
        assert_eq!(mrz.to_mrz_yymmdd(), "850714");
        let expiry = MrzDate::from_mrz_yymmdd(*b"310228").expect("expiry");
        assert_eq!(expiry.to_string(), "2031-02-28");
        let issued = IssueDate::from_yyyymmdd(*b"20260115").expect("issue");
        assert_eq!(issued.to_string(), "2026-01-15");
        let pt = PersonalisationTime::from_yyyymmddhhmmss(*b"20260115093045").expect("pt");
        assert_eq!(pt.to_string(), "2026-01-15T09:30:45");
    }

    #[test]
    fn leap_year_validation_rejects_non_leap_feb29() {
        assert!(DateOfBirth::from_yyyymmdd(*b"20240229").is_ok());
        assert!(matches!(
            DateOfBirth::from_yyyymmdd(*b"20250229"),
            Err(Iso8601Error::DayOutOfRange { .. })
        ));
    }
}
