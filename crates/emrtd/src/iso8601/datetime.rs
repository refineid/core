// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Combined ISO 8601 date-time, timezone offset, and canonical union types.

use core::fmt;

use super::date::Date;
use super::error::Iso8601Error;
use super::wire::{
    DAY_SLICE_END, HOUR_SLICE_END, MINUTE_SLICE_END, MONTH_SLICE_END, SECOND_SLICE_END,
    YEAR_SLICE_END, YYYYMMDDHHMMSS_LEN, check_ascii_digits, parse_u8_digits, parse_u16_digits,
};

const HOUR_MAX: u8 = 23;
const MINUTE_MAX: u8 = 59;
const SECOND_MAX: u8 = 60;
const OFFSET_PLUS_HOURS_MAX: u8 = 14;
const OFFSET_MINUS_HOURS_MAX: u8 = 12;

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
