// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Error types for ISO 8601 construction and wire-format parsing.

use core::fmt;

/// Construction or parse failure for ISO 8601 values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Iso8601Error {
    /// Year outside [`YEAR_MIN`](super::date::YEAR_MIN)..=[`YEAR_MAX`](super::date::YEAR_MAX).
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
