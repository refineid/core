// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The build number `B` of the project version `YY.M.D.B`: the UTC time
//! of day as the one integer hour * 100 + minute, with no leading zeros
//! (7 at 00:07, 2105 at 21:05). `refineid-apdu`'s build script takes it
//! on every build.

use core::fmt;
use core::str::FromStr;

const SECONDS_PER_MINUTE: u64 = 60;
const MINUTES_PER_HOUR: u64 = 60;
const HOURS_PER_DAY: u64 = 24;
const SECONDS_PER_HOUR: u64 = SECONDS_PER_MINUTE * MINUTES_PER_HOUR;
const SECONDS_PER_DAY: u64 = SECONDS_PER_HOUR * HOURS_PER_DAY;
/// The build number is hour * 100 + minute.
const HOUR_WEIGHT: u64 = 100;
/// Minute threshold for a valid build number (0..=59).
const MINUTES_PER_HOUR_U16: u16 = 60;
/// Decimal weight of the UTC hour field inside a build number.
const HOUR_WEIGHT_U16: u16 = 100;
/// The largest build number, at 23:59.
const MAX_BUILD_NUMBER: u16 = 2359;

/// Error returned when parsing a [`BuildNumber`] fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildNumberError;

impl fmt::Display for BuildNumberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("build number must be canonical UTC hour * 100 + minute (0..=2359)")
    }
}

impl core::error::Error for BuildNumberError {}

/// A validated RefineID build number (`hour * 100 + minute` in UTC).
///
/// The inner value is guaranteed to lie in `0..=2359` with its minute
/// component (`value % 100`) in `0..=59`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BuildNumber(u16);

impl BuildNumber {
    /// Compute the build number at `epoch_seconds` after `1970-01-01T00:00:00Z`.
    #[must_use]
    pub const fn from_epoch_seconds(epoch_seconds: u64) -> Self {
        let second_of_day = epoch_seconds % SECONDS_PER_DAY;
        let hour = second_of_day / SECONDS_PER_HOUR;
        let minute = second_of_day % SECONDS_PER_HOUR / SECONDS_PER_MINUTE;
        let value = hour * HOUR_WEIGHT + minute;
        // `hour` is in 0..=23 and `minute` is in 0..=59, so `value <= 2359` fits in two little-endian bytes.
        let [low, high, ..] = value.to_le_bytes();
        Self(u16::from_le_bytes([low, high]))
    }

    /// Parse a canonical decimal build number (`0..=2359`, no sign, no
    /// leading zero except `"0"`, minute component `< 60`).
    ///
    /// # Errors
    ///
    /// Returns [`BuildNumberError`] when `text` is empty, non-ASCII-digit,
    /// carries a leading zero, exceeds `2359`, or encodes a minute `>= 60`.
    pub fn parse(text: &str) -> Result<Self, BuildNumberError> {
        let canonical = !text.is_empty()
            && text.bytes().all(|byte| byte.is_ascii_digit())
            && (text == "0" || !text.starts_with('0'));
        if !canonical {
            return Err(BuildNumberError);
        }
        let value = text.parse::<u16>().map_err(|_| BuildNumberError)?;
        if value > MAX_BUILD_NUMBER || value % HOUR_WEIGHT_U16 >= MINUTES_PER_HOUR_U16 {
            return Err(BuildNumberError);
        }
        Ok(Self(value))
    }

    /// Return the integer value (`0..=2359`, minute component `0..=59`).
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }
}

impl fmt::Display for BuildNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for BuildNumber {
    type Err = BuildNumberError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests;
