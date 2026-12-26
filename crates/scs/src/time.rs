// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Certificate times: UTCTime encoding and calendar-year offsets
//! backed by [`spki::der::DateTime`] and [`spki::der::asn1::UtcTime`].

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use spki::der::asn1::{GeneralizedTime, UtcTime};
use spki::der::{DateTime, EncodeValue as _, SliceWriter};

/// Seconds in one standard calendar day (24 * 60 * 60).
pub const SECONDS_PER_DAY: i64 = 86_400;

/// Calendar month number for February.
const MONTH_FEBRUARY: u8 = 2;

/// Days in February of a leap year.
const FEBRUARY_LEAP_DAYS: u8 = 29;

/// Days in February of a common year.
const FEBRUARY_COMMON_DAYS: u8 = 28;

/// UTCTime field length: `yyMMddHHmmssZ` (RFC 5280 sec.4.1.2.5.1).
const UTC_TIME_LENGTH: usize = 13;

/// DER tag: UTCTime, for writers wrapping an encoded time.
pub const UTC_TIME_TAG: u8 = 0x17;

/// GeneralizedTime field length: `yyyyMMddHHmmssZ` (RFC 5280 sec.4.1.2.5.2).
pub const GENERALIZED_TIME_LENGTH: usize = 15;

/// DER tag: GeneralizedTime, for writers wrapping an encoded time.
pub const GENERALIZED_TIME_TAG: u8 = 0x18;

/// RFC 5280 sec.4.1.2.5 year cutoff at which GeneralizedTime replaces UTCTime.
pub const GENERALIZED_TIME_CUTOFF_YEAR: u16 = 2050;

/// A time that is not representable, or a clock this software refuses
/// to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeError;

impl core::fmt::Display for TimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("malformed certificate time")
    }
}

impl core::error::Error for TimeError {}

/// Add `years` calendar years to post-epoch unix seconds, clamping
/// February 29 to February 28 when the target year is not a leap year.
///
/// Backed by [`DateTime`], so inputs before the Unix epoch or targets
/// outside `1970..=9999` return [`TimeError`].
pub fn add_years(unix: i64, years: i32) -> Result<i64, TimeError> {
    let seconds = u64::try_from(unix).map_err(|_| TimeError)?;
    let dt = DateTime::from_unix_duration(Duration::from_secs(seconds)).map_err(|_| TimeError)?;
    let target_year = i32::from(dt.year())
        .checked_add(years)
        .and_then(|year| u16::try_from(year).ok())
        .ok_or(TimeError)?;
    let target = match DateTime::new(
        target_year,
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minutes(),
        dt.seconds(),
    ) {
        Ok(target) => target,
        Err(_) if dt.month() == MONTH_FEBRUARY && dt.day() == FEBRUARY_LEAP_DAYS => DateTime::new(
            target_year,
            dt.month(),
            FEBRUARY_COMMON_DAYS,
            dt.hour(),
            dt.minutes(),
            dt.seconds(),
        )
        .map_err(|_| TimeError)?,
        Err(_) => return Err(TimeError),
    };
    i64::try_from(target.unix_duration().as_secs()).map_err(|_| TimeError)
}

/// The system clock as unix seconds; clocks before the epoch are
/// refused.
pub fn system_unix(now: SystemTime) -> Result<i64, TimeError> {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TimeError)?
        .as_secs();
    i64::try_from(seconds).map_err(|_| TimeError)
}

/// The system clock truncated to whole UTC seconds as a [`DateTime`];
/// clocks before the epoch or past year 9999 are refused.
pub fn system_date_time(now: SystemTime) -> Result<DateTime, TimeError> {
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TimeError)?
        .as_secs();
    DateTime::from_unix_duration(Duration::from_secs(seconds)).map_err(|_| TimeError)
}

/// Format post-epoch unix seconds as UTCTime (`yyMMddHHmmssZ`), whole
/// seconds, Zulu.
///
/// RFC 5280 sec.4.1.2.5.1 defines UTCTime across `1950..=2049`; because
/// [`UtcTime`] is anchored at the Unix epoch, this formatter accepts
/// `1970-01-01T00:00:00Z` through `2049-12-31T23:59:59Z`.
pub fn format_utc_time(unix: i64) -> Result<[u8; UTC_TIME_LENGTH], TimeError> {
    let seconds = u64::try_from(unix).map_err(|_| TimeError)?;
    let utc = UtcTime::from_unix_duration(Duration::from_secs(seconds)).map_err(|_| TimeError)?;
    encode_utc_time(utc)
}

pub(crate) fn encode_utc_time(utc: UtcTime) -> Result<[u8; UTC_TIME_LENGTH], TimeError> {
    let mut out = [0_u8; UTC_TIME_LENGTH];
    let mut writer = SliceWriter::new(&mut out);
    utc.encode_value(&mut writer).map_err(|_| TimeError)?;
    if writer.finish().map_err(|_| TimeError)?.len() != UTC_TIME_LENGTH {
        return Err(TimeError);
    }
    Ok(out)
}

/// Add `days` calendar days to post-epoch unix seconds.
pub fn add_days(unix: i64, days: i64) -> Result<i64, TimeError> {
    if unix < 0 {
        return Err(TimeError);
    }
    let day_seconds = days.checked_mul(SECONDS_PER_DAY).ok_or(TimeError)?;
    let target = unix.checked_add(day_seconds).ok_or(TimeError)?;
    if target < 0 {
        return Err(TimeError);
    }
    Ok(target)
}

/// Subtract `seconds` from post-epoch unix seconds, ensuring non-negative result.
pub fn sub_seconds(unix: i64, seconds: i64) -> Result<i64, TimeError> {
    if unix < 0 {
        return Err(TimeError);
    }
    let target = unix.checked_sub(seconds).ok_or(TimeError)?;
    if target < 0 {
        return Err(TimeError);
    }
    Ok(target)
}

/// Format post-epoch unix seconds per RFC 5280 sec.4.1.2.5:
/// UTCTime through the cutoff year, GeneralizedTime thereafter.
pub fn format_rfc5280_time(unix: i64) -> Result<(u8, Vec<u8>), TimeError> {
    let seconds = u64::try_from(unix).map_err(|_| TimeError)?;
    let dt = DateTime::from_unix_duration(Duration::from_secs(seconds)).map_err(|_| TimeError)?;
    if dt.year() >= GENERALIZED_TIME_CUTOFF_YEAR {
        let gt = GeneralizedTime::from_unix_duration(Duration::from_secs(seconds))
            .map_err(|_| TimeError)?;
        let mut out = [0_u8; GENERALIZED_TIME_LENGTH];
        let mut writer = SliceWriter::new(&mut out);
        gt.encode_value(&mut writer).map_err(|_| TimeError)?;
        if writer.finish().map_err(|_| TimeError)?.len() != GENERALIZED_TIME_LENGTH {
            return Err(TimeError);
        }
        Ok((GENERALIZED_TIME_TAG, out.to_vec()))
    } else {
        let utc = format_utc_time(unix)?;
        Ok((UTC_TIME_TAG, utc.to_vec()))
    }
}

#[cfg(test)]
mod tests;
