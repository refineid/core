// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The build number `B` of the project version `YY.M.D.B`: the UTC time
//! of day as the one integer hour * 100 + minute, with no leading zeros
//! (7 at 00:07, 2105 at 21:05). `refineid-apdu`'s build script takes it
//! on every build.

const SECONDS_PER_MINUTE: u64 = 60;
const MINUTES_PER_HOUR: u64 = 60;
const HOURS_PER_DAY: u64 = 24;
const SECONDS_PER_HOUR: u64 = SECONDS_PER_MINUTE * MINUTES_PER_HOUR;
const SECONDS_PER_DAY: u64 = SECONDS_PER_HOUR * HOURS_PER_DAY;
/// The build number is hour * 100 + minute.
const HOUR_WEIGHT: u64 = 100;
/// The largest build number, at 23:59.
const MAX_BUILD_NUMBER: u64 = (HOURS_PER_DAY - 1) * HOUR_WEIGHT + MINUTES_PER_HOUR - 1;

/// The build number at `epoch_seconds` after 1970-01-01T00:00:00Z.
#[must_use]
pub const fn build_number(epoch_seconds: u64) -> u64 {
    let second_of_day = epoch_seconds % SECONDS_PER_DAY;
    let hour = second_of_day / SECONDS_PER_HOUR;
    let minute = second_of_day % SECONDS_PER_HOUR / SECONDS_PER_MINUTE;
    hour * HOUR_WEIGHT + minute
}

/// Whether `text` is a build number: a decimal number from 0 to 2359
/// with no sign and no leading zero, whose value modulo 100 is a
/// minute.
#[must_use]
pub fn is_build_number(text: &str) -> bool {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical
        && text
            .parse::<u64>()
            .is_ok_and(|value| value <= MAX_BUILD_NUMBER && value % HOUR_WEIGHT < MINUTES_PER_HOUR)
}

#[cfg(test)]
mod tests;
