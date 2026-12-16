// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{SECONDS_PER_HOUR, SECONDS_PER_MINUTE, build_number, is_build_number};

/// A synthetic day start: 2001-01-01T00:00:00Z.
const DAY_START: u64 = 978_307_200;
/// Expected build number for 00:07 UTC (no leading zeros).
const EARLY_MINUTE_BUILD: &str = "7";
/// Expected build number for 00:59 UTC (last minute of the midnight hour).
const LAST_MIDNIGHT_HOUR_BUILD: &str = "59";
/// Expected build number for 01:05 UTC (three-digit form with zero-padded minute).
const EARLY_MORNING_BUILD: &str = "105";
/// Expected build number for 09:59 UTC (highest three-digit build number).
const LAST_THREE_DIGIT_BUILD: &str = "959";
/// Expected build number for 21:05 UTC.
const EVENING_SAMPLE_BUILD: &str = "2105";
/// Expected build number for 23:59 UTC (last minute of the day).
const LAST_MINUTE_OF_DAY_BUILD: &str = "2359";
/// Rejected three-digit shape with minute equal to 60.
const THREE_DIGIT_MINUTE_OVERFLOW: &str = "160";
/// Rejected shape carrying leading zeros before a non-zero minute.
const LEADING_ZERO_BUILD: &str = "007";
/// Rejected shape with hour equal to 24.
const HOUR_OVERFLOW_BUILD: &str = "2400";
/// Rejected four-digit shape with minute equal to 60.
const FOUR_DIGIT_MINUTE_OVERFLOW: &str = "1260";

fn at(hour: u64, minute: u64, second: u64) -> u64 {
    DAY_START + hour * SECONDS_PER_HOUR + minute * SECONDS_PER_MINUTE + second
}

#[test]
fn midnight_is_zero() {
    assert_eq!(build_number(0), 0);
    assert_eq!(build_number(DAY_START), 0);
}

#[test]
fn early_minutes_carry_no_leading_zeros() {
    const MINUTE: u64 = 7;
    assert_eq!(
        build_number(at(0, MINUTE, 0)).to_string(),
        EARLY_MINUTE_BUILD
    );
}

#[test]
fn hour_times_hundred_plus_minute() {
    const HOUR: u64 = 21;
    const MINUTE: u64 = 5;
    const SECOND: u64 = 59;
    assert_eq!(
        build_number(at(HOUR, MINUTE, SECOND)).to_string(),
        EVENING_SAMPLE_BUILD
    );
}

#[test]
fn last_minute_of_the_day_then_midnight() {
    const HOUR: u64 = 23;
    const MINUTE: u64 = 59;
    const SECOND: u64 = 59;
    let last = at(HOUR, MINUTE, SECOND);
    assert_eq!(build_number(last).to_string(), LAST_MINUTE_OF_DAY_BUILD);
    assert_eq!(build_number(last + 1), 0);
}

#[test]
fn build_number_shape() {
    assert!(is_build_number("0"));
    assert!(is_build_number(EARLY_MINUTE_BUILD));
    assert!(is_build_number(LAST_MIDNIGHT_HOUR_BUILD));
    assert!(is_build_number(EARLY_MORNING_BUILD));
    assert!(is_build_number(LAST_THREE_DIGIT_BUILD));
    assert!(is_build_number(LAST_MINUTE_OF_DAY_BUILD));
    assert!(!is_build_number(THREE_DIGIT_MINUTE_OVERFLOW));
    assert!(!is_build_number(LEADING_ZERO_BUILD));
    assert!(!is_build_number(HOUR_OVERFLOW_BUILD));
    assert!(!is_build_number(FOUR_DIGIT_MINUTE_OVERFLOW));
    assert!(!is_build_number("-1"));
    assert!(!is_build_number("1.5"));
    assert!(!is_build_number(""));
}
