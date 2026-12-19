// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::str::FromStr;

use super::{BuildNumber, BuildNumberError};

/// Standard seconds per minute (SI/UTC calendar definition).
const TEST_SECONDS_PER_MINUTE: u64 = 60;
/// Standard seconds per hour (SI/UTC calendar definition).
const TEST_SECONDS_PER_HOUR: u64 = 3_600;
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
/// Expected value at 23:59 UTC.
const LAST_MINUTE_VALUE: u16 = 2359;
/// Rejected two-digit zero.
const DOUBLE_ZERO_BUILD: &str = "00";
/// Rejected leading-zero one.
const LEADING_ZERO_ONE: &str = "01";
/// Rejected three-digit shape with minute equal to 60.
const THREE_DIGIT_MINUTE_OVERFLOW: &str = "160";
/// Rejected shape carrying leading zeros before a non-zero minute.
const LEADING_ZERO_BUILD: &str = "007";
/// Rejected shape with hour equal to 24.
const HOUR_OVERFLOW_BUILD: &str = "2400";
/// Rejected shape above hour 24.
const OVER_HOUR_OVERFLOW_BUILD: &str = "2401";
/// Rejected five-digit string exceeding u16.
const FIVE_DIGIT_BUILD: &str = "99999";
/// Rejected four-digit shape with minute equal to 60.
const FOUR_DIGIT_MINUTE_OVERFLOW: &str = "1260";
/// Rejected non-ASCII Unicode decimal digit (Arabic-Indic digit seven, U+0667).
const ARABIC_INDIC_DIGIT_SEVEN: &str = "\u{0667}";

fn at(hour: u64, minute: u64, second: u64) -> u64 {
    DAY_START + hour * TEST_SECONDS_PER_HOUR + minute * TEST_SECONDS_PER_MINUTE + second
}

#[test]
fn midnight_is_zero() {
    assert_eq!(BuildNumber::from_epoch_seconds(0).value(), 0);
    assert_eq!(BuildNumber::from_epoch_seconds(DAY_START).value(), 0);
}

#[test]
fn early_minutes_carry_no_leading_zeros() {
    const MINUTE: u64 = 7;
    assert_eq!(
        BuildNumber::from_epoch_seconds(at(0, MINUTE, 0)).to_string(),
        EARLY_MINUTE_BUILD
    );
}

#[test]
fn boundary_hours_and_minutes_format_without_leading_zeros() {
    const MIDNIGHT_LAST_MIN: u64 = 59;
    const FIRST_HOUR: u64 = 1;
    const EARLY_MIN: u64 = 5;
    const NINE: u64 = 9;
    assert_eq!(
        BuildNumber::from_epoch_seconds(at(0, MIDNIGHT_LAST_MIN, 0)).to_string(),
        LAST_MIDNIGHT_HOUR_BUILD
    );
    assert_eq!(
        BuildNumber::from_epoch_seconds(at(FIRST_HOUR, EARLY_MIN, 0)).to_string(),
        EARLY_MORNING_BUILD
    );
    assert_eq!(
        BuildNumber::from_epoch_seconds(at(NINE, MIDNIGHT_LAST_MIN, 0)).to_string(),
        LAST_THREE_DIGIT_BUILD
    );
}

#[test]
fn hour_times_hundred_plus_minute() {
    const HOUR: u64 = 21;
    const MINUTE: u64 = 5;
    const SECOND: u64 = 59;
    assert_eq!(
        BuildNumber::from_epoch_seconds(at(HOUR, MINUTE, SECOND)).to_string(),
        EVENING_SAMPLE_BUILD
    );
}

#[test]
fn last_minute_of_the_day_then_midnight_and_u64_max() {
    const HOUR: u64 = 23;
    const MINUTE: u64 = 59;
    const SECOND: u64 = 59;
    let last = at(HOUR, MINUTE, SECOND);
    assert_eq!(
        BuildNumber::from_epoch_seconds(last).to_string(),
        LAST_MINUTE_OF_DAY_BUILD
    );
    assert_eq!(BuildNumber::from_epoch_seconds(last + 1).value(), 0);
    assert!(BuildNumber::from_epoch_seconds(u64::MAX).value() <= LAST_MINUTE_VALUE);
}

#[test]
fn parse_accepts_canonical_values_and_rejects_malformed_inputs() {
    for valid in [
        "0",
        EARLY_MINUTE_BUILD,
        LAST_MIDNIGHT_HOUR_BUILD,
        EARLY_MORNING_BUILD,
        LAST_THREE_DIGIT_BUILD,
        LAST_MINUTE_OF_DAY_BUILD,
    ] {
        let parsed = BuildNumber::parse(valid).expect("valid build number");
        assert_eq!(parsed.to_string(), valid);
        assert_eq!(BuildNumber::from_str(valid), Ok(parsed));
    }
    for invalid in [
        "",
        DOUBLE_ZERO_BUILD,
        LEADING_ZERO_ONE,
        THREE_DIGIT_MINUTE_OVERFLOW,
        LEADING_ZERO_BUILD,
        HOUR_OVERFLOW_BUILD,
        OVER_HOUR_OVERFLOW_BUILD,
        FOUR_DIGIT_MINUTE_OVERFLOW,
        FIVE_DIGIT_BUILD,
        "-1",
        "+1",
        " 7",
        "7 ",
        "1.5",
        ARABIC_INDIC_DIGIT_SEVEN,
    ] {
        assert_eq!(
            BuildNumber::parse(invalid),
            Err(BuildNumberError),
            "should reject {invalid:?}"
        );
    }
    assert!(!BuildNumberError.to_string().is_empty());
}
