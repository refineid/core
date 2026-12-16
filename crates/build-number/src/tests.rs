// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{SECONDS_PER_HOUR, SECONDS_PER_MINUTE, build_number, is_build_number};

/// A synthetic day start: 2001-01-01T00:00:00Z.
const DAY_START: u64 = 978_307_200;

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
    assert_eq!(build_number(at(0, MINUTE, 0)).to_string(), "7");
}

#[test]
fn hour_times_hundred_plus_minute() {
    const HOUR: u64 = 21;
    const MINUTE: u64 = 5;
    const SECOND: u64 = 59;
    assert_eq!(build_number(at(HOUR, MINUTE, SECOND)).to_string(), "2105");
}

#[test]
fn last_minute_of_the_day_then_midnight() {
    const HOUR: u64 = 23;
    const MINUTE: u64 = 59;
    const SECOND: u64 = 59;
    let last = at(HOUR, MINUTE, SECOND);
    assert_eq!(build_number(last).to_string(), "2359");
    assert_eq!(build_number(last + 1), 0);
}

#[test]
fn build_number_shape() {
    assert!(is_build_number("0"));
    assert!(is_build_number("7"));
    assert!(is_build_number("59"));
    assert!(is_build_number("105"));
    assert!(is_build_number("959"));
    assert!(is_build_number("2359"));
    assert!(!is_build_number("160"));
    assert!(!is_build_number("007"));
    assert!(!is_build_number("2400"));
    assert!(!is_build_number("1260"));
    assert!(!is_build_number("-1"));
    assert!(!is_build_number("1.5"));
    assert!(!is_build_number(""));
}
