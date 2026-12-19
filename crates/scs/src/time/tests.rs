// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    UTC_TIME_TAG, add_days, add_years, format_utc_time, sub_seconds, system_date_time, system_unix,
};
use spki::der::Decode as _;
use spki::der::asn1::UtcTime;
use std::time::{Duration, UNIX_EPOCH};

/// One day, in seconds.
const DAY_SECONDS: u64 = 86_400;

/// Non-zero subsecond nanoseconds present on real system clocks.
const SUBSECOND_NANOS: u32 = 500_000_000;

/// Unix seconds of 2023-11-14T22:13:20Z.
const SOME_TUESDAY: i64 = 1_700_000_000;

/// Unix seconds of 2024-02-28T12:34:56Z (common-year reverse offset).
const FEB_28_2024: i64 = 1_709_123_696;

/// Unix seconds of 2024-02-29T12:34:56Z (a leap day).
const LEAP_DAY_2024: i64 = 1_709_210_096;

/// Unix seconds of 2025-02-28T12:34:56Z (clamped common-year target).
const CLAMPED_2025: i64 = 1_740_746_096;

/// Unix seconds of 2028-02-29T12:34:56Z (preserved leap-year target).
const LEAP_DAY_2028: i64 = 1_835_440_496;

/// Unix seconds of 2026-01-01T00:00:00Z.
const NEW_YEAR_2026: i64 = 1_767_225_600;

/// Unix seconds of 2049-12-31T23:59:59Z, the last RFC 5280 UTCTime second.
const LAST_UTC_TIME_SECOND: i64 = 2_524_607_999;

/// Unix seconds of 2050-01-01T00:00:00Z, the first GeneralizedTime-only second.
const FIRST_POST_UTC_TIME_SECOND: i64 = 2_524_608_000;

/// Unix seconds of 1900-01-01T00:00:00Z, below the representable window.
const BEFORE_WINDOW: i64 = -2_208_988_800;

/// Days after the epoch whose date line is asserted.
const TWENTY_THOUSAND_DAYS: u64 = 20_000;

/// Single-year offset for common-year clamping tests.
const ONE_YEAR: i32 = 1;

/// Four-year offset across one leap cycle.
const FOUR_YEARS: i32 = 4;

/// Formatting round-trips through `spki::der::asn1::UtcTime` across
/// the RFC 5280 UTCTime window and rejects out-of-range timestamps.
#[test]
fn format_round_trips_and_enforces_bounds() {
    for unix in [0_i64, SOME_TUESDAY, NEW_YEAR_2026, LAST_UTC_TIME_SECOND] {
        let text = format_utc_time(unix).expect("formats");
        let tlv = crate::der::tagged(UTC_TIME_TAG, &text).expect("wraps TLV");
        let decoded = UtcTime::from_der(&tlv).expect("decodes as DER UtcTime");
        assert_eq!(
            i64::try_from(decoded.to_unix_duration().as_secs()).expect("fits i64"),
            unix
        );
    }
    assert_eq!(&format_utc_time(0).expect("epoch"), b"700101000000Z");
    assert_eq!(
        &format_utc_time(LAST_UTC_TIME_SECOND).expect("2049 ceiling"),
        b"491231235959Z"
    );
    assert!(format_utc_time(-1).is_err());
    assert!(format_utc_time(BEFORE_WINDOW).is_err());
    assert!(format_utc_time(FIRST_POST_UTC_TIME_SECOND).is_err());
}

/// The day count matches the system clock's date line.
#[test]
fn days_match_the_calendar() {
    let unix = UNIX_EPOCH + Duration::new(DAY_SECONDS * TWENTY_THOUSAND_DAYS, SUBSECOND_NANOS);
    let seconds = system_unix(unix).expect("after epoch");
    let dt = system_date_time(unix).expect("truncates subseconds");
    assert_eq!(
        i64::try_from(dt.unix_duration().as_secs()).expect("fits i64"),
        seconds
    );
    let text = format_utc_time(seconds).expect("formats");
    assert_eq!(&text, b"241004000000Z");
    assert!(system_unix(UNIX_EPOCH - Duration::from_secs(1)).is_err());
    assert!(system_date_time(UNIX_EPOCH - Duration::from_secs(1)).is_err());
}

/// Expected unix timestamp after adding thirty days to SOME_TUESDAY.
const THIRTY_DAYS_COUNT: i64 = 30;
const SOME_TUESDAY_PLUS_THIRTY_DAYS: i64 = SOME_TUESDAY + (DAY_SECONDS as i64) * THIRTY_DAYS_COUNT;

/// Sixty seconds subtracted for clock skew test.
const CLOCK_SKEW_SECONDS: i64 = 60;
const SOME_TUESDAY_MINUS_CLOCK_SKEW: i64 = SOME_TUESDAY - CLOCK_SKEW_SECONDS;

/// Adding calendar years clamps February 29 on common target years,
/// keeps February 29 on leap target years, and rejects overflows.
#[test]
fn add_years_handles_leap_days_and_bounds() {
    assert_eq!(add_years(LEAP_DAY_2024, ONE_YEAR), Ok(CLAMPED_2025));
    assert_eq!(add_years(LEAP_DAY_2024, FOUR_YEARS), Ok(LEAP_DAY_2028));
    assert_eq!(add_years(CLAMPED_2025, -ONE_YEAR), Ok(FEB_28_2024));
    assert!(add_years(0, -ONE_YEAR).is_err());
    assert!(add_years(-1, ONE_YEAR).is_err());
    assert!(add_years(SOME_TUESDAY, i32::MAX).is_err());
}

/// Adding days advances unix seconds by exact 86,400-second days.
#[test]
fn add_days_advances_seconds() {
    assert_eq!(
        add_days(SOME_TUESDAY, THIRTY_DAYS_COUNT),
        Ok(SOME_TUESDAY_PLUS_THIRTY_DAYS)
    );
    assert!(add_days(-1, THIRTY_DAYS_COUNT).is_err());
    assert!(add_days(SOME_TUESDAY, i64::MAX).is_err());
}

/// Subtracting seconds pulls unix timestamp back and checks underflow.
#[test]
fn sub_seconds_reduces_timestamp() {
    assert_eq!(
        sub_seconds(SOME_TUESDAY, CLOCK_SKEW_SECONDS),
        Ok(SOME_TUESDAY_MINUS_CLOCK_SKEW)
    );
    assert!(sub_seconds(0, CLOCK_SKEW_SECONDS).is_err());
}

/// Expected DER UTCTime tag (ITU-T X.680 Table 1: universal tag 23).
const EXPECTED_UTC_TIME_TAG: u8 = 0x17;
/// Expected DER GeneralizedTime tag (ITU-T X.680 Table 1: universal tag 24).
const EXPECTED_GENERALIZED_TIME_TAG: u8 = 0x18;

/// RFC 5280 formatting switches from UTCTime to GeneralizedTime at year 2050.
#[test]
fn format_rfc5280_selects_tag_and_encodes() {
    let (utc_tag, utc_bytes) = super::format_rfc5280_time(SOME_TUESDAY).expect("formats UTCTime");
    assert_eq!(utc_tag, EXPECTED_UTC_TIME_TAG);
    assert_eq!(
        utc_bytes.as_slice(),
        &format_utc_time(SOME_TUESDAY).expect("formats")
    );

    let (gt_tag, gt_bytes) =
        super::format_rfc5280_time(FIRST_POST_UTC_TIME_SECOND).expect("formats GeneralizedTime");
    assert_eq!(gt_tag, EXPECTED_GENERALIZED_TIME_TAG);
    assert_eq!(gt_bytes.as_slice(), b"20500101000000Z");

    assert!(super::format_rfc5280_time(-1).is_err());
}
