// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! ISO 32000-1 sec.7.9.4 date strings and plain PDF text strings.

use super::signature::{HEX_STRING_OPEN, hex_string};
use crate::pades::index::PdfValueParser;
use refineid_cms::x509::DateTime;

/// Opening delimiter of a literal string (ISO 32000-1 sec.7.3.4.2).
const LITERAL_STRING_OPEN: u8 = b'(';

/// Closing delimiter of a literal string.
const LITERAL_STRING_CLOSE: u8 = b')';

/// Escape character inside a literal string.
const LITERAL_STRING_ESCAPE: u8 = b'\\';

/// The bytes of a text string value, literal or hex, when it needs no
/// escape decoding.
fn plain_string(value: &[u8]) -> Option<Vec<u8>> {
    let start = value
        .iter()
        .position(|byte| !PdfValueParser::is_whitespace(*byte))?;
    if value.get(start) == Some(&HEX_STRING_OPEN) {
        return hex_string(value);
    }
    let end = value
        .iter()
        .rposition(|byte| !PdfValueParser::is_whitespace(*byte))?;
    if value.get(start) != Some(&LITERAL_STRING_OPEN)
        || value.get(end) != Some(&LITERAL_STRING_CLOSE)
    {
        return None;
    }
    let text = value.get(start.saturating_add(1)..end)?;
    if text.iter().any(|byte| {
        *byte == LITERAL_STRING_ESCAPE
            || *byte == LITERAL_STRING_OPEN
            || *byte == LITERAL_STRING_CLOSE
    }) {
        return None;
    }
    Some(text.to_vec())
}

/// An ISO 32000-1 sec.7.9.4 date value as a UTC instant.
pub(super) fn pdf_date(value: &[u8]) -> Option<DateTime> {
    PdfDate::parse(&plain_string(value)?)?.utc()
}

/// The fields of a `D:YYYYMMDDHHmmSSOHH'mm'` date string.
pub(super) struct PdfDate {
    /// Calendar year.
    year: u16,
    /// Month, `1..=12`.
    month: u8,
    /// Day of the month.
    day: u8,
    /// Hour of the local time.
    hour: u8,
    /// Minute of the local time.
    minute: u8,
    /// Second of the local time.
    second: u8,
    /// Local time minus UT, in seconds.
    offset_seconds: i64,
}

impl PdfDate {
    /// The prefix every date string carries.
    const PREFIX: &'static [u8] = b"D:";
    /// Digits in the year field.
    const YEAR_DIGITS: usize = 4;
    /// Digits in every other field.
    const FIELD_DIGITS: usize = 2;
    /// Default month and day when the string stops before them.
    const FIRST: u8 = 1;
    /// Offset marker: the time is UT.
    const UNIVERSAL: u8 = b'Z';
    /// Offset marker: local time is later than UT.
    const AHEAD: u8 = b'+';
    /// Offset marker: local time is earlier than UT.
    const BEHIND: u8 = b'-';
    /// Separator after the offset hours and minutes.
    const APOSTROPHE: u8 = b'\'';
    /// Seconds in a minute and minutes in an hour.
    const SIXTY: i64 = 60;

    /// The fields of `text`; `None` when it does not parse or carries
    /// no relationship to UT.
    pub(super) fn parse(text: &[u8]) -> Option<Self> {
        let mut rest = text.strip_prefix(Self::PREFIX)?;
        let year = u16::try_from(Self::digits(&mut rest, Self::YEAR_DIGITS)?).ok()?;
        let mut fields = [Self::FIRST, Self::FIRST, 0, 0, 0];
        for field in &mut fields {
            if !rest.first().is_some_and(u8::is_ascii_digit) {
                break;
            }
            *field = u8::try_from(Self::digits(&mut rest, Self::FIELD_DIGITS)?).ok()?;
        }
        let [month, day, hour, minute, second] = fields;
        let (&marker, mut rest) = rest.split_first()?;
        let sign = match marker {
            Self::UNIVERSAL => 0,
            Self::AHEAD => 1,
            Self::BEHIND => -1,
            _ => return None,
        };
        let mut offset_minutes = 0_i64;
        if !rest.is_empty() {
            let hours = i64::from(Self::digits(&mut rest, Self::FIELD_DIGITS)?);
            rest = rest.strip_prefix(&[Self::APOSTROPHE]).unwrap_or(rest);
            let minutes = if rest.is_empty() {
                0
            } else {
                i64::from(Self::digits(&mut rest, Self::FIELD_DIGITS)?)
            };
            rest = rest.strip_prefix(&[Self::APOSTROPHE]).unwrap_or(rest);
            if !rest.is_empty() || minutes >= Self::SIXTY {
                return None;
            }
            offset_minutes = hours.checked_mul(Self::SIXTY)?.checked_add(minutes)?;
        }
        Some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            offset_seconds: offset_minutes.checked_mul(Self::SIXTY)?.checked_mul(sign)?,
        })
    }

    /// `count` ASCII digits from the front of `rest`, as a number.
    fn digits(rest: &mut &[u8], count: usize) -> Option<u32> {
        let field = rest.get(..count)?;
        if !field.iter().all(u8::is_ascii_digit) {
            return None;
        }
        *rest = rest.get(count..)?;
        core::str::from_utf8(field).ok()?.parse().ok()
    }

    /// The UTC instant the local fields and offset name.
    fn utc(&self) -> Option<DateTime> {
        let local = DateTime::new(
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
        )
        .ok()?;
        let local_seconds = i64::try_from(local.unix_duration().as_secs()).ok()?;
        let utc_seconds = u64::try_from(local_seconds.checked_sub(self.offset_seconds)?).ok()?;
        DateTime::from_unix_duration(core::time::Duration::from_secs(utc_seconds)).ok()
    }
}
