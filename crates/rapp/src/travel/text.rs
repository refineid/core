// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Selected DG1 fields only. Apply the same §9.4 checks before sending
//! and before releasing a received manifest to the requesting workflow.

use super::{Error, INVALID, RappTravelField, TravelRequest};
const NAME_BYTES: usize = 39;
const DOCUMENT_NUMBER_BYTES: usize = 23;
const PERSONAL_NUMBER_BYTES: usize = 15;
const COUNTRY_BYTES: usize = 3;

pub(super) fn check(
    request: TravelRequest,
    field: RappTravelField,
    value: Option<&str>,
) -> Result<(), Error> {
    let optional = matches!(
        field,
        RappTravelField::GivenNames | RappTravelField::PersonalNumber
    );
    match value {
        Some(text) if request.wants(field) && valid(field, text) => Ok(()),
        None if !request.wants(field) || optional => Ok(()),
        _ => Err(INVALID),
    }
}

fn valid(bit: RappTravelField, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let alphanumeric = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit();
    match bit {
        RappTravelField::Surname | RappTravelField::GivenNames => {
            value.len() <= NAME_BYTES
                && value
                    .split(' ')
                    .all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_uppercase()))
        }
        RappTravelField::DateOfBirth | RappTravelField::DateOfExpiry => date(value),
        RappTravelField::Sex => matches!(value, "M" | "F" | "X"),
        RappTravelField::DocumentType => matches!(value, "TD1" | "TD3"),
        RappTravelField::Nationality | RappTravelField::IssuingCountry => {
            value.len() == COUNTRY_BYTES && value.bytes().all(|b| b.is_ascii_uppercase())
        }
        RappTravelField::DocumentNumber => {
            value.len() <= DOCUMENT_NUMBER_BYTES && value.bytes().all(alphanumeric)
        }
        RappTravelField::PersonalNumber => {
            value.len() <= PERSONAL_NUMBER_BYTES
                && value
                    .bytes()
                    .all(|b| alphanumeric(b) || matches!(b, b'+' | b'-'))
        }
        RappTravelField::Portrait | RappTravelField::Signature => false,
    }
}

fn date(value: &str) -> bool {
    const YEAR_DIGITS: usize = 4;
    const MONTH_DAY_DIGITS: usize = 2;
    const LEAP_INTERVAL: u16 = 4;
    const CENTURY: u16 = 100;
    const GREGORIAN_CYCLE: u16 = 400;
    const FEBRUARY: u16 = 2;
    const COMMON_MONTH_LENGTHS: &[u16] = &[31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

    let mut parts = value.split('-');
    let mut part = |digits| {
        let span = parts.next()?;
        (span.len() == digits && span.bytes().all(|b| b.is_ascii_digit()))
            .then(|| span.parse::<u16>().ok())
            .flatten()
    };
    let (Some(year), Some(month), Some(day)) = (
        part(YEAR_DIGITS),
        part(MONTH_DAY_DIGITS),
        part(MONTH_DAY_DIGITS),
    ) else {
        return false;
    };
    if year == 0 || month == 0 || day == 0 || parts.next().is_some() {
        return false;
    }
    let Some(&length) = COMMON_MONTH_LENGTHS.get(usize::from(month - 1)) else {
        return false;
    };
    let leap = year.is_multiple_of(LEAP_INTERVAL)
        && (!year.is_multiple_of(CENTURY) || year.is_multiple_of(GREGORIAN_CYCLE));
    day <= length + u16::from(month == FEBRUARY && leap)
}
