// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Presentation of validated DG1 fields (ICAO Doc 9303 Parts 3, 4 and 5).
//! Keep the original identifiers for comparison with other data groups.

use crate::{Date, Iso8601Error, MrzFormat, MrzSex, ParsedMrz};

const CENTURY: u16 = 100;
const LAST: u16 = 1900;
const CURRENT: u16 = 2000;
const EXPIRY_PIVOT: u16 = 80;
const COUNTRY_WIDTH: usize = 3;

// Finnish Government Decree 128/2010 §2, individual number and check character.
const INDIVIDUAL_WIDTH: usize = 3;
const INDIVIDUAL_MIN: u16 = 2;
const INDIVIDUAL_MAX: u16 = 899;
const CHECK_CHARACTERS: &[u8] = b"0123456789ABCDEFHJKLMNPRSTUVWXY";

fn country(code: &str) -> Option<&str> {
    match code {
        "D" => Some("DEU"),
        _ if code.len() == COUNTRY_WIDTH => Some(code),
        _ => None,
    }
}

fn latest_birth_year(birth: &Date, reference: Date) -> u16 {
    let later = (birth.month(), birth.day()) > (reference.month(), reference.day());
    reference.year() - u16::from(later)
}

struct FinnishDetails {
    birth: Date,
    number: Option<String>,
}

fn checked_number(raw: &str, birth: &Date, reference: Date) -> Option<(Date, String)> {
    let year = birth.year() % CENTURY;
    let prefix = format!("{:02}{:02}{year:02}", birth.day(), birth.month());
    let suffix = raw.strip_prefix(&prefix)?;
    let (marker, rest) = suffix.split_at_checked(1)?;
    let (individual, check) = rest.split_at_checked(INDIVIDUAL_WIDTH)?;
    if !individual.bytes().all(|b| b.is_ascii_digit())
        || !(INDIVIDUAL_MIN..=INDIVIDUAL_MAX).contains(&individual.parse::<u16>().ok()?)
    {
        return None;
    }
    let digits = format!("{prefix}{individual}").parse::<usize>().ok()?;
    let expected = *CHECK_CHARACTERS.get(digits % CHECK_CHARACTERS.len())?;
    if check.as_bytes() != [expected] {
        return None;
    }
    let latest = latest_birth_year(birth, reference);
    let (base, separator) = match marker {
        "-" | "Y" | "X" | "W" | "V" | "U" => (LAST, marker),
        "A" | "B" | "C" | "D" | "E" | "F" => (CURRENT, marker),
        // The check character excludes the separator. Restore a missing
        // hyphen only when a birth in the newer century lies in the future.
        "<" if CURRENT + year > latest => (LAST, "-"),
        _ => return None,
    };
    if base + year > latest {
        return None;
    }
    let date = Date::new(base + year, birth.month(), birth.day()).ok()?;
    Some((date, format!("{prefix}{separator}{rest}")))
}

fn words(field: &str) -> String {
    field
        .split('<')
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

impl ParsedMrz {
    /// Primary identifier, preserving the order of all surname components.
    #[must_use]
    pub fn display_surname(&self) -> String {
        words(self.primary_identifier.as_str())
    }

    /// All secondary identifiers. A filler-only field supplies no given name.
    #[must_use]
    pub fn display_given_names(&self) -> Option<String> {
        let names = words(self.secondary_identifier.as_str());
        (!names.is_empty()).then_some(names)
    }

    /// Surname followed by all given names for the identity row.
    #[must_use]
    pub fn display_name(&self) -> String {
        let mut line = self.display_surname();
        if let Some(given) = self.display_given_names() {
            line.push(' ');
            line.push_str(&given);
        }
        line
    }

    /// Three-letter issuing code for disclosure, including Germany's short code.
    #[must_use]
    pub fn display_issuing_country(&self) -> Option<&str> {
        country(self.issuing_country.as_str())
    }

    /// Three-letter nationality code for disclosure, including Germany's short code.
    #[must_use]
    pub fn display_nationality(&self) -> Option<&str> {
        country(self.nationality.as_str())
    }

    /// Sex for disclosure, with X representing the MRZ unspecified marker.
    #[must_use]
    pub const fn display_sex(&self) -> &'static str {
        match self.sex {
            MrzSex::Male => "M",
            MrzSex::Female => "F",
            MrzSex::Unspecified => "X",
        }
    }

    fn finnish_details(&self, reference: Date) -> Option<FinnishDetails> {
        if self.issuing_country.as_str() != "FIN" {
            return None;
        }
        let validate = |raw: &str| checked_number(raw, self.date_of_birth.date(), reference);
        let first = self.optional_data.as_deref().and_then(validate);
        let second = if self.format() == MrzFormat::Td1 {
            self.optional_data_2.as_deref().and_then(validate)
        } else {
            None
        };
        let (birth, number) = match (first, second) {
            (Some((a, left)), Some((b, right))) => {
                if a != b {
                    return None;
                }
                (a, (left == right).then_some(left))
            }
            (a, b) => {
                let (birth, number) = a.or(b)?;
                (birth, Some(number))
            }
        };
        Some(FinnishDetails { birth, number })
    }

    /// Use a validated Finnish number's century or the most recent matching
    /// date no later than the reference date.
    ///
    /// # Errors
    /// Rejects a future date or a leap day invalid in the resolved century.
    pub fn display_birth_date(&self, reference: Date) -> Result<Date, Iso8601Error> {
        if let Some(details) = self.finnish_details(reference) {
            return Ok(details.birth);
        }
        let date = self.date_of_birth.date();
        let year = date.year() % CENTURY;
        let latest = latest_birth_year(date, reference);
        let resolved = if CURRENT + year <= latest {
            CURRENT + year
        } else {
            LAST + year
        };
        if resolved > latest {
            return Err(Iso8601Error::YearOutOfRange {
                year: resolved,
                min: LAST,
                max: latest,
            });
        }
        Date::new(resolved, date.month(), date.day())
    }

    /// Interpret expiry in the 1980 to 2079 window used by the Apple reader.
    ///
    /// # Errors
    /// Rejects a leap day invalid in the resolved century.
    pub fn display_expiry_date(&self) -> Result<Date, Iso8601Error> {
        let date = self.date_of_expiry.date();
        let year = date.year() % CENTURY;
        let base = if year >= EXPIRY_PIVOT { LAST } else { CURRENT };
        Date::new(base + year, date.month(), date.day())
    }

    /// Finnish personal number when its century separator is unambiguous
    /// and the validated fields agree. Never disclose unrelated optional data.
    #[must_use]
    pub fn display_personal_number(&self, reference: Date) -> Option<String> {
        self.finnish_details(reference)?.number
    }
}
