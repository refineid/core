// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! ICAO Doc 9303 alpha-3 and ISO 3166-1 alpha-2 country code newtypes and
//! mapping table for MRZ and Document Signer Certificate cross-checks
//! (BSI TR-03135-1 section 4.6.4.5).

use core::fmt;

use refineid_cms::oid::known;
use refineid_cms::x509::Name;

/// Maximum ASCII letter length of an ICAO MRZ country code.
const ICAO_MAX_LEN: usize = 3;
/// Exact ASCII letter length of an ISO 3166-1 alpha-2 country code.
const ISO_ALPHA2_LEN: usize = 2;

/// One ICAO alpha-3 to ISO 3166-1 alpha-2 country mapping row.
struct CountryCode {
    icao: &'static str,
    iso: &'static str,
}

const TABLE: &[CountryCode] = &[
    CountryCode {
        icao: "AUT",
        iso: "AT",
    },
    CountryCode {
        icao: "BEL",
        iso: "BE",
    },
    CountryCode {
        icao: "BGR",
        iso: "BG",
    },
    CountryCode {
        icao: "CHE",
        iso: "CH",
    },
    CountryCode {
        icao: "CYP",
        iso: "CY",
    },
    CountryCode {
        icao: "CZE",
        iso: "CZ",
    },
    CountryCode {
        icao: "DEU",
        iso: "DE",
    },
    CountryCode {
        icao: "DNK",
        iso: "DK",
    },
    CountryCode {
        icao: "ESP",
        iso: "ES",
    },
    CountryCode {
        icao: "EST",
        iso: "EE",
    },
    CountryCode {
        icao: "FIN",
        iso: "FI",
    },
    CountryCode {
        icao: "FRA",
        iso: "FR",
    },
    CountryCode {
        icao: "GBR",
        iso: "GB",
    },
    CountryCode {
        icao: "GRC",
        iso: "GR",
    },
    CountryCode {
        icao: "HRV",
        iso: "HR",
    },
    CountryCode {
        icao: "HUN",
        iso: "HU",
    },
    CountryCode {
        icao: "IRL",
        iso: "IE",
    },
    CountryCode {
        icao: "ISL",
        iso: "IS",
    },
    CountryCode {
        icao: "ITA",
        iso: "IT",
    },
    CountryCode {
        icao: "LIE",
        iso: "LI",
    },
    CountryCode {
        icao: "LTU",
        iso: "LT",
    },
    CountryCode {
        icao: "LUX",
        iso: "LU",
    },
    CountryCode {
        icao: "LVA",
        iso: "LV",
    },
    CountryCode {
        icao: "MLT",
        iso: "MT",
    },
    CountryCode {
        icao: "NLD",
        iso: "NL",
    },
    CountryCode {
        icao: "NOR",
        iso: "NO",
    },
    CountryCode {
        icao: "POL",
        iso: "PL",
    },
    CountryCode {
        icao: "PRT",
        iso: "PT",
    },
    CountryCode {
        icao: "ROU",
        iso: "RO",
    },
    CountryCode {
        icao: "SVK",
        iso: "SK",
    },
    CountryCode {
        icao: "SVN",
        iso: "SI",
    },
    CountryCode {
        icao: "SWE",
        iso: "SE",
    },
    CountryCode {
        icao: "AUS",
        iso: "AU",
    },
    CountryCode {
        icao: "BRA",
        iso: "BR",
    },
    CountryCode {
        icao: "CAN",
        iso: "CA",
    },
    CountryCode {
        icao: "CHN",
        iso: "CN",
    },
    CountryCode {
        icao: "IND",
        iso: "IN",
    },
    CountryCode {
        icao: "JPN",
        iso: "JP",
    },
    CountryCode {
        icao: "KOR",
        iso: "KR",
    },
    CountryCode {
        icao: "MEX",
        iso: "MX",
    },
    CountryCode {
        icao: "NZL",
        iso: "NZ",
    },
    CountryCode {
        icao: "RUS",
        iso: "RU",
    },
    CountryCode {
        icao: "TUR",
        iso: "TR",
    },
    CountryCode {
        icao: "UKR",
        iso: "UA",
    },
    CountryCode {
        icao: "USA",
        iso: "US",
    },
];

/// ICAO 9303 country code from the MRZ (uppercase ASCII letters, 1 to 3 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IcaoCountry(String);

/// ISO 3166-1 alpha-2 country code (exactly 2 uppercase ASCII letters).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IsoAlpha2(String);

/// Error returned when validating a country code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountryError {
    /// Input was empty.
    Empty,
    /// Input byte length did not match the expected code width.
    WrongLength {
        /// Human-readable expected shape.
        expected: &'static str,
        /// Actual byte length received.
        got: usize,
    },
    /// Input contained a non-ASCII-letter byte.
    NotAsciiLetter {
        /// Zero-based byte offset of the invalid character.
        at: usize,
        /// The offending byte.
        byte: u8,
    },
}

impl fmt::Display for CountryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("country code cannot be empty"),
            Self::WrongLength { expected, got } => {
                write!(
                    f,
                    "country code wrong length: expected {expected}, got {got}"
                )
            }
            Self::NotAsciiLetter { at, byte } => write!(
                f,
                "country code must be ASCII letters only; non-letter at offset {at}: byte {byte:#04x}"
            ),
        }
    }
}

impl core::error::Error for CountryError {}

impl IcaoCountry {
    /// Parse a filler-stripped ICAO MRZ country code (1 to 3 ASCII letters),
    /// uppercasing at construction.
    ///
    /// # Errors
    /// Returns [`CountryError`] if empty, longer than 3 letters, or containing
    /// non-ASCII-letter bytes.
    pub fn new(s: &str) -> Result<Self, CountryError> {
        let bytes = s.as_bytes();
        if bytes.is_empty() {
            return Err(CountryError::Empty);
        }
        if bytes.len() > ICAO_MAX_LEN {
            return Err(CountryError::WrongLength {
                expected: "1-3 ASCII letters",
                got: bytes.len(),
            });
        }
        for (at, &byte) in bytes.iter().enumerate() {
            if !byte.is_ascii_alphabetic() {
                return Err(CountryError::NotAsciiLetter { at, byte });
            }
        }
        Ok(Self(s.to_ascii_uppercase()))
    }

    /// Borrow the uppercase ICAO country string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Look up the corresponding ISO 3166-1 alpha-2 country code.
    #[must_use]
    pub fn to_iso_alpha2(&self) -> Option<IsoAlpha2> {
        // Germany's legacy single-letter ICAO MRZ code ("D").
        if self.0 == "D" {
            return Some(IsoAlpha2("DE".to_owned()));
        }
        TABLE
            .iter()
            .find(|row| row.icao == self.0)
            .map(|row| IsoAlpha2(row.iso.to_owned()))
    }
}

impl fmt::Display for IcaoCountry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for IcaoCountry {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl IsoAlpha2 {
    /// Parse an ISO 3166-1 alpha-2 country code (exactly 2 ASCII letters),
    /// uppercasing at construction.
    ///
    /// # Errors
    /// Returns [`CountryError`] if empty, not 2 letters, or containing
    /// non-ASCII-letter bytes.
    pub fn new(s: &str) -> Result<Self, CountryError> {
        let bytes = s.as_bytes();
        if bytes.is_empty() {
            return Err(CountryError::Empty);
        }
        if bytes.len() != ISO_ALPHA2_LEN {
            return Err(CountryError::WrongLength {
                expected: "2 ASCII letters",
                got: bytes.len(),
            });
        }
        for (at, &byte) in bytes.iter().enumerate() {
            if !byte.is_ascii_alphabetic() {
                return Err(CountryError::NotAsciiLetter { at, byte });
            }
        }
        Ok(Self(s.to_ascii_uppercase()))
    }

    /// Borrow the uppercase ISO alpha-2 country string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IsoAlpha2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for IsoAlpha2 {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Extract the `countryName` (`C`) attribute from an X.509 [`Name`] as a
/// validated [`IsoAlpha2`].
#[must_use]
pub fn name_country(name: Name<'_>) -> Option<IsoAlpha2> {
    let raw = name.dn_attribute(known::COUNTRY_NAME)?;
    IsoAlpha2::new(raw.trim()).ok()
}

#[cfg(test)]
mod tests {
    use super::{CountryError, IcaoCountry, IsoAlpha2};

    #[test]
    fn icao_maps_to_iso_alpha2_for_eu_states_and_legacy_germany() {
        assert_eq!(
            IcaoCountry::new("fin")
                .expect("FIN")
                .to_iso_alpha2()
                .as_ref()
                .map(IsoAlpha2::as_str),
            Some("FI")
        );
        assert_eq!(
            IcaoCountry::new("EST")
                .expect("EST")
                .to_iso_alpha2()
                .as_ref()
                .map(IsoAlpha2::as_str),
            Some("EE")
        );
        assert_eq!(
            IcaoCountry::new("D")
                .expect("D")
                .to_iso_alpha2()
                .as_ref()
                .map(IsoAlpha2::as_str),
            Some("DE")
        );
    }

    #[test]
    fn invalid_codes_are_rejected() {
        assert_eq!(IcaoCountry::new(""), Err(CountryError::Empty));
        assert!(matches!(
            IcaoCountry::new("FINN"),
            Err(CountryError::WrongLength { .. })
        ));
        assert!(matches!(
            IsoAlpha2::new("F1"),
            Err(CountryError::NotAsciiLetter { .. })
        ));
    }
}
