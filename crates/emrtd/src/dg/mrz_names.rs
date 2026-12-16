// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Validated MRZ primary and secondary identifier types (`MrzSurname`,
//! `MrzGivenName`) per ICAO Doc 9303 Part 3.

use core::fmt;
use core::ops::Deref;

use refineid_cms::identity::{FreeTextError, NativeName};

/// Maximum byte length of a single MRZ identifier (ICAO 9303-3).
pub const MRZ_NAME_MAX_BYTES: usize = 39;

/// Error returned when validating an MRZ identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MrzNameError {
    /// Input was empty.
    Empty,
    /// Input exceeded [`MRZ_NAME_MAX_BYTES`].
    TooLong {
        /// Actual byte length.
        got: usize,
        /// Cap breached.
        max: usize,
    },
    /// Byte outside uppercase ASCII `A..=Z` or filler `<`.
    InvalidChar {
        /// Zero-based byte offset.
        at: usize,
        /// Offending byte.
        byte: u8,
    },
}

impl fmt::Display for MrzNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("MRZ name cannot be empty"),
            Self::TooLong { got, max } => {
                write!(f, "MRZ name length {got} bytes exceeds maximum {max}")
            }
            Self::InvalidChar { at, byte } => {
                write!(
                    f,
                    "MRZ name byte {byte:#04x} at index {at} is not in [A-Z<]"
                )
            }
        }
    }
}

impl core::error::Error for MrzNameError {}

fn validate_mrz_name(value: &str) -> Result<(), MrzNameError> {
    if value.is_empty() {
        return Err(MrzNameError::Empty);
    }
    if value.len() > MRZ_NAME_MAX_BYTES {
        return Err(MrzNameError::TooLong {
            got: value.len(),
            max: MRZ_NAME_MAX_BYTES,
        });
    }
    for (at, byte) in value.bytes().enumerate() {
        if !(byte.is_ascii_uppercase() || byte == b'<') {
            return Err(MrzNameError::InvalidChar { at, byte });
        }
    }
    Ok(())
}

/// MRZ primary identifier (surname), transliterated (`A-Z` and `<`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MrzSurname(String);

impl MrzSurname {
    /// Validate and construct an [`MrzSurname`].
    ///
    /// # Errors
    /// Returns [`MrzNameError`] if empty, overlength, or containing invalid
    /// characters.
    pub fn new(value: String) -> Result<Self, MrzNameError> {
        validate_mrz_name(&value)?;
        Ok(Self(value))
    }

    /// Borrow the raw MRZ surname (`A-Z` and `<`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Render inner `<` fillers as spaces and trim trailing fillers.
    #[must_use]
    pub fn spaced(&self) -> String {
        self.0.trim_end_matches('<').replace('<', " ")
    }

    /// Title-cased approximation when DG11 is unavailable.
    ///
    /// # Errors
    /// Returns [`FreeTextError`] if the spaced form is empty.
    pub fn to_native(&self) -> Result<NativeName, FreeTextError> {
        NativeName::from_legacy_uppercase(&self.spaced())
    }
}

impl Deref for MrzSurname {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for MrzSurname {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MrzSurname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// MRZ secondary identifier (given names), transliterated (`A-Z` and `<`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MrzGivenName(String);

impl MrzGivenName {
    /// Validate and construct an [`MrzGivenName`].
    ///
    /// # Errors
    /// Returns [`MrzNameError`] if empty, overlength, or containing invalid
    /// characters.
    pub fn new(value: String) -> Result<Self, MrzNameError> {
        validate_mrz_name(&value)?;
        Ok(Self(value))
    }

    /// Borrow the raw MRZ given names (`A-Z` and `<`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Render inner `<` fillers as spaces and trim trailing fillers.
    #[must_use]
    pub fn spaced(&self) -> String {
        self.0.trim_end_matches('<').replace('<', " ")
    }

    /// Title-cased approximation when DG11 is unavailable.
    ///
    /// # Errors
    /// Returns [`FreeTextError`] if the spaced form is empty.
    pub fn to_native(&self) -> Result<NativeName, FreeTextError> {
        NativeName::from_legacy_uppercase(&self.spaced())
    }
}

impl Deref for MrzGivenName {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for MrzGivenName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MrzGivenName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
