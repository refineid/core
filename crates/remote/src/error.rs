// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::fmt;

#[cfg(doc)]
use crate::display::DISPLAY_TEXT_MAX;

/// Why a vocabulary value could not be constructed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteOperationError {
    /// The name is outside its closed registry.
    UnknownName,
    /// Consent display text was empty or blank.
    EmptyDisplayText,
    /// Consent display text exceeded [`DISPLAY_TEXT_MAX`] UTF-8 bytes.
    DisplayTextTooLong,
    /// Consent display text contained a forbidden control, separator,
    /// bidirectional, or invisible format character.
    InvalidDisplayText,
    /// The signature scheme and hash combination is outside the closed registry.
    UnsupportedScheme,
    /// The digest length is not the scheme's registered length.
    DigestLength {
        /// The scheme's registered digest length.
        expected: usize,
        /// The rejected input length.
        got: usize,
    },
    /// A raw digest's byte length is not one of the registered lengths.
    UnsupportedDigestLength {
        /// The rejected input length.
        got: usize,
    },
}

impl fmt::Display for RemoteOperationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownName => formatter.write_str("name outside the closed registry"),
            Self::EmptyDisplayText => formatter.write_str("consent display text is empty"),
            Self::DisplayTextTooLong => {
                formatter.write_str("consent display text exceeds the bound")
            }
            Self::InvalidDisplayText => {
                formatter.write_str("consent display text contains a forbidden character")
            }
            Self::UnsupportedScheme => {
                formatter.write_str("signature scheme is outside the closed registry")
            }
            Self::DigestLength { expected, got } => {
                write!(
                    formatter,
                    "digest length {got} where {expected} is registered"
                )
            }
            Self::UnsupportedDigestLength { got } => {
                write!(formatter, "raw digest length {got} is not registered")
            }
        }
    }
}

impl core::error::Error for RemoteOperationError {}
