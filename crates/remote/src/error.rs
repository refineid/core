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
    /// The digest equaled a degenerate sentinel (all-zero, all-ones,
    /// big-endian 1, or little-endian 1).
    DegenerateDigest,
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
            Self::DegenerateDigest => {
                formatter.write_str("digest equals a degenerate sentinel value")
            }
        }
    }
}

impl core::error::Error for RemoteOperationError {}
