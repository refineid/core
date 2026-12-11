// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The name an endpoint gives itself (RAPP v26.11.8 section 4.3 item 3).

use core::fmt;

use crate::display_text::is_forbidden_display_code_point;

/// Most UTF-8 bytes a `display_name` or a `platform` carries (RAPP
/// v26.11.8 section 7.1, `display_name_max_bytes`).
pub const DISPLAY_NAME_MAX_BYTES: usize = 256;

/// The name an endpoint sends for itself in `pairing.hello`,
/// `session.ready` and `session.hello`, as the peer shows it and stores it
/// in the pair record (section 4.3 items 3 and 4). It is 1 to
/// [`DISPLAY_NAME_MAX_BYTES`] bytes of UTF-8 holding at least one
/// character that is not white space. A label for people: no pairing is
/// found, matched, replaced or revoked by it.
#[derive(Clone, PartialEq, Eq)]
pub struct DisplayName(String);

impl DisplayName {
    /// The name `text`, as an endpoint sends it or the peer received it.
    ///
    /// # Errors
    /// [`DisplayNameError`] when `text` is blank or longer than
    /// [`DISPLAY_NAME_MAX_BYTES`].
    pub fn parse(text: String) -> Result<Self, DisplayNameError> {
        check_label(&text)?;
        Ok(Self(text))
    }

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DisplayName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("DisplayName").field(&self.0).finish()
    }
}

impl From<DisplayName> for String {
    fn from(name: DisplayName) -> Self {
        name.0
    }
}

/// Why a name is not a display name, or a platform description is not one
/// (section 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisplayNameError {
    /// The text is empty or holds white space alone.
    Blank,
    /// The text is longer than [`DISPLAY_NAME_MAX_BYTES`].
    TooLong,
    /// The text holds a control, separator, bidirectional, or invisible
    /// format code point.
    ForbiddenCodePoint,
}

impl fmt::Display for DisplayNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Blank => "the name is blank",
            Self::TooLong => "the name is longer than 256 bytes",
            Self::ForbiddenCodePoint => "the name contains a forbidden control or format character",
        })
    }
}

impl core::error::Error for DisplayNameError {}

/// The predicate `display_name` and `platform` share: 1 to
/// [`DISPLAY_NAME_MAX_BYTES`] bytes of UTF-8 holding a character that is
/// not white space and no control, separator, bidirectional, or
/// invisible format code point (section 7.1).
pub(crate) fn check_label(text: &str) -> Result<(), DisplayNameError> {
    if text.len() > DISPLAY_NAME_MAX_BYTES {
        Err(DisplayNameError::TooLong)
    } else if text.trim().is_empty() {
        Err(DisplayNameError::Blank)
    } else if text.chars().any(is_forbidden_display_code_point) {
        Err(DisplayNameError::ForbiddenCodePoint)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{DISPLAY_NAME_MAX_BYTES, DisplayName, DisplayNameError};

    #[test]
    fn the_bound_counts_bytes() {
        let at_bound = "a".repeat(DISPLAY_NAME_MAX_BYTES);
        assert!(DisplayName::parse(at_bound.clone()).is_ok());
        assert_eq!(
            DisplayName::parse(at_bound + "a"),
            Err(DisplayNameError::TooLong)
        );
        let two_byte_character = "\u{f6}";
        let half = DISPLAY_NAME_MAX_BYTES / two_byte_character.len();
        assert!(DisplayName::parse(two_byte_character.repeat(half)).is_ok());
        assert_eq!(
            DisplayName::parse(two_byte_character.repeat(half) + "a"),
            Err(DisplayNameError::TooLong)
        );
    }

    #[test]
    fn a_blank_name_is_refused() {
        for blank in ["", " ", " \t ", "\u{a0}"] {
            assert_eq!(
                DisplayName::parse(blank.to_owned()),
                Err(DisplayNameError::Blank),
                "{blank:?}"
            );
        }
        assert!(DisplayName::parse(" x ".to_owned()).is_ok());
    }
}
