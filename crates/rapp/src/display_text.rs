// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Bounded, single-line human-readable text for RAPP prompts and labels.

use core::fmt;
use core::ops::RangeInclusive;

/// Byte-length bounds of every string a holder is shown (RAPP v26.11.8
/// §9.2, §9.3, §11 item 1).
pub const DISPLAY_TEXT_BYTES: RangeInclusive<usize> = 1..=256;

/// Unicode `Cf` soft hyphen (U+00AD).
const SOFT_HYPHEN: char = '\u{00AD}';
/// Unicode `Cf` Arabic letter mark (U+061C).
const ARABIC_LETTER_MARK: char = '\u{061C}';
/// Unicode `Cf` Mongolian vowel separator (U+180E).
const MONGOLIAN_VOWEL_SEPARATOR: char = '\u{180E}';
/// Unicode `Cf` zero-width space, joiners, and direction marks.
const ZERO_WIDTH_AND_MARKS: RangeInclusive<char> = '\u{200B}'..='\u{200F}';
/// Unicode `Zl` line separator (U+2028).
const LINE_SEPARATOR: char = '\u{2028}';
/// Unicode `Zp` paragraph separator (U+2029).
const PARAGRAPH_SEPARATOR: char = '\u{2029}';
/// Unicode `Cf` bidirectional embeddings and overrides.
const BIDI_EMBEDDINGS_AND_OVERRIDES: RangeInclusive<char> = '\u{202A}'..='\u{202E}';
/// Unicode `Cf` word joiner and invisible math operators.
const WORD_JOINER_AND_INVISIBLES: RangeInclusive<char> = '\u{2060}'..='\u{2064}';
/// Unicode `Cf` bidirectional isolates.
const BIDI_ISOLATES: RangeInclusive<char> = '\u{2066}'..='\u{2069}';
/// Unicode `Cf` byte order mark / zero-width no-break space (U+FEFF).
const BYTE_ORDER_MARK: char = '\u{FEFF}';
/// Unicode `Cf` deprecated tag characters.
const TAG_CHARACTERS: RangeInclusive<char> = '\u{E0000}'..='\u{E007F}';

/// One line of text a holder reads: 1 to 256 UTF-8 bytes, non-blank, and
/// free of C0/C1 control characters, line/paragraph separators,
/// bidirectional controls, zero-width joiners, and invisible format code
/// points.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisplayText(String);

/// Why a string is not valid [`DisplayText`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisplayTextError {
    /// Byte length is outside [`DISPLAY_TEXT_BYTES`].
    Length,
    /// Contains only whitespace.
    Blank,
    /// Contains a control, separator, bidirectional, or invisible format
    /// code point.
    ForbiddenCodePoint,
}

impl fmt::Display for DisplayTextError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Length => "display text length is outside 1..=256 bytes",
            Self::Blank => "display text is blank",
            Self::ForbiddenCodePoint => {
                "display text contains a forbidden control or format character"
            }
        })
    }
}

impl core::error::Error for DisplayTextError {}

impl DisplayText {
    /// Validate and adopt `value` as [`DisplayText`].
    ///
    /// # Errors
    /// [`DisplayTextError`] when `value` is outside [`DISPLAY_TEXT_BYTES`],
    /// blank, or contains any forbidden code point.
    pub fn reconstruct(value: String) -> Result<Self, DisplayTextError> {
        if !DISPLAY_TEXT_BYTES.contains(&value.len()) {
            return Err(DisplayTextError::Length);
        }
        if value.trim().is_empty() {
            return Err(DisplayTextError::Blank);
        }
        if value.chars().any(is_forbidden_display_code_point) {
            return Err(DisplayTextError::ForbiddenCodePoint);
        }
        Ok(Self(value))
    }

    /// Borrow the validated text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume and return the underlying string.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl From<DisplayText> for String {
    fn from(text: DisplayText) -> Self {
        text.0
    }
}

/// Whether `code_point` can forge, reorder, split lines, or hide text on
/// a holder's confirmation screen.
pub(crate) fn is_forbidden_display_code_point(code_point: char) -> bool {
    code_point.is_control()
        || matches!(
            code_point,
            SOFT_HYPHEN
                | ARABIC_LETTER_MARK
                | MONGOLIAN_VOWEL_SEPARATOR
                | BYTE_ORDER_MARK
                | LINE_SEPARATOR
                | PARAGRAPH_SEPARATOR
        )
        || ZERO_WIDTH_AND_MARKS.contains(&code_point)
        || BIDI_EMBEDDINGS_AND_OVERRIDES.contains(&code_point)
        || WORD_JOINER_AND_INVISIBLES.contains(&code_point)
        || BIDI_ISOLATES.contains(&code_point)
        || TAG_CHARACTERS.contains(&code_point)
}

#[cfg(test)]
mod tests {
    use super::{DISPLAY_TEXT_BYTES, DisplayText, DisplayTextError};

    #[test]
    fn display_text_accepts_the_spec_bounds() {
        let min = "a".repeat(*DISPLAY_TEXT_BYTES.start());
        let max = "a".repeat(*DISPLAY_TEXT_BYTES.end());
        assert!(DisplayText::reconstruct(min).is_ok());
        assert!(DisplayText::reconstruct(max).is_ok());
    }

    #[test]
    fn display_text_rejects_over_spec_length() {
        let over = "a".repeat(DISPLAY_TEXT_BYTES.end() + 1);
        assert_eq!(
            DisplayText::reconstruct(over),
            Err(DisplayTextError::Length)
        );
        assert_eq!(
            DisplayText::reconstruct(String::new()),
            Err(DisplayTextError::Length)
        );
    }

    #[test]
    fn display_text_rejects_blank() {
        for blank in [" ", "   ", "\u{00A0}"] {
            assert_eq!(
                DisplayText::reconstruct(blank.to_owned()),
                Err(DisplayTextError::Blank)
            );
        }
    }

    #[test]
    fn display_text_rejects_control_characters() {
        assert_eq!(
            DisplayText::reconstruct("contract.pdf\nfake.pdf".to_owned()),
            Err(DisplayTextError::ForbiddenCodePoint)
        );
        assert_eq!(
            DisplayText::reconstruct("contract\u{0085}fake".to_owned()),
            Err(DisplayTextError::ForbiddenCodePoint)
        );
        assert_eq!(
            DisplayText::reconstruct("contract\u{2028}fake".to_owned()),
            Err(DisplayTextError::ForbiddenCodePoint)
        );
    }

    #[test]
    fn display_text_rejects_bidi_controls() {
        assert_eq!(
            DisplayText::reconstruct("contract\u{202E}fdp.exe".to_owned()),
            Err(DisplayTextError::ForbiddenCodePoint)
        );
        assert_eq!(
            DisplayText::reconstruct("contract\u{2067}fake".to_owned()),
            Err(DisplayTextError::ForbiddenCodePoint)
        );
    }

    #[test]
    fn display_text_rejects_invisible_characters() {
        for invisible in ['\u{200B}', '\u{2060}', '\u{FEFF}', '\u{E0041}'] {
            let text = format!("contract{invisible}.pdf");
            assert_eq!(
                DisplayText::reconstruct(text),
                Err(DisplayTextError::ForbiddenCodePoint),
                "code point {invisible:?} must be refused"
            );
        }
    }
}
