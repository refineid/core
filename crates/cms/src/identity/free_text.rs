// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Free-text validation and legacy uppercase name normalization.

use core::fmt;
use core::ops::{Deref, RangeInclusive};

/// Unicode `Cf` soft hyphen (U+00AD).
const SOFT_HYPHEN: char = '\u{00AD}';
/// Unicode `Cf` Arabic letter mark (U+061C).
const ARABIC_LETTER_MARK: char = '\u{061C}';
/// Unicode `Cf` Mongolian vowel separator (U+180E).
const MONGOLIAN_VOWEL_SEPARATOR: char = '\u{180E}';
/// Unicode `Cf` zero-width space, joiners, and direction marks.
pub(super) const ZERO_WIDTH_AND_MARKS: RangeInclusive<char> = '\u{200B}'..='\u{200F}';
/// Unicode `Zl` line separator (U+2028).
const LINE_SEPARATOR: char = '\u{2028}';
/// Unicode `Zp` paragraph separator (U+2029).
const PARAGRAPH_SEPARATOR: char = '\u{2029}';
/// Unicode `Cf` bidirectional embeddings and overrides.
pub(super) const BIDI_EMBEDDINGS_AND_OVERRIDES: RangeInclusive<char> = '\u{202A}'..='\u{202E}';
/// Unicode `Cf` word joiner and invisible math operators.
const WORD_JOINER_AND_INVISIBLES: RangeInclusive<char> = '\u{2060}'..='\u{2064}';
/// Unicode `Cf` bidirectional isolates.
pub(super) const BIDI_ISOLATES: RangeInclusive<char> = '\u{2066}'..='\u{2069}';
/// Unicode `Cf` byte order mark / zero-width no-break space (U+FEFF).
pub(super) const BYTE_ORDER_MARK: char = '\u{FEFF}';
/// Unicode `Cf` deprecated tag characters.
const TAG_CHARACTERS: RangeInclusive<char> = '\u{E0000}'..='\u{E007F}';

fn is_forbidden_identity_code_point(code_point: char) -> bool {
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

/// Maximum byte length accepted by every free-text identity newtype.
pub const FREE_TEXT_MAX_BYTES: usize = 1024;

/// Construction error shared by every free-text identity newtype.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreeTextError {
    /// Input was zero bytes.
    Empty,
    /// Input exceeded the per-field byte budget.
    TooLong {
        /// Length of the rejected input in UTF-8 bytes.
        got: usize,
        /// The per-field byte cap that was breached.
        max: usize,
    },
    /// Input contained a control, separator, bidirectional, or invisible
    /// format code point that could spoof UI display.
    ForbiddenCodePoint,
}

impl fmt::Display for FreeTextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("free-text value cannot be empty"),
            Self::TooLong { got, max } => {
                write!(f, "free-text length {got} bytes exceeds maximum {max}")
            }
            Self::ForbiddenCodePoint => {
                f.write_str("free-text value contains a forbidden control or format character")
            }
        }
    }
}

impl core::error::Error for FreeTextError {}

/// Validated non-empty, length-bounded text slice.
struct FreeText<'a> {
    value: &'a str,
}

impl<'a> FreeText<'a> {
    fn parse(value: &'a str) -> Result<Self, FreeTextError> {
        if value.is_empty() {
            return Err(FreeTextError::Empty);
        }
        if value.len() > FREE_TEXT_MAX_BYTES {
            return Err(FreeTextError::TooLong {
                got: value.len(),
                max: FREE_TEXT_MAX_BYTES,
            });
        }
        if value.chars().any(is_forbidden_identity_code_point) {
            return Err(FreeTextError::ForbiddenCodePoint);
        }
        Ok(Self { value })
    }
}

/// Helper for normalizing legacy uppercase personal names into title case.
struct LegacyUppercaseName<'a> {
    source: FreeText<'a>,
}

impl<'a> LegacyUppercaseName<'a> {
    const fn from_validated(source: FreeText<'a>) -> Self {
        Self { source }
    }

    fn parse(source: &'a str) -> Result<Self, FreeTextError> {
        Ok(Self {
            source: FreeText::parse(source)?,
        })
    }

    fn title_case_segments(&self) -> String {
        let s = self.source.value;
        let mut out = String::with_capacity(s.len());
        let mut at_segment_start = true;
        for c in s.chars() {
            if c.is_whitespace() || c == '-' {
                out.push(c);
                at_segment_start = true;
            } else if at_segment_start {
                for upper in c.to_uppercase() {
                    out.push(upper);
                }
                at_segment_start = false;
            } else {
                for lower in c.to_lowercase() {
                    out.push(lower);
                }
            }
        }
        out
    }
}

/// Personal name in its case-normalized title-case form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NativeName(String);

impl NativeName {
    /// Normalize an uppercase or mixed-case name slot to its native
    /// title-case form.
    ///
    /// # Errors
    /// [`FreeTextError`] if `s` is empty or exceeds [`FREE_TEXT_MAX_BYTES`].
    pub fn from_legacy_uppercase(s: &str) -> Result<Self, FreeTextError> {
        let source = LegacyUppercaseName::parse(s)?;
        Ok(Self(source.title_case_segments()))
    }

    /// Normalize an already-validated name string to its native title-case form.
    pub(super) fn from_validated(s: &str) -> Self {
        Self(LegacyUppercaseName::from_validated(FreeText { value: s }).title_case_segments())
    }

    /// Borrow the title-cased native name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for NativeName {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for NativeName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NativeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for NativeName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for NativeName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Validate a single-line free-text identity field against emptiness,
/// [`FREE_TEXT_MAX_BYTES`], and forbidden control/bidi/invisible code points.
///
/// # Errors
/// Returns [`FreeTextError`] when empty, overlength, or carrying a forbidden
/// code point.
pub fn validate_free_text(s: &str) -> Result<(), FreeTextError> {
    FreeText::parse(s).map(|_| ())
}
