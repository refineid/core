// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use core::ops::RangeInclusive;

use crate::error::RemoteOperationError;

/// Maximum UTF-8 bytes of one consent display text (RAPP v26.12.25
/// sections 9.2, 9.3, and 11 item 1).
pub const DISPLAY_TEXT_MAX: usize = 256;

/// Unicode `Cf` soft hyphen (U+00AD).
const SOFT_HYPHEN: char = '\u{00AD}';
/// Unicode `Mn` combining grapheme joiner (U+034F).
const COMBINING_GRAPHEME_JOINER: char = '\u{034F}';
/// Unicode `Cf` Arabic letter mark (U+061C).
const ARABIC_LETTER_MARK: char = '\u{061C}';
/// Unicode `Lo` Hangul choseong and jungseong fillers (U+115F..=U+1160).
const HANGUL_FILLERS: RangeInclusive<char> = '\u{115F}'..='\u{1160}';
/// Unicode `Cf` Khmer vowel inherent AQ and AA (U+17B4..=U+17B5).
const KHMER_INHERENT_VOWELS: RangeInclusive<char> = '\u{17B4}'..='\u{17B5}';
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
/// Unicode `So` Braille pattern blank (U+2800).
const BRAILLE_PATTERN_BLANK: char = '\u{2800}';
/// Unicode `Lo` Hangul filler (U+3164).
const HANGUL_FILLER: char = '\u{3164}';
/// Unicode `Cf` byte order mark / zero-width no-break space (U+FEFF).
const BYTE_ORDER_MARK: char = '\u{FEFF}';
/// Unicode `Lo` halfwidth Hangul filler (U+FFA0).
const HALFWIDTH_HANGUL_FILLER: char = '\u{FFA0}';
/// Unicode `Cf` deprecated tag characters.
const TAG_CHARACTERS: RangeInclusive<char> = '\u{E0000}'..='\u{E007F}';

/// Bounded, single-line, non-blank consent display text (RAPP v26.12.25
/// sections 9.2, 9.3, and 11 item 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayText(String);

impl DisplayText {
    /// Validates consent display text once at the boundary.
    ///
    /// # Errors
    ///
    /// Fails when the text is empty/blank, exceeds [`DISPLAY_TEXT_MAX`] UTF-8
    /// bytes, or contains control, separator, bidirectional, or invisible
    /// format code points.
    pub fn new(text: String) -> Result<Self, RemoteOperationError> {
        if text.is_empty() || text.trim().is_empty() {
            return Err(RemoteOperationError::EmptyDisplayText);
        }
        if text.len() > DISPLAY_TEXT_MAX {
            return Err(RemoteOperationError::DisplayTextTooLong);
        }
        if text.chars().any(is_forbidden_display_code_point) {
            return Err(RemoteOperationError::InvalidDisplayText);
        }
        Ok(Self(text))
    }

    /// The validated text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_forbidden_display_code_point(code_point: char) -> bool {
    code_point.is_control()
        || matches!(
            code_point,
            SOFT_HYPHEN
                | COMBINING_GRAPHEME_JOINER
                | ARABIC_LETTER_MARK
                | MONGOLIAN_VOWEL_SEPARATOR
                | BRAILLE_PATTERN_BLANK
                | HANGUL_FILLER
                | HALFWIDTH_HANGUL_FILLER
                | BYTE_ORDER_MARK
                | LINE_SEPARATOR
                | PARAGRAPH_SEPARATOR
        )
        || HANGUL_FILLERS.contains(&code_point)
        || KHMER_INHERENT_VOWELS.contains(&code_point)
        || ZERO_WIDTH_AND_MARKS.contains(&code_point)
        || BIDI_EMBEDDINGS_AND_OVERRIDES.contains(&code_point)
        || WORD_JOINER_AND_INVISIBLES.contains(&code_point)
        || BIDI_ISOLATES.contains(&code_point)
        || TAG_CHARACTERS.contains(&code_point)
}
