// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Stamp language selection and localized advice texts.

use super::glyphs::representable;

/// The language the middle lines are in; the band carries two others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampLanguage {
    /// Finnish in the middle; Swedish along the top, English along the bottom.
    Finnish,
    /// Swedish in the middle; Finnish along the top, English along the bottom.
    Swedish,
    /// English in the middle; Finnish along the top, Swedish along the bottom.
    English,
    /// Estonian in the middle; English along the top, Finnish along the bottom.
    Estonian,
}

/// The bits of a Windows language identifier that name the language,
/// `PRIMARYLANGID` of winnt.h.
const PRIMARY_LANGUAGE_MASK: u16 = 0x03ff;
/// `LANG_FINNISH` of winnt.h.
const LANGUAGE_FINNISH: u16 = 0x0b;
/// `LANG_SWEDISH` of winnt.h.
const LANGUAGE_SWEDISH: u16 = 0x1d;
/// `LANG_ESTONIAN` of winnt.h.
const LANGUAGE_ESTONIAN: u16 = 0x25;

/// The language code of a POSIX (`language[_territory][.codeset][@modifier]`,
/// POSIX.1-2017 XBD 8.2) or BCP 47 (`language-region`) locale name ends at the
/// first of these.
const LOCALE_LANGUAGE_ENDS: &[char] = &['_', '-', '.', '@'];
/// The ISO 639-1 codes of the languages the stamp carries besides English.
const LANGUAGE_CODE_FINNISH: &str = "fi";
const LANGUAGE_CODE_SWEDISH: &str = "sv";
const LANGUAGE_CODE_ESTONIAN: &str = "et";
/// The locale variables that name the language of messages, in the order
/// POSIX.1-2017 XBD 8.2 gives them precedence.
#[cfg(unix)]
const MESSAGE_LOCALE_VARIABLES: &[&str] = &["LC_ALL", "LC_MESSAGES", "LANG"];

impl StampLanguage {
    /// The stamp language of a Windows language identifier, judged by
    /// its primary language whatever its region; English for any
    /// language the stamp does not carry.
    #[must_use]
    pub const fn for_windows_language(language_id: u16) -> Self {
        match language_id & PRIMARY_LANGUAGE_MASK {
            LANGUAGE_FINNISH => Self::Finnish,
            LANGUAGE_SWEDISH => Self::Swedish,
            LANGUAGE_ESTONIAN => Self::Estonian,
            _ => Self::English,
        }
    }

    /// The stamp language of a POSIX locale name, judged by its language
    /// code whatever its territory or codeset; English for any language
    /// the stamp does not carry, `C` and `POSIX` included.
    #[must_use]
    pub fn for_locale(name: &str) -> Self {
        let code = name.split(LOCALE_LANGUAGE_ENDS).next().unwrap_or_default();
        if code.eq_ignore_ascii_case(LANGUAGE_CODE_FINNISH) {
            Self::Finnish
        } else if code.eq_ignore_ascii_case(LANGUAGE_CODE_SWEDISH) {
            Self::Swedish
        } else if code.eq_ignore_ascii_case(LANGUAGE_CODE_ESTONIAN) {
            Self::Estonian
        } else {
            Self::English
        }
    }

    /// The stamp language of the process's message locale: the first of
    /// `LC_ALL`, `LC_MESSAGES` and `LANG` set and non-empty; English when
    /// none is.
    #[cfg(unix)]
    #[must_use]
    pub fn for_process_locale() -> Self {
        Self::for_message_locale(|name| std::env::var(name).ok())
    }

    /// The stamp language of the first message locale variable `lookup`
    /// finds set and non-empty; English when none is.
    #[cfg(unix)]
    pub(super) fn for_message_locale(lookup: impl Fn(&str) -> Option<String>) -> Self {
        MESSAGE_LOCALE_VARIABLES
            .iter()
            .filter_map(|name| lookup(name))
            .find(|value| !value.is_empty())
            .map_or(Self::English, |value| Self::for_locale(&value))
    }
}

/// The mark reserves a stack of four lines inside its inner ring.
pub(super) const CENTRE_LINE_COUNT: usize = 4;
pub(super) type CentreLines = [&'static str; CENTRE_LINE_COUNT];

pub(super) const FINNISH_WORDS: CentreLines = [
    "TARKASTA",
    "ASIAKIRJAN",
    "S\u{00C4}HK\u{00D6}INEN",
    "ALLEKIRJOITUS",
];
pub(super) const SWEDISH_WORDS: CentreLines =
    ["KONTROLLERA", "DOKUMENTETS", "ELEKTRONISKA", "SIGNATUR"];
pub(super) const ENGLISH_WORDS: CentreLines = ["CHECK", "DOCUMENT", "ELECTRONIC", "SIGNATURE"];
pub(super) const ESTONIAN_WORDS: CentreLines =
    ["KONTROLLI", "DOKUMENDI", "ELEKTROONILIST", "ALLKIRJA"];
pub(super) const FINNISH_BAND: &str = "TARKASTA ASIAKIRJAN S\u{00C4}HK\u{00D6}INEN ALLEKIRJOITUS";
pub(super) const SWEDISH_BAND: &str = "KONTROLLERA DOKUMENTETS ELEKTRONISKA SIGNATUR";
pub(super) const ENGLISH_BAND: &str = "CHECK DOCUMENT ELECTRONIC SIGNATURE";

const _: () = {
    let mut index = 0;
    while index < FINNISH_WORDS.len() {
        assert!(representable(FINNISH_WORDS[index]));
        assert!(representable(SWEDISH_WORDS[index]));
        assert!(representable(ENGLISH_WORDS[index]));
        assert!(representable(ESTONIAN_WORDS[index]));
        index += 1;
    }
    assert!(representable(FINNISH_BAND));
    assert!(representable(SWEDISH_BAND));
    assert!(representable(ENGLISH_BAND));
};

/// What the mark says: the middle in the reader's language, the band in
/// two other languages, the first of them along the top.
pub(super) struct Texts {
    pub(super) middle: CentreLines,
    pub(super) top: &'static str,
    pub(super) bottom: &'static str,
}

pub(super) const fn texts(language: StampLanguage) -> Texts {
    match language {
        StampLanguage::Finnish => Texts {
            middle: FINNISH_WORDS,
            top: SWEDISH_BAND,
            bottom: ENGLISH_BAND,
        },
        StampLanguage::Swedish => Texts {
            middle: SWEDISH_WORDS,
            top: FINNISH_BAND,
            bottom: ENGLISH_BAND,
        },
        StampLanguage::English => Texts {
            middle: ENGLISH_WORDS,
            top: FINNISH_BAND,
            bottom: SWEDISH_BAND,
        },
        StampLanguage::Estonian => Texts {
            middle: ESTONIAN_WORDS,
            top: ENGLISH_BAND,
            bottom: FINNISH_BAND,
        },
    }
}
