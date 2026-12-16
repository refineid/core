// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{DISPLAY_TEXT_BYTES, DisplayText, DisplayTextError};

const BLANK_DISPLAY_TEXTS: &[&str] = &[" ", "   ", "\u{00A0}"];
const TEXT_WITH_NEXT_LINE: &str = "contract\u{0085}fake";
const TEXT_WITH_LINE_SEPARATOR: &str = "contract\u{2028}fake";
const TEXT_WITH_RTL_OVERRIDE: &str = "contract\u{202E}fdp.exe";
const TEXT_WITH_RTL_ISOLATE: &str = "contract\u{2067}fake";
const INVISIBLE_CODE_POINTS: &[char] = &['\u{200B}', '\u{2060}', '\u{FEFF}', '\u{E0041}'];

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
    for blank in BLANK_DISPLAY_TEXTS {
        assert_eq!(
            DisplayText::reconstruct((*blank).to_owned()),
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
        DisplayText::reconstruct(TEXT_WITH_NEXT_LINE.to_owned()),
        Err(DisplayTextError::ForbiddenCodePoint)
    );
    assert_eq!(
        DisplayText::reconstruct(TEXT_WITH_LINE_SEPARATOR.to_owned()),
        Err(DisplayTextError::ForbiddenCodePoint)
    );
}

#[test]
fn display_text_rejects_bidi_controls() {
    assert_eq!(
        DisplayText::reconstruct(TEXT_WITH_RTL_OVERRIDE.to_owned()),
        Err(DisplayTextError::ForbiddenCodePoint)
    );
    assert_eq!(
        DisplayText::reconstruct(TEXT_WITH_RTL_ISOLATE.to_owned()),
        Err(DisplayTextError::ForbiddenCodePoint)
    );
}

#[test]
fn display_text_rejects_invisible_characters() {
    for invisible in INVISIBLE_CODE_POINTS {
        let text = format!("contract{invisible}.pdf");
        assert_eq!(
            DisplayText::reconstruct(text),
            Err(DisplayTextError::ForbiddenCodePoint),
            "code point {invisible:?} must be refused"
        );
    }
}
