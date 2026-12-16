// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    ChipSerial, OLDER_FULL_SERIAL_CHARS, PRINTED_SERIAL_CHARS, derive_printed_serial, hex_encode,
    render_chip_serial,
};

/// Synthetic newer-generation serial: printable ASCII with
/// alphabetic characters, series and batch prefix, nine-character
/// printed tail.
const NEWER_SERIAL_TEXT: &str = "DEMO0001AB1234567";
/// Printed tail of [`NEWER_SERIAL_TEXT`].
const NEWER_PRINTED_TAIL: &str = "AB1234567";
/// Synthetic older-generation serial: twenty decimal characters.
const OLDER_SERIAL_TEXT: &str = "01234567890123456789";
/// Printed window of [`OLDER_SERIAL_TEXT`]: the nine characters
/// after the ten-character prefix.
const OLDER_PRINTED_WINDOW: &str = "012345678";

fn hex_of(text: &str) -> ChipSerial {
    ChipSerial::new(hex_encode(text.as_bytes()))
}

#[test]
fn newer_serial_renders_to_ascii() {
    let rendered = render_chip_serial(hex_of(NEWER_SERIAL_TEXT));
    assert_eq!(rendered, NEWER_SERIAL_TEXT);
}

#[test]
fn non_printable_bytes_keep_the_hex_form() {
    let bytes = [u8::MAX, 0, u8::MAX, 0];
    let hex = ChipSerial::new(hex_encode(&bytes));
    let expected = hex.as_str().to_owned();
    let rendered = render_chip_serial(hex);
    assert_eq!(rendered.as_str(), expected);
}

#[test]
fn odd_length_hex_keeps_the_original() {
    let odd = ChipSerial::new("abc".to_owned());
    let rendered = render_chip_serial(odd);
    assert_eq!(rendered, "abc");
}

#[test]
fn newer_shape_derives_the_printed_tail() {
    let full = ChipSerial::new(NEWER_SERIAL_TEXT.to_owned());
    let printed = derive_printed_serial(&full).expect("newer shape derives");
    assert_eq!(printed.as_str(), NEWER_PRINTED_TAIL);
    assert_eq!(printed.as_str().len(), PRINTED_SERIAL_CHARS);
}

#[test]
fn older_shape_derives_the_printed_window() {
    let full = ChipSerial::new(OLDER_SERIAL_TEXT.to_owned());
    assert_eq!(full.as_str().len(), OLDER_FULL_SERIAL_CHARS);
    let printed = derive_printed_serial(&full).expect("older shape derives");
    assert_eq!(printed.as_str(), OLDER_PRINTED_WINDOW);
}

#[test]
fn unrecognised_shapes_derive_nothing() {
    /// A non-ASCII code point exercising the ASCII guard.
    const NON_ASCII_CODEPOINT: u32 = 0x00E4;
    /// Numeric chip serial too short for either known generation shape.
    const SHORT_NUMERIC_SERIAL: &str = "12345";
    let non_ascii_char = char::from_u32(NON_ASCII_CODEPOINT).expect("valid code point");
    let mut non_ascii = String::new();
    non_ascii.push(non_ascii_char);
    non_ascii.push_str("A12345678");

    for text in ["", SHORT_NUMERIC_SERIAL, "abc", non_ascii.as_str()] {
        let full = ChipSerial::new(text.to_owned());
        assert!(
            derive_printed_serial(&full).is_none(),
            "shape {text:?} must not derive a printed serial"
        );
    }
}

#[test]
fn hex_round_trips_through_decode() {
    let text = "A1c2";
    let serial = ChipSerial::new(hex_encode(text.as_bytes()));
    let rendered = render_chip_serial(serial);
    assert_eq!(rendered, text);
}
