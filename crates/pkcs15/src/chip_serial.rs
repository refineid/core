// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Typed chip-serial forms.
//!
//! Three string-shaped identifiers name the same physical card for
//! different audiences and must never cross-substitute: the full
//! chip-side [`ChipSerial`] from EF.TokenInfo, the plastic-printed
//! [`PrintedSerial`] a cardholder can read and quote, and the X.509
//! certificate serial, which is out of this crate's scope.

use core::fmt;
use core::ops::Deref;

/// Hex characters produced per input byte.
const HEX_CHARS_PER_BYTE: usize = 2;
/// Bits in one hex nibble.
const NIBBLE_BITS: u32 = 4;
/// Mask selecting the low nibble of a byte.
const LOW_NIBBLE_MASK: u8 = 0x0F;
/// Value offset of the letter hex digits.
const HEX_LETTER_VALUE_OFFSET: u8 = 10;
/// Distinct hex digits.
const HEX_ALPHABET_LEN: usize = 16;
/// Lowercase hex digit alphabet, indexed by nibble value.
const HEX_DIGITS: &[u8; HEX_ALPHABET_LEN] = b"0123456789abcdef";

/// First printable ASCII byte.
const PRINTABLE_ASCII_MIN: u8 = 0x20;
/// Last printable ASCII byte.
const PRINTABLE_ASCII_MAX: u8 = 0x7E;

/// Characters printed on the plastic, for both card generations.
const PRINTED_SERIAL_CHARS: usize = 9;
/// Full serial length on the older card generation: a twenty-digit
/// decimal string.
const OLDER_FULL_SERIAL_CHARS: usize = 20;
/// Start of the printed window inside the older generation's full
/// serial, after its series and batch prefix.
const OLDER_PRINTED_START: usize = 10;

/// Full chip-side card identifier.
///
/// Derived from the PKCS#15 EF.TokenInfo serial-number octet string via
/// [`render_chip_serial`]. The format varies by chip generation, but
/// the value is stable per physical card and serves as the session
/// identity binding for trust-gated flows: read at session open,
/// re-read before a modifying command, compare for equality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChipSerial(String);

impl ChipSerial {
    /// Wrap an already-rendered token serial. No structural check; the
    /// format varies per chip generation.
    #[must_use]
    pub const fn new(serial: String) -> Self {
        Self(serial)
    }

    /// Borrow the underlying serial string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Decode this serial as ASCII hex bytes.
    fn decoded_hex_bytes(&self) -> Option<Vec<u8>> {
        let text = self.as_str();
        if !text.len().is_multiple_of(HEX_CHARS_PER_BYTE) {
            return None;
        }
        let bytes = text.as_bytes();
        let (pairs, _) = bytes.as_chunks::<HEX_CHARS_PER_BYTE>();
        let mut out = Vec::with_capacity(pairs.len());
        for &[hi_char, lo_char] in pairs {
            let hi = nybble(hi_char)?;
            let lo = nybble(lo_char)?;
            out.push(hi.wrapping_shl(NIBBLE_BITS) | lo);
        }
        Some(out)
    }
}

impl AsRef<str> for ChipSerial {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ChipSerial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for ChipSerial {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for ChipSerial {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Plastic-printed card identifier.
///
/// Derived from a [`ChipSerial`] by per-generation truncation in
/// [`derive_printed_serial`]: what a cardholder reads off the plastic
/// and can cross-reference. Never carries the full chip serial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrintedSerial(String);

impl PrintedSerial {
    /// Wrap an already-derived printed serial.
    #[must_use]
    pub const fn new(serial: String) -> Self {
        Self(serial)
    }

    /// Borrow the underlying serial string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for PrintedSerial {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for PrintedSerial {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PrintedSerial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Encode bytes as a lowercase hex string.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(HEX_CHARS_PER_BYTE));
    for byte in bytes {
        out.push(char::from(HEX_DIGITS[usize::from(byte >> NIBBLE_BITS)]));
        out.push(char::from(HEX_DIGITS[usize::from(byte & LOW_NIBBLE_MASK)]));
    }
    out
}

/// Convert an EF.TokenInfo serial hex string to its most readable
/// stable form.
///
/// Newer chips store the serial as printable ASCII, so the hex decodes
/// to a readable string; older chips use binary-coded digits whose hex
/// form is all-decimal but does not decode to printable ASCII, and the
/// hex string is kept for those. Both forms are stable per card.
#[must_use]
pub fn render_chip_serial(hex_token: ChipSerial) -> ChipSerial {
    if let Some(bytes) = hex_token.decoded_hex_bytes()
        && !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b| (PRINTABLE_ASCII_MIN..=PRINTABLE_ASCII_MAX).contains(&b))
        && let Ok(text) = core::str::from_utf8(&bytes)
    {
        return ChipSerial::new(text.to_owned());
    }
    hex_token
}

/// Derive the plastic-printed serial from the full chip serial.
///
/// The truncation rule varies per chip generation, and each generation
/// has a recognisable surface shape:
///
/// - newer cards render to printable ASCII with alphabetic characters;
///   the printed form is the last nine characters;
/// - older cards keep a twenty-character all-decimal string; the
///   printed form is the nine-character window after the ten-character
///   series and batch prefix.
///
/// Returns `None` when the input matches neither shape, so callers omit
/// the serial rather than emit a misleading partial one.
#[must_use]
pub fn derive_printed_serial(full: &ChipSerial) -> Option<PrintedSerial> {
    let text = full.as_str();
    let bytes = text.as_bytes();
    if !text.is_ascii() {
        return None;
    }
    if bytes.iter().any(u8::is_ascii_alphabetic) {
        let tail_start = bytes.len().checked_sub(PRINTED_SERIAL_CHARS)?;
        let tail = text.get(tail_start..)?;
        Some(PrintedSerial::new(tail.to_owned()))
    } else if bytes.len() == OLDER_FULL_SERIAL_CHARS && bytes.iter().all(u8::is_ascii_digit) {
        let window = text.get(OLDER_PRINTED_START..OLDER_PRINTED_START + PRINTED_SERIAL_CHARS)?;
        Some(PrintedSerial::new(window.to_owned()))
    } else {
        None
    }
}

/// Decode one ASCII hex digit.
const fn nybble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(
            byte.wrapping_sub(b'a')
                .wrapping_add(HEX_LETTER_VALUE_OFFSET),
        ),
        b'A'..=b'F' => Some(
            byte.wrapping_sub(b'A')
                .wrapping_add(HEX_LETTER_VALUE_OFFSET),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
