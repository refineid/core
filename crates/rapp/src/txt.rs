// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! DNS-SD TXT conventions shared by the discovery and withdrawn records
//! (hierarchy specification §4.3).
//!
//! Keys compare case-insensitively (RFC 6763 §6.4); values compare exactly,
//! and hint lists are lowercase hexadecimal only.

/// Byte length of one published hint, discovery or withdrawal.
pub const HINT_SIZE: usize = 8;

/// TXT key for the dotted RAPP stamp.
pub const VERSION_KEY: &str = "v";

pub use crate::WIRE_VERSION_TEXT as VERSION;

/// TXT key naming the discovery mode.
pub const MODE_KEY: &str = "mode";

/// Separator between hint-list entries.
pub const ENTRY_SEPARATOR: char = ',';

/// Hexadecimal digits that encode one byte.
const HEX_DIGITS_PER_BYTE: usize = 2;

/// Hexadecimal digits per encoded entry.
const ENTRY_HEX_DIGITS: usize = HINT_SIZE * HEX_DIGITS_PER_BYTE;

/// Lowercase hexadecimal alphabet of the encoded entries.
const HEX_DIGITS: &[u8; 1 << NIBBLE_BITS] = b"0123456789abcdef";

/// Bits per hexadecimal digit.
const NIBBLE_BITS: u32 = 4;

/// Low-nibble mask.
const NIBBLE_MASK: u8 = 0x0f;

/// One hint a custodian could announce, with the time that ranks it: the
/// pairing's most recent established session, or its creation when it has
/// had none.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnnouncementCandidate {
    /// The pairing's hint for the record being published.
    pub hint: [u8; HINT_SIZE],
    /// Milliseconds since the Unix epoch of the pairing's last use.
    pub last_used_ms: u64,
}

/// The hints of the `limit` most recently used candidates, most recent
/// first; equal times order by the hint's bytes.
#[must_use]
pub fn most_recently_used(
    candidates: &[AnnouncementCandidate],
    limit: usize,
) -> Vec<[u8; HINT_SIZE]> {
    let mut ranked = candidates.to_vec();
    ranked.sort_unstable_by(|left, right| {
        right
            .last_used_ms
            .cmp(&left.last_used_ms)
            .then_with(|| left.hint.cmp(&right.hint))
    });
    ranked
        .into_iter()
        .take(limit)
        .map(|candidate| candidate.hint)
        .collect()
}

/// Collects the values of `keys` from `entries`, matching keys
/// case-insensitively. `None` when a key is repeated or not among `keys`.
pub fn values<'a, const N: usize>(
    entries: &[(&str, &'a str)],
    keys: [&str; N],
) -> Option<[Option<&'a str>; N]> {
    let mut values = [None; N];
    for &(key, value) in entries {
        let slot = keys
            .iter()
            .position(|known| known.eq_ignore_ascii_case(key))
            .and_then(|index| values.get_mut(index))?;
        if slot.replace(value).is_some() {
            return None;
        }
    }
    Some(values)
}

/// One hint as 16 lowercase hexadecimal digits.
#[must_use]
pub fn encode_entry(entry: &[u8; HINT_SIZE]) -> String {
    lower_hex(entry)
}

/// `bytes` as lowercase hexadecimal digits, two per byte.
#[must_use]
pub fn lower_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * HEX_DIGITS_PER_BYTE);
    for byte in bytes {
        text.push(char::from(HEX_DIGITS[usize::from(byte >> NIBBLE_BITS)]));
        text.push(char::from(HEX_DIGITS[usize::from(byte & NIBBLE_MASK)]));
    }
    text
}

/// A hint list joined by the entry separator.
#[must_use]
pub fn encode_list(entries: &[[u8; HINT_SIZE]]) -> String {
    entries
        .iter()
        .map(encode_entry)
        .collect::<Vec<_>>()
        .join(&ENTRY_SEPARATOR.to_string())
}

/// Parses 16 lowercase hexadecimal digits; anything else is `None`.
#[must_use]
pub fn decode_entry(text: &str) -> Option<[u8; HINT_SIZE]> {
    let bytes = text.as_bytes();
    if bytes.len() != ENTRY_HEX_DIGITS {
        return None;
    }
    let mut entry = [0_u8; HINT_SIZE];
    let (pairs, _) = bytes.as_chunks::<HEX_DIGITS_PER_BYTE>();
    for (slot, [high, low]) in entry.iter_mut().zip(pairs) {
        let high = nibble(*high)?;
        let low = nibble(*low)?;
        *slot = (high << NIBBLE_BITS) | low;
    }
    Some(entry)
}

/// Parses a hint list of 1 to `maximum` entries.
#[must_use]
pub fn decode_list(list: &str, maximum: usize) -> Option<Vec<[u8; HINT_SIZE]>> {
    let entries = list
        .split(ENTRY_SEPARATOR)
        .map(decode_entry)
        .collect::<Option<Vec<_>>>()?;
    (entries.len() <= maximum).then_some(entries)
}

fn nibble(digit: u8) -> Option<u8> {
    HEX_DIGITS
        .iter()
        .position(|candidate| *candidate == digit)
        .and_then(|position| u8::try_from(position).ok())
}

#[cfg(test)]
mod tests;
