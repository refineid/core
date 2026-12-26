// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The pairing code and the offer bootstrap.
//!
//! In RAPP v26.12.26 the custodian (the phone) shows a six-character code and
//! the requester types it (section 3). The custodian creates a random offer
//! and serves it as its first transport frame after the requester's pairing
//! preamble (section 4.2); the requester binds that offer's entry for the
//! connection's transport profile.

pub use refineid_rapp::cpace::CpaceError;
pub use refineid_rapp::{
    BootstrapAnswer, PairingBusy, PairingOffer, PairingOfferError, TransportCandidate,
    TransportProfile,
};

/// Alias kept for the engine's error type.
pub type OfferError = PairingOfferError;

/// Characters in one pairing code (section 3.1).
pub const PAIRING_CODE_LENGTH: usize = 6;

/// Characters per display cluster (section 3.2: `XX XX XX`).
pub const PAIRING_CODE_GROUP_SIZE: usize = 2;

/// Offer lifetime the custodian binds into the offer (section 3.3).
pub const PAIRING_OFFER_LIFETIME_MS: u64 = refineid_rapp::OFFER_TTL_MS;

/// Crockford Base32 alphabet (section 3.1).
const CODE_ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// ASCII vertical tab (U+000B), ignored by section 3.1 canonicalization.
const ASCII_VERTICAL_TAB: char = '\u{000B}';

/// ASCII form feed (U+000C), ignored by section 3.1 canonicalization.
const ASCII_FORM_FEED: char = '\u{000C}';

/// Applies the section 3.1 canonicalization pipeline.
///
/// Uppercases ASCII letters, strips ASCII whitespace and hyphens, refuses
/// the letters the alphabet excludes, and accepts the result only
/// when it is exactly six alphabet characters. Input outside ASCII is
/// refused rather than NFKC-normalized; every valid code is ASCII.
///
/// Returns `None` for input that is not a pairing code.
#[must_use]
pub fn normalize_pairing_code(input: &str) -> Option<String> {
    let mut code = String::with_capacity(PAIRING_CODE_LENGTH);
    for character in input.chars() {
        if !character.is_ascii() {
            return None;
        }
        if matches!(
            character,
            ' ' | '\t' | '\n' | ASCII_VERTICAL_TAB | ASCII_FORM_FEED | '\r' | '-'
        ) {
            continue;
        }
        code.push(pairing_code_character(character)?);
    }
    (code.len() == PAIRING_CODE_LENGTH).then_some(code)
}

/// The code character a typed character stands for: its uppercase form
/// when that is in the alphabet, otherwise `None`.
#[must_use]
pub fn pairing_code_character(character: char) -> Option<char> {
    if !character.is_ascii() {
        return None;
    }
    let upper = character.to_ascii_uppercase();
    CODE_ALPHABET.contains(upper).then_some(upper)
}

/// Formats a normalized code in two-character clusters (`7K X4 M9`).
#[must_use]
pub fn format_pairing_code(code: &str) -> String {
    let characters: Vec<char> = code.chars().collect();
    characters
        .chunks(PAIRING_CODE_GROUP_SIZE)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests;
