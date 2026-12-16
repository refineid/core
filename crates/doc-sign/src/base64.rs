// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Base64 coding (RFC 4648 sec.4) backed by [`base64ct`], for the places
//! a signature format insists on it.
//!
//! `ASiC` manifests and `XAdES` carry digests and certificates as base64
//! inside XML, because XML cannot hold arbitrary octets. Encoding serves
//! the writers; the strict decoder serves the offline verifier, which
//! consumes manifests it did not produce.

use base64ct::{Base64, Encoding as _};

/// Encode `input` as base64 with the standard alphabet and padding.
#[must_use]
pub fn encode(input: &[u8]) -> String {
    Base64::encode_string(input)
}

/// Decode standard padded base64 (RFC 4648 sec.4).
///
/// Strict: the alphabet plus `=` padding only, length a multiple of
/// four, at most two padding characters, padding only at the end, and
/// the unused trailing bits of a padded quantum must be zero. Leading
/// and trailing ASCII whitespace is tolerated (XML pretty-printing);
/// interior whitespace is rejected.
///
/// # Errors
/// Any alphabet, padding, length, or trailing-bits violation.
pub(crate) fn decode(input: &str) -> Result<Vec<u8>, &'static str> {
    Base64::decode_vec(input.trim_ascii()).map_err(|_| "malformed base64")
}

/// Decode `xsd:base64Binary` text: the strict alphabet and padding of
/// [`decode`], with XML white space (space, tab, line feed, carriage
/// return) allowed anywhere between characters, as producers wrap long
/// values over lines.
///
/// # Errors
/// As [`decode`], over the text with the white space removed.
pub(crate) fn decode_wrapped(input: &str) -> Result<Vec<u8>, &'static str> {
    let compact: String = input
        .chars()
        .filter(|character| !matches!(character, ' ' | '\t' | '\n' | '\r'))
        .collect();
    Base64::decode_vec(&compact).map_err(|_| "malformed base64")
}

#[cfg(test)]
mod tests;
