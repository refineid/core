// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Base64 coding (RFC 4648), standard and URL-safe, backed by [`base64ct`].
//!
//! Certificates and signature content ride as padded standard base64
//! (RFC 4648 sec.4); JOSE segments ride unpadded URL-safe (RFC 7515
//! sec.2). The decoders are strict: canonical trailing zero bits
//! (RFC 4648 sec.3.5), the alphabet plus `=` padding only, correct
//! length, and padding only at the end. Whitespace is refused -- the
//! callers are machines, and what they send has none.

use base64ct::{Base64, Base64Url, Base64UrlUnpadded, Encoding as _};

/// A base64 text that is not well-formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError;

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("malformed base64")
    }
}

impl core::error::Error for DecodeError {}

/// Encode `input` with the standard alphabet and padding.
#[must_use]
pub fn encode(input: &[u8]) -> String {
    Base64::encode_string(input)
}

/// Decode padded standard base64.
///
/// # Errors
/// Returns [`DecodeError`] on any alphabet, length, padding, or
/// non-canonical trailing-bit violation.
pub fn decode(text: &str) -> Result<Vec<u8>, DecodeError> {
    Base64::decode_vec(text).map_err(|_| DecodeError)
}

/// Encode `input` URL-safe without padding, the JOSE segment form.
#[must_use]
pub fn encode_url(input: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(input)
}

/// Decode URL-safe base64, padded or not.
///
/// # Errors
/// Returns [`DecodeError`] on any alphabet, length, padding, or
/// non-canonical trailing-bit violation.
pub fn decode_url(text: &str) -> Result<Vec<u8>, DecodeError> {
    let result = if text.ends_with('=') {
        Base64Url::decode_vec(text)
    } else {
        Base64UrlUnpadded::decode_vec(text)
    };
    result.map_err(|_| DecodeError)
}

#[cfg(test)]
mod tests;
