// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The origin-bound challenge rule for authentication-key signs.
//!
//! The authentication certificate is an authentication-purpose key, so
//! the SCS must refuse to sign arbitrary bytes with it: the content
//! must be `origin;nonce`, where `origin` matches the request's Origin
//! header byte for byte and the nonce is at least 64 octets of caller
//! randomness (DVV SCS specification v1.3 sec.2.1, sec.3.7). Without
//! this, any page the holder happens to visit could obtain an
//! authentication signature over bytes of its choosing and replay it
//! elsewhere.
//!
//! Lengths are octets: the nonce floor counts bytes, and the whole
//! request is capped at 1024 octets (v1.3 sec.2.1).

use crate::values;

/// Why `content` is not an acceptable challenge, or `None` when it
/// is.
#[must_use]
pub fn refusal(content: &[u8], origin: Option<&str>) -> Option<String> {
    let Some(origin) = origin else {
        return Some("missing Origin header".to_owned());
    };
    if content.len() > values::CHALLENGE_MAXIMUM_LENGTH {
        return Some(format!(
            "challenge longer than {} octets",
            values::CHALLENGE_MAXIMUM_LENGTH
        ));
    }
    let Ok(text) = core::str::from_utf8(content) else {
        return Some("challenge must be UTF-8 (origin;nonce)".to_owned());
    };
    let Some((challenge_origin, nonce)) = text.split_once(';') else {
        return Some("challenge missing ; separator (expected origin;nonce)".to_owned());
    };
    if challenge_origin != origin {
        return Some(format!(
            "challenge origin {challenge_origin} does not match request Origin {origin}"
        ));
    }
    if nonce.contains(';') {
        return Some("challenge nonce contains forbidden ; separator".to_owned());
    }
    if nonce.len() < values::NONCE_MINIMUM_LENGTH {
        return Some(format!(
            "challenge nonce too short ({} octets, {} required)",
            nonce.len(),
            values::NONCE_MINIMUM_LENGTH
        ));
    }
    None
}

#[cfg(test)]
mod tests;
