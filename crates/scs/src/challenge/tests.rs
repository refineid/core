// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::refusal;
use crate::values;

/// Bytes that are never valid UTF-8.
const NON_UTF8: &[u8] = &[0xFF, 0xFE];

/// A 64-octet nonce over the request's origin is accepted.
#[test]
fn well_formed_challenge_is_accepted() {
    let nonce = "n".repeat(values::NONCE_MINIMUM_LENGTH);
    let challenge = format!("https://example.com;{nonce}");
    assert_eq!(
        refusal(challenge.as_bytes(), Some("https://example.com")),
        None
    );
}

/// Every deviation names its reason.
#[test]
fn deviations_are_refused() {
    assert_eq!(
        refusal(b"anything", None),
        Some("missing Origin header".to_owned())
    );
    assert_eq!(
        refusal(NON_UTF8, Some("https://example.com")),
        Some("challenge must be UTF-8 (origin;nonce)".to_owned())
    );
    assert_eq!(
        refusal(b"noseparator", Some("https://example.com")),
        Some("challenge missing ; separator (expected origin;nonce)".to_owned())
    );
    let nonce = "n".repeat(values::NONCE_MINIMUM_LENGTH);
    let challenge = format!("https://example.com;{nonce}");
    assert_eq!(
        refusal(challenge.as_bytes(), Some("https://other.example")),
        Some(
            "challenge origin https://example.com does not match request Origin https://other.example"
                .to_owned()
        )
    );
    assert_eq!(
        refusal(b"https://example.com;short", Some("https://example.com")),
        Some("challenge nonce too short (5 octets, 64 required)".to_owned())
    );
    let nonce = "n".repeat(values::NONCE_MINIMUM_LENGTH);
    let triple = format!("https://example.com;{nonce};serverKey");
    assert_eq!(
        refusal(triple.as_bytes(), Some("https://example.com")),
        Some("challenge nonce contains forbidden ; separator".to_owned())
    );
}
