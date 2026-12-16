// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{RLO_END, key_identifier, purpose_of_selector, validated_origin};
use crate::document::BeginSelector;
use crate::error::TransactionError;
use crate::purpose::SignPurpose;
use crate::values;

/// The transaction Origin is present and HTTPS.
#[test]
fn origin_gate() {
    assert_eq!(
        validated_origin(Some("https://example.com")),
        Ok("https://example.com".to_owned())
    );
    assert_eq!(
        validated_origin(Some("https://example.com:8443")),
        Ok("https://example.com:8443".to_owned())
    );
    assert_eq!(
        validated_origin(Some("https://127.0.0.1:53952")),
        Ok("https://127.0.0.1:53952".to_owned())
    );
    assert_eq!(
        validated_origin(Some("https://[::1]:8443")),
        Ok("https://[::1]:8443".to_owned())
    );
    assert_eq!(
        validated_origin(None),
        Err(TransactionError::forbidden("missing Origin header"))
    );
    assert_eq!(
        validated_origin(Some("http://example.com")),
        Err(TransactionError::forbidden(
            "Origin uses http instead of https; insecure web pages cannot use the signing service"
        ))
    );
    assert_eq!(
        validated_origin(Some("https://trusted.example@attacker.example")),
        Err(TransactionError::forbidden(
            "Origin must be a valid https:// web origin"
        ))
    );
    assert_eq!(
        validated_origin(Some("https://example.com/path")),
        Err(TransactionError::forbidden(
            "Origin must be a valid https:// web origin"
        ))
    );
    assert_eq!(
        validated_origin(Some("https://example.com?query")),
        Err(TransactionError::forbidden(
            "Origin must be a valid https:// web origin"
        ))
    );
    assert_eq!(
        validated_origin(Some("https://example.com#fragment")),
        Err(TransactionError::forbidden(
            "Origin must be a valid https:// web origin"
        ))
    );
    assert_eq!(
        validated_origin(Some("https://evil\texample.com")),
        Err(TransactionError::forbidden(
            "Origin contains disallowed characters"
        ))
    );
    let bidi = format!(
        "https://evil{}example.com",
        char::from_u32(RLO_END).expect("scalar")
    );
    assert_eq!(
        validated_origin(Some(&bidi)),
        Err(TransactionError::forbidden(
            "Origin contains disallowed characters"
        ))
    );
    assert_eq!(
        validated_origin(Some("https://ää.example.com")),
        Err(TransactionError::forbidden(
            "Origin contains disallowed characters"
        ))
    );
}

/// The selector picks one key; mixing usages is refused.
#[test]
fn purpose_gate() {
    assert_eq!(purpose_of_selector(None), Ok(SignPurpose::Authentication));
    let signing = BeginSelector {
        keyalgorithms: Vec::new(),
        keyusages: ["nonRepudiation".to_owned()].into(),
    };
    assert_eq!(
        purpose_of_selector(Some(&signing)),
        Ok(SignPurpose::Qualified)
    );
    let mixed = BeginSelector {
        keyalgorithms: Vec::new(),
        keyusages: ["digitalSignature".to_owned(), "nonRepudiation".to_owned()].into(),
    };
    assert_eq!(
        purpose_of_selector(Some(&mixed)),
        Err(TransactionError::bad_request(
            "selector mixes authentication and signing key usages"
        ))
    );
}

/// The key identifier is the upper-case SHA-1 of the leaf.
#[test]
fn key_identifier_is_upper_hex() {
    // SHA-1 of "abc" (FIPS 180-4 known-answer test).
    assert_eq!(
        key_identifier(&["YWJj".to_owned()]),
        "A9993E364706816ABA3E25717850C26C9CD0D89D"
    );
    // An empty chain hashes the empty leaf, like the reference.
    assert_eq!(key_identifier(&[]).len(), values::SHA1_HEX_LENGTH);
}

/// Duplicate JSON object keys (including unicode-escaped equivalents) are refused.
#[test]
fn parse_json_strict_rejects_duplicate_keys() {
    let valid = super::parse_json_strict(br#"{"a":1,"nested":{"a":2}}"#);
    assert!(valid.is_ok());
    assert!(super::parse_json_strict(br#"{"a":1,"a":2}"#).is_err());
    assert!(super::parse_json_strict(br#"{"a":1,"\u0061":2}"#).is_err());
    assert!(super::parse_json_strict(br#"{"outer":{"k":1,"k":2}}"#).is_err());
}
