// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    BeginDocument, ExecuteDocument, SignRequestDocument, SignResponseDocument, VersionDocument,
};
use crate::purpose::SignPurpose;
use crate::values;
use serde_json::Value;

/// Decode one JSON text for the document tests.
fn parse(text: &str) -> Value {
    serde_json::from_str(text).expect("test JSON parses")
}

/// The published version document names the served surface.
#[test]
fn version_document_names_the_surface() {
    let current = VersionDocument::current();
    assert_eq!(current.version, values::VERSION);
    assert_eq!(current.http_methods, "POST");
    assert_eq!(current.content_types, "data,digest");
    assert!(current.selector_available);
    let encoded = serde_json::to_string(&current.encode()).expect("encodes");
    assert!(encoded.starts_with("{\"applicationOIDs\":"), "{encoded}");
}

/// The selector's key usages pick the card key.
#[test]
fn purpose_follows_non_repudiation() {
    let plain = SignRequestDocument::decode(&parse(r#"{"content":"eA==","contentType":"data"}"#))
        .expect("decodes");
    assert_eq!(plain.purpose(), Ok(SignPurpose::Authentication));
    let qualified = SignRequestDocument::decode(&parse(
        r#"{"content":"eA==","contentType":"data","selector":{"keyusages":["nonRepudiation"]}}"#,
    ))
    .expect("decodes");
    assert_eq!(qualified.purpose(), Ok(SignPurpose::Qualified));
    let mixed = SignRequestDocument::decode(&parse(
        r#"{"content":"eA==","contentType":"data","selector":{"keyusages":["digitalSignature","nonRepudiation"]}}"#,
    ))
    .expect("decodes");
    assert!(mixed.purpose().is_err());
}

/// Success-only fields are omitted -- not nulled -- on failure.
#[test]
fn failed_response_omits_success_fields() {
    let failed = SignResponseDocument::failed(values::REASON_BAD_REQUEST, "nope".to_owned());
    let encoded = serde_json::to_string(&failed.encode()).expect("encodes");
    assert!(!encoded.contains("signature"), "{encoded}");
    assert!(!encoded.contains("chain"), "{encoded}");
    assert!(encoded.contains("\"status\":\"failed\""), "{encoded}");
}

/// The transaction documents decode with the specification's
/// optionality.
#[test]
fn transaction_documents_apply_defaults() {
    let begin = BeginDocument::decode(&parse(
        r#"{"version":"1.3","serverKey":"eA==","serverCert":"eA=="}"#,
    ))
    .expect("decodes");
    assert!(!begin.strict_key_policy);
    assert_eq!(begin.selector, None);
    let execute =
        ExecuteDocument::decode(&parse(r#"{"version":"1.3","content":"eA=="}"#)).expect("decodes");
    assert_eq!(execute.content_type, "data");
    assert_eq!(execute.hash_algorithm, "SHA256");
    assert_eq!(execute.signature_algorithm, None);
    assert_eq!(execute.signature_type, "signature");
}
