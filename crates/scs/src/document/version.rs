// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The `/version` response document (v1.3 sec.2.5.2).

use serde_json::Value;

use crate::values;

/// The `/version` response document (v1.3 sec.2.5.2).
///
/// The list-valued fields are comma-separated strings, not JSON
/// arrays -- callers split them client-side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionDocument {
    /// Accepted application object identifiers; none are required.
    pub application_oids: String,
    /// Accepted `contentType` values.
    pub content_types: String,
    /// Accepted `hashAlgorithm` values.
    pub hash_algorithms: String,
    /// Accepted request methods.
    pub http_methods: String,
    /// Whether the certificate selector is honoured.
    pub selector_available: bool,
    /// Accepted `signatureAlgorithm` values.
    pub signature_algorithms: String,
    /// Accepted `signatureType` values.
    pub signature_types: String,
    /// The protocol version.
    pub version: String,
}

impl VersionDocument {
    /// The document this service publishes.
    #[must_use]
    pub fn current() -> Self {
        Self {
            application_oids: String::new(),
            content_types: "data,digest".to_owned(),
            hash_algorithms: "SHA256,SHA384,SHA512".to_owned(),
            http_methods: "POST".to_owned(),
            selector_available: true,
            signature_algorithms: "RSA,ECDSA".to_owned(),
            signature_types: "signature,cms-pades".to_owned(),
            version: values::VERSION.to_owned(),
        }
    }

    /// Encode the document.
    #[must_use]
    pub fn encode(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert(
            "applicationOIDs".to_owned(),
            Value::String(self.application_oids.clone()),
        );
        map.insert(
            "contentTypes".to_owned(),
            Value::String(self.content_types.clone()),
        );
        map.insert(
            "hashAlgorithms".to_owned(),
            Value::String(self.hash_algorithms.clone()),
        );
        map.insert(
            "httpMethods".to_owned(),
            Value::String(self.http_methods.clone()),
        );
        map.insert(
            "selectorAvailable".to_owned(),
            Value::Bool(self.selector_available),
        );
        map.insert(
            "signatureAlgorithms".to_owned(),
            Value::String(self.signature_algorithms.clone()),
        );
        map.insert(
            "signatureTypes".to_owned(),
            Value::String(self.signature_types.clone()),
        );
        map.insert("version".to_owned(), Value::String(self.version.clone()));
        Value::Object(map)
    }
}
