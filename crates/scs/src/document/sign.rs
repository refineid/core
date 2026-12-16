// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The `/sign` request and response documents (v1.3 sec.2.6).

use serde_json::Value;

use super::codec::{get_str, opt_object, opt_str, str_array_or_empty};
use crate::error::TransactionError;
use crate::purpose::SignPurpose;
use crate::values;

/// The `/sign` request document (v1.3 sec.2.6.2).
///
/// `content` is base64 of either the raw data to sign
/// (`contentType == "data"`) or a pre-computed digest
/// (`contentType == "digest"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignRequestDocument {
    /// Base64 of the data or digest to sign.
    pub content: String,
    /// `data` or `digest`.
    pub content_type: String,
    /// The requested digest name, when the caller sent one.
    pub hash_algorithm: Option<String>,
    /// The certificate selector, when the caller sent one.
    pub selector: Option<SignSelector>,
    /// The requested signature form, when the caller sent one.
    pub signature_type: Option<String>,
}

/// The selector object narrowing which certificate may sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignSelector {
    /// Requested key usages, by their X.509 names; empty when the
    /// caller sent none.
    pub keyusages: Vec<String>,
}

impl SignSelector {
    /// Decode the selector.
    fn decode(value: &Value) -> Result<Self, ()> {
        Ok(Self {
            keyusages: str_array_or_empty(value, "keyusages")?,
        })
    }
}

impl SignRequestDocument {
    /// Decode the request document.
    pub fn decode(value: &Value) -> Result<Self, ()> {
        Ok(Self {
            content: get_str(value, "content")?.to_owned(),
            content_type: get_str(value, "contentType")?.to_owned(),
            hash_algorithm: opt_str(value, "hashAlgorithm")?,
            selector: opt_object(value, "selector", SignSelector::decode)?,
            signature_type: opt_str(value, "signatureType")?,
        })
    }

    /// The card key this request selects; mixing both usages is
    /// refused, as on the transaction path.
    pub fn purpose(&self) -> Result<SignPurpose, TransactionError> {
        let qualified = self.selector.as_ref().is_some_and(|selector| {
            selector
                .keyusages
                .iter()
                .any(|usage| usage.eq_ignore_ascii_case("nonRepudiation"))
        });
        let authentication = self.selector.as_ref().is_some_and(|selector| {
            selector
                .keyusages
                .iter()
                .any(|usage| usage.eq_ignore_ascii_case("digitalSignature"))
        });
        if qualified && authentication {
            return Err(TransactionError::bad_request(
                "selector mixes authentication and signing key usages",
            ));
        }
        Ok(if qualified {
            SignPurpose::Qualified
        } else {
            SignPurpose::Authentication
        })
    }
}

/// The `/sign` response document (v1.3 sec.2.6.3).
///
/// HTTP status is always 200; the `status` / `reasonCode` /
/// `reasonText` triple carries the actual outcome. The signature
/// fields are omitted -- not nulled -- on failure, as the
/// specification's examples print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignResponseDocument {
    /// Base64 DER certificate chain on success, leaf first; empty on
    /// failure and then omitted from the encoding.
    pub chain: Vec<String>,
    /// The specification reason code.
    pub reason_code: u16,
    /// The human-readable reason.
    pub reason_text: String,
    /// Base64 signature on success.
    pub signature: Option<String>,
    /// The composed algorithm name on success.
    pub signature_algorithm: Option<String>,
    /// The signature form on success.
    pub signature_type: Option<String>,
    /// `ok` or `failed`.
    pub status: String,
    /// The protocol version.
    pub version: String,
}

impl SignResponseDocument {
    /// A successful response.
    #[must_use]
    pub fn ok(signature: String, signature_algorithm: String, chain: Vec<String>) -> Self {
        Self {
            chain,
            reason_code: values::REASON_OK,
            reason_text: "OK: Signature generated".to_owned(),
            signature: Some(signature),
            signature_algorithm: Some(signature_algorithm),
            signature_type: Some("signature".to_owned()),
            status: "ok".to_owned(),
            version: values::VERSION.to_owned(),
        }
    }

    /// A refused response carrying the specification reason.
    #[must_use]
    pub fn failed(reason_code: u16, reason_text: String) -> Self {
        Self {
            chain: Vec::new(),
            reason_code,
            reason_text,
            signature: None,
            signature_algorithm: None,
            signature_type: None,
            status: "failed".to_owned(),
            version: values::VERSION.to_owned(),
        }
    }

    /// Encode the document, omitting success-only fields when absent.
    #[must_use]
    pub fn encode(&self) -> Value {
        let mut map = serde_json::Map::new();
        if !self.chain.is_empty() {
            map.insert(
                "chain".to_owned(),
                Value::Array(
                    self.chain
                        .iter()
                        .map(|entry| Value::String(entry.clone()))
                        .collect(),
                ),
            );
        }
        map.insert("reasonCode".to_owned(), Value::from(self.reason_code));
        map.insert(
            "reasonText".to_owned(),
            Value::String(self.reason_text.clone()),
        );
        if let Some(signature) = &self.signature {
            map.insert("signature".to_owned(), Value::String(signature.clone()));
        }
        if let Some(algorithm) = &self.signature_algorithm {
            map.insert(
                "signatureAlgorithm".to_owned(),
                Value::String(algorithm.clone()),
            );
        }
        if let Some(signature_type) = &self.signature_type {
            map.insert(
                "signatureType".to_owned(),
                Value::String(signature_type.clone()),
            );
        }
        map.insert("status".to_owned(), Value::String(self.status.clone()));
        map.insert("version".to_owned(), Value::String(self.version.clone()));
        Value::Object(map)
    }
}
