// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Transaction `begin` and `execute` documents (v1.3 sec.2.7).

use serde_json::Value;

use super::codec::{get_str, opt_bool, opt_object, opt_str, str_array_or_empty, str_or_default};

/// The `begin` payload: the relying service's key, certificate, and
/// certificate selector (v1.3 sec.2.7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginDocument {
    /// The certificate selector, when sent.
    pub selector: Option<BeginSelector>,
    /// Base64 DER certificate authorising the transaction.
    pub server_cert: String,
    /// Base64 DER SPKI of the service's P-256 agreement key.
    pub server_key: String,
    /// Whether the key-algorithm selector is binding; false when
    /// absent.
    pub strict_key_policy: bool,
    /// The protocol version of the transaction.
    pub version: String,
}

/// The `begin` payload's certificate selector; only the fields this
/// service acts on are read, the rest are accepted for protocol
/// compatibility while certificate selection remains local
/// (v1.3 sec.2.7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginSelector {
    /// Accepted key algorithms, lowercase (`rsa`, `ec`).
    pub keyalgorithms: Vec<String>,
    /// Requested key usages, by their X.509 names.
    pub keyusages: Vec<String>,
}

impl BeginSelector {
    /// Decode the selector.
    fn decode(value: &Value) -> Result<Self, ()> {
        Ok(Self {
            keyalgorithms: str_array_or_empty(value, "keyalgorithms")?,
            keyusages: str_array_or_empty(value, "keyusages")?,
        })
    }
}

impl BeginDocument {
    /// Decode the `begin` payload.
    pub fn decode(value: &Value) -> Result<Self, ()> {
        Ok(Self {
            selector: opt_object(value, "selector", BeginSelector::decode)?,
            server_cert: get_str(value, "serverCert")?.to_owned(),
            server_key: get_str(value, "serverKey")?.to_owned(),
            strict_key_policy: opt_bool(value, "strictKeyPolicy", false)?,
            version: get_str(value, "version")?.to_owned(),
        })
    }
}

/// The `begin` response payload this service signs (v1.3 sec.2.7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeginResponseDocument {
    /// Base64 DER certificate chain, leaf first.
    pub chain: Vec<String>,
    /// The specification reason code.
    pub reason_code: u16,
    /// The human-readable reason.
    pub reason_text: String,
    /// Always `ok`; a refused begin answers an error body instead.
    pub status: String,
    /// Base64 DER SPKI of this service's ephemeral agreement key.
    pub transaction: String,
    /// The protocol version.
    pub version: String,
}

impl BeginResponseDocument {
    /// Encode the response payload.
    #[must_use]
    pub fn encode(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert(
            "chain".to_owned(),
            Value::Array(
                self.chain
                    .iter()
                    .map(|entry| Value::String(entry.clone()))
                    .collect(),
            ),
        );
        map.insert("reasonCode".to_owned(), Value::from(self.reason_code));
        map.insert(
            "reasonText".to_owned(),
            Value::String(self.reason_text.clone()),
        );
        map.insert("status".to_owned(), Value::String(self.status.clone()));
        map.insert(
            "transaction".to_owned(),
            Value::String(self.transaction.clone()),
        );
        map.insert("version".to_owned(), Value::String(self.version.clone()));
        Value::Object(map)
    }
}

/// The `execute` payload carried inside the JWE (v1.3 sec.2.7.3).
///
/// `displayText` is accepted and ignored: the holder's consent screen
/// is the platform's, and the receipt carries origin and digest
/// instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecuteDocument {
    /// Base64 of the content or digest to sign.
    pub content: String,
    /// `data` or `digest`; `data` when absent.
    pub content_type: String,
    /// The digest name; SHA256 when absent.
    pub hash_algorithm: String,
    /// The key algorithm name; per the card key when absent (v1.3
    /// sec.2.6.1).
    pub signature_algorithm: Option<String>,
    /// `signature` or `cms-pades`; `signature` when absent.
    pub signature_type: String,
    /// The protocol version of the transaction.
    pub version: String,
}

impl ExecuteDocument {
    /// Decode the `execute` payload.
    pub fn decode(value: &Value) -> Result<Self, ()> {
        Ok(Self {
            content: get_str(value, "content")?.to_owned(),
            content_type: str_or_default(value, "contentType", "data")?,
            hash_algorithm: str_or_default(value, "hashAlgorithm", "SHA256")?,
            signature_algorithm: opt_str(value, "signatureAlgorithm")?,
            signature_type: str_or_default(value, "signatureType", "signature")?,
            version: get_str(value, "version")?.to_owned(),
        })
    }
}

/// The `execute` response payload, encrypted back to the caller
/// (v1.3 sec.2.7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecuteResponseDocument {
    /// Base64 DER certificate chain, leaf first.
    pub chain: Vec<String>,
    /// The specification reason code.
    pub reason_code: u16,
    /// The human-readable reason.
    pub reason_text: String,
    /// Base64 of the signature or SignedData.
    pub signature: String,
    /// The composed algorithm name.
    pub signature_algorithm: String,
    /// The signature form that was produced.
    pub signature_type: String,
    /// Always `ok`; a refused execute answers an error body instead.
    pub status: String,
    /// The protocol version.
    pub version: String,
}

impl ExecuteResponseDocument {
    /// Encode the response payload.
    #[must_use]
    pub fn encode(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert(
            "chain".to_owned(),
            Value::Array(
                self.chain
                    .iter()
                    .map(|entry| Value::String(entry.clone()))
                    .collect(),
            ),
        );
        map.insert("reasonCode".to_owned(), Value::from(self.reason_code));
        map.insert(
            "reasonText".to_owned(),
            Value::String(self.reason_text.clone()),
        );
        map.insert(
            "signature".to_owned(),
            Value::String(self.signature.clone()),
        );
        map.insert(
            "signatureAlgorithm".to_owned(),
            Value::String(self.signature_algorithm.clone()),
        );
        map.insert(
            "signatureType".to_owned(),
            Value::String(self.signature_type.clone()),
        );
        map.insert("status".to_owned(), Value::String(self.status.clone()));
        map.insert("version".to_owned(), Value::String(self.version.clone()));
        Value::Object(map)
    }
}
