// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! JOSE protected header documents for JWS request/response envelopes.

use serde_json::Value;

use super::codec::get_str;

/// A compact JWS protected header, as far as this service reads it
/// (v1.3 sec.2.7; RFC 7515).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoseHeaderDocument {
    /// The JWS algorithm name.
    pub alg: String,
}

impl JoseHeaderDocument {
    /// Decode the protected header, rejecting unsupported critical or
    /// unencoded-payload extensions (RFC 7515 sec.4.1.11, RFC 7797).
    pub fn decode(value: &Value) -> Result<Self, ()> {
        if value.get("crit").is_some() || value.get("b64").is_some() {
            return Err(());
        }
        Ok(Self {
            alg: get_str(value, "alg")?.to_owned(),
        })
    }
}

/// The signed response JWT's protected header (v1.3 sec.2.7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHeaderDocument {
    /// The JWS algorithm name.
    pub alg: String,
    /// The signing certificate's key identifier.
    pub kid: String,
    /// Always `JWT`.
    pub typ: String,
}

impl ResponseHeaderDocument {
    /// Encode the protected header.
    #[must_use]
    pub fn encode(&self) -> Value {
        let mut map = serde_json::Map::new();
        map.insert("alg".to_owned(), Value::String(self.alg.clone()));
        map.insert("kid".to_owned(), Value::String(self.kid.clone()));
        map.insert("typ".to_owned(), Value::String(self.typ.clone()));
        Value::Object(map)
    }
}
