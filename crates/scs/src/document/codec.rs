// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Low-level JSON field decoders for SCS documents.

use serde_json::Value;

/// Read a required string field.
pub(super) fn get_str<'a>(value: &'a Value, key: &str) -> Result<&'a str, ()> {
    value.get(key).and_then(Value::as_str).ok_or(())
}

/// Read an optional string field: absent or null is `None`, a
/// present non-string refuses the document.
pub(super) fn opt_str(value: &Value, key: &str) -> Result<Option<String>, ()> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(()),
    }
}

/// Read an optional boolean field with its default.
pub(super) fn opt_bool(value: &Value, key: &str, default: bool) -> Result<bool, ()> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(_) => Err(()),
    }
}

/// Read a string array field, empty when absent or null.
pub(super) fn str_array_or_empty(value: &Value, key: &str) -> Result<Vec<String>, ()> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned).ok_or(()))
            .collect(),
        Some(_) => Err(()),
    }
}

/// Read an optional object field.
pub(super) fn opt_object<T>(
    value: &Value,
    key: &str,
    decode: fn(&Value) -> Result<T, ()>,
) -> Result<Option<T>, ()> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(object) => decode(object).map(Some),
    }
}

/// Read a string field with its default when absent or null.
pub(super) fn str_or_default(value: &Value, key: &str, default: &str) -> Result<String, ()> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(default.to_owned()),
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(()),
    }
}
