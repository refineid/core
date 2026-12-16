// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::dispatch;

pub(super) use crate::backend::{BackendFailure, SignOperation};

pub(super) use crate::base64;

pub(super) use crate::http::Request;

pub(super) use crate::purpose::{KeyAlgorithm, SignPurpose};

pub(super) use crate::test_support::{ScriptedBackend, mint_certificate};

pub(super) use crate::transaction::TransactionManager;

pub(super) use crate::values;

pub(super) use std::time::{Duration, UNIX_EPOCH};

mod part_1;

mod part_2;

/// Unix seconds of 2023-11-14T22:13:20Z, inside every test window.
const TEST_NOW_SECONDS: u64 = 1_700_000_000;

/// The test origin.
const ORIGIN: &str = "https://example.com";

/// A request for `method` and `path`.
fn request(method: &str, path: &str, content_type: Option<&str>) -> Request {
    request_with_origin(method, path, Some(ORIGIN), content_type)
}

/// A request with an explicit origin.
fn request_with_origin(
    method: &str,
    path: &str,
    origin: Option<&str>,
    content_type: Option<&str>,
) -> Request {
    Request {
        method: method.to_owned(),
        path: path.to_owned(),
        host: None,
        origin: origin.map(str::to_owned),
        content_type: content_type.map(str::to_owned),
        body_length: 0,
    }
}

/// DER tag: SEQUENCE, opening an ECDSA signature.
const DER_SEQUENCE_TAG: u8 = 0x30;

/// A reason code as the JSON body carries it.
fn reason(code: u16) -> Option<u64> {
    Some(u64::from(code))
}

/// A backend answering a fixed signature for the minted chain.
fn backend() -> ScriptedBackend {
    let minted = mint_certificate();
    ScriptedBackend::answering(
        [minted.der].into(),
        KeyAlgorithm::Rsa,
        b"card-signature".to_vec(),
    )
}

/// The response body as text.
fn body_text(response: &[u8]) -> &str {
    let text = core::str::from_utf8(response).expect("ascii");
    text.split("\r\n\r\n").nth(1).expect("body")
}

/// The response body as a JSON value.
fn body_json(response: &[u8]) -> serde_json::Value {
    serde_json::from_str(body_text(response)).expect("JSON")
}
