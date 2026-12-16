// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Route one assembled SCS request to its handler and build the full
//! HTTP response bytes.
//!
//! The surface is the DVV SCS specification v1.3: `GET /version`,
//! `POST /sign` (JSON, or the JWT transaction flow selected by its
//! content type), and the CORS preflight. Sign outcomes always ride in
//! an HTTP 200 whose JSON reason triple carries the result (v1.3
//! sec.3); only an unknown route answers 404.

use std::time::SystemTime;

use refineid_digest::HashAlg;

use crate::backend::{SignOperation, SignRequest, SigningBackend};
use crate::base64;
use crate::challenge;
use crate::codec;
use crate::document::{SignRequestDocument, SignResponseDocument, VersionDocument};
use crate::error::TransactionError;
use crate::hash;
use crate::http;
use crate::transaction::TransactionManager;
use crate::values;

/// Dispatch one request and answer the response bytes.
pub fn dispatch(
    request: &http::Request,
    body: &[u8],
    now: SystemTime,
    backend: &dyn SigningBackend,
    transactions: &TransactionManager,
) -> Vec<u8> {
    if request
        .host
        .as_deref()
        .is_some_and(|host| !http::is_allowed_host(host))
    {
        return http::text(
            values::HTTP_FORBIDDEN,
            "Forbidden: host must be loopback",
            request.origin.as_deref(),
        );
    }
    if request.method == "OPTIONS" {
        return http::preflight(request.origin.as_deref());
    }
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/version") => http::json(
            values::HTTP_OK,
            &encoded(&VersionDocument::current().encode()),
            request.origin.as_deref(),
        ),
        ("POST", "/sign") => sign(request, body, now, backend, transactions),
        _ => http::text(
            values::HTTP_NOT_FOUND,
            "Not Found",
            request.origin.as_deref(),
        ),
    }
}

/// Encode one response document with stable key order.
fn encoded(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

/// A failed sign, as the specification's always-200 JSON form.
fn sign_error(reason_code: u16, reason_text: &str, origin: Option<&str>) -> Vec<u8> {
    http::json(
        values::HTTP_OK,
        &encoded(&SignResponseDocument::failed(reason_code, reason_text.to_owned()).encode()),
        origin,
    )
}

/// Media type essence: parameters (after ;) stripped and trimmed.
fn media_type_essence(content_type: &str) -> &str {
    content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim()
}

/// Handle `POST /sign`: the JWT transaction branch by content type,
/// otherwise the JSON form.
fn sign(
    request: &http::Request,
    body: &[u8],
    now: SystemTime,
    backend: &dyn SigningBackend,
    transactions: &TransactionManager,
) -> Vec<u8> {
    let Some(raw_content_type) = request.content_type.as_deref() else {
        return sign_error(
            values::REASON_BAD_REQUEST,
            "Bad request: missing Content-Type header (application/json or application/jwt required)",
            request.origin.as_deref(),
        );
    };
    let essence = media_type_essence(raw_content_type);
    if essence.eq_ignore_ascii_case("application/jwt") {
        return sign_transaction(request, body, now, backend, transactions);
    }
    if !essence.eq_ignore_ascii_case("application/json") {
        return sign_error(
            values::REASON_BAD_REQUEST,
            "Bad request: unsupported Content-Type (application/json or application/jwt required)",
            request.origin.as_deref(),
        );
    }
    let Some(origin) = request.origin.as_deref() else {
        return sign_error(
            values::REASON_FORBIDDEN,
            "Forbidden: missing Origin header",
            None,
        );
    };
    if let Some(reason) = codec::origin_refusal(origin) {
        return sign_error(
            values::REASON_FORBIDDEN,
            &format!("Forbidden: {reason}"),
            Some(origin),
        );
    }
    let value = match crate::codec::parse_json_strict(body) {
        Ok(value) => value,
        Err(()) => {
            return sign_error(
                values::REASON_BAD_REQUEST,
                "Bad request: invalid JSON",
                Some(origin),
            );
        }
    };
    let document = match SignRequestDocument::decode(&value) {
        Ok(document) => document,
        Err(()) => {
            return sign_error(
                values::REASON_BAD_REQUEST,
                "Bad request: invalid JSON",
                Some(origin),
            );
        }
    };
    sign_json(&document, Some(origin), now, backend, transactions)
}

/// The JWT transaction branch: a compact JWS begins, a compact JWE
/// executes; the dot count tells them apart.
fn sign_transaction(
    request: &http::Request,
    body: &[u8],
    now: SystemTime,
    backend: &dyn SigningBackend,
    transactions: &TransactionManager,
) -> Vec<u8> {
    let separators = body.iter().filter(|byte| **byte == DOT).count();
    let outcome = if separators == values::JWS_SEGMENT_COUNT - 1 {
        transactions.begin(body, request.origin.as_deref(), now, backend)
    } else if separators == values::JWE_SEGMENT_COUNT - 1 {
        transactions.execute(body, request.origin.as_deref(), now, backend)
    } else {
        return sign_error(
            values::REASON_BAD_REQUEST,
            "Bad request: JWT body is not compact JWS or JWE",
            request.origin.as_deref(),
        );
    };
    match outcome {
        Ok(compact) => http::jwt(&compact, request.origin.as_deref()),
        Err(error) => sign_error(error.code, &error.message, request.origin.as_deref()),
    }
}

/// The compact-segment separator.
const DOT: u8 = b'.';

/// The JSON `/sign` form: the raw subset of the advertised
/// surface, with the origin-bound challenge enforced for the
/// authentication key.
///
/// The JSON path serves `data` content as a raw signature under the
/// requested digest; digests, CMS forms, and other signature types
/// live on the transaction path, and asking for them here is refused
/// rather than silently substituted. The flight is reserved across
/// the sign: the specification allows one active signature creation
/// request at a time (v1.3 sec.2.1). The dispatcher gates Origin
/// before calling.
fn sign_json(
    document: &SignRequestDocument,
    origin: Option<&str>,
    now: SystemTime,
    backend: &dyn SigningBackend,
    transactions: &TransactionManager,
) -> Vec<u8> {
    let raw = match base64::decode(&document.content) {
        Ok(raw) => raw,
        Err(_) => {
            return sign_error(
                values::REASON_BAD_REQUEST,
                "Bad request: content not base64",
                origin,
            );
        }
    };
    if document.content_type == "digest" {
        return sign_error(
            values::REASON_NOT_IMPLEMENTED,
            "Not Implemented: the card hashes content itself; use contentType \"data\"",
            origin,
        );
    }
    if document.content_type != "data" {
        return sign_error(
            values::REASON_BAD_REQUEST,
            &format!(
                "Bad request: unsupported contentType {}",
                document.content_type
            ),
            origin,
        );
    }
    let hash = match &document.hash_algorithm {
        None => HashAlg::Sha256,
        Some(name) => match hash::hash_named(name) {
            Some(hash) => hash,
            None => {
                return sign_error(
                    values::REASON_NOT_IMPLEMENTED,
                    &format!("Not Implemented: unsupported hash algorithm {name}"),
                    origin,
                );
            }
        },
    };
    if let Some(name) = &document.signature_type
        && name != "signature"
    {
        return sign_error(
            values::REASON_NOT_IMPLEMENTED,
            &format!("Not Implemented: signature type {name} is served on the transaction path"),
            origin,
        );
    }
    let purpose = match document.purpose() {
        Ok(purpose) => purpose,
        Err(error) => return sign_error(error.code, &error.message, origin),
    };
    if purpose == crate::purpose::SignPurpose::Authentication
        && let Some(refusal) = challenge::refusal(&raw, origin)
    {
        return sign_error(
            values::REASON_FORBIDDEN,
            &("Forbidden: ".to_owned() + &refusal),
            origin,
        );
    }
    let _flight = match transactions.reserve_sign(now) {
        Ok(flight) => flight,
        Err(error) => return sign_error(error.code, &error.message, origin),
    };
    let operation = if purpose == crate::purpose::SignPurpose::Authentication {
        SignOperation::AuthenticationChallenge
    } else {
        SignOperation::Document
    };
    let signature = backend.sign(SignRequest {
        purpose,
        hash,
        data: raw,
        origin: origin.map(str::to_owned),
        operation,
        consent_digest: None,
    });
    match signature {
        Ok(signature) => {
            let signature = match ecdsa_adjust(signature, backend.key_algorithm(purpose)) {
                Ok(signature) => signature,
                Err(error) => return sign_error(error.code, &error.message, origin),
            };
            let response = SignResponseDocument::ok(
                base64::encode(&signature),
                backend.key_algorithm(purpose).scs_name(hash),
                backend
                    .certificate_chain(purpose)
                    .iter()
                    .map(|certificate| base64::encode(certificate))
                    .collect(),
            );
            http::json(values::HTTP_OK, &encoded(&response.encode()), origin)
        }
        Err(failure) => {
            let wrapped = TransactionError::wrapping(failure);
            sign_error(wrapped.code, &wrapped.message, origin)
        }
    }
}

/// The card's raw signature in the response form: ECDSA signs as
/// X9.62 DER, RSA as returned (v1.3 sec.2.6.1).
fn ecdsa_adjust(
    raw: Vec<u8>,
    key_algorithm: crate::purpose::KeyAlgorithm,
) -> Result<Vec<u8>, TransactionError> {
    if key_algorithm != crate::purpose::KeyAlgorithm::Ecdsa {
        return Ok(raw);
    }
    crate::codec::ecdsa_signature_der(&raw)
        .map_err(|()| TransactionError::internal_error("encode ECDSA signature"))
}

#[cfg(test)]
mod tests;
