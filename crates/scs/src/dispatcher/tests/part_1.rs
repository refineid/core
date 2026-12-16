// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    BackendFailure, Duration, ORIGIN, ScriptedBackend, SignOperation, SignPurpose,
    TEST_NOW_SECONDS, TransactionManager, UNIX_EPOCH, backend, base64, body_json, body_text,
    dispatch, reason, request, request_with_origin, values,
};

/// The version document names the served surface.
#[test]
fn version_answers() {
    let backend = backend();
    let manager = TransactionManager::new();
    let response = dispatch(
        &request("GET", "/version", None),
        b"",
        UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS),
        &backend,
        &manager,
    );
    let text = core::str::from_utf8(&response).expect("ascii");
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(
        body_text(&response).contains("\"version\":\"1.3\""),
        "{text:?}"
    );
}

/// Unknown routes answer 404; anything answers its preflight.
#[test]
fn unknown_route_and_preflight() {
    let backend = backend();
    let manager = TransactionManager::new();
    let now = UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS);
    let missing = dispatch(
        &request("GET", "/elsewhere", None),
        b"",
        now,
        &backend,
        &manager,
    );
    let text = core::str::from_utf8(&missing).expect("ascii");
    assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text:?}");
    let preflight = dispatch(
        &request("OPTIONS", "/sign", None),
        b"",
        now,
        &backend,
        &manager,
    );
    let text = core::str::from_utf8(&preflight).expect("ascii");
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(
        text.contains("Access-Control-Allow-Methods: GET, POST\r\n"),
        "{text:?}"
    );
}

/// A well-formed authentication challenge signs.
#[test]
fn json_sign_answers() {
    let backend = backend();
    let manager = TransactionManager::new();
    let nonce = "n".repeat(values::NONCE_MINIMUM_LENGTH);
    let body = format!(
        "{{\"content\":\"{}\",\"contentType\":\"data\"}}",
        base64::encode(format!("{ORIGIN};{nonce}").as_bytes())
    );
    let response = dispatch(
        &request("POST", "/sign", Some("application/json")),
        body.as_bytes(),
        UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS),
        &backend,
        &manager,
    );
    let text = core::str::from_utf8(&response).expect("ascii");
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    let body = body_text(&response);
    assert!(body.contains("\"status\":\"ok\""), "{body:?}");
    assert!(
        body.contains("\"signatureAlgorithm\":\"SHA256withRSA\""),
        "{body:?}"
    );
    assert_eq!(backend.signed().len(), 1);
    let signed = backend.signed().remove(0);
    assert_eq!(signed.purpose, SignPurpose::Authentication);
    assert_eq!(signed.operation, SignOperation::AuthenticationChallenge);
    assert_eq!(signed.consent_digest, None);
}

/// Malformed JSON signs fail in the always-200 reason form.
#[test]
fn json_sign_refusals_ride_in_200() {
    let backend = backend();
    let manager = TransactionManager::new();
    let now = UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS);
    for (body, reason) in [
        ("not json", "\"reasonCode\":400"),
        (
            "{\"content\":\"!!!\",\"contentType\":\"data\"}",
            "\"reasonCode\":400",
        ),
        (
            "{\"content\":\"eA==\",\"contentType\":\"digest\"}",
            "\"reasonCode\":501",
        ),
        (
            "{\"content\":\"eA==\",\"contentType\":\"smoke\"}",
            "\"reasonCode\":400",
        ),
        (
            "{\"content\":\"eA==\",\"contentType\":\"data\"}",
            "\"reasonCode\":403",
        ),
    ] {
        let response = dispatch(
            &request("POST", "/sign", Some("application/json")),
            body.as_bytes(),
            now,
            &backend,
            &manager,
        );
        let text = core::str::from_utf8(&response).expect("ascii");
        assert!(
            text.starts_with("HTTP/1.1 200 OK\r\n"),
            "{body:?} answered {text:?}"
        );
        assert!(
            body_text(&response).contains(reason),
            "{body:?} lacks {reason}"
        );
    }
    assert!(backend.signed().is_empty());
}

/// A backend refusal maps to its reason code.
#[test]
fn backend_refusal_maps() {
    let backend =
        ScriptedBackend::refusing(BackendFailure::CredentialRefused("no card".to_owned()));
    let manager = TransactionManager::new();
    let body = format!(
        "{{\"content\":\"{}\",\"contentType\":\"data\",\"selector\":{{\"keyusages\":[\"nonRepudiation\"]}}}}",
        base64::encode(b"qualified document"),
    );
    let response = dispatch(
        &request("POST", "/sign", Some("application/json")),
        body.as_bytes(),
        UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS),
        &backend,
        &manager,
    );
    let body = body_text(&response);
    assert!(body.contains("\"reasonCode\":401"), "{body:?}");
    assert!(body.contains("Unauthorized: no card"), "{body:?}");
}

/// A qualified document sign on the JSON path records a Document operation.
#[test]
fn qualified_sign_records_document_operation() {
    let backend = backend();
    let manager = TransactionManager::new();
    let body = format!(
        "{{\"content\":\"{}\",\"contentType\":\"data\",\"selector\":{{\"keyusages\":[\"nonRepudiation\"]}}}}",
        base64::encode(b"qualified document"),
    );
    let response = dispatch(
        &request("POST", "/sign", Some("application/json")),
        body.as_bytes(),
        UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS),
        &backend,
        &manager,
    );
    let body = body_text(&response);
    assert!(body.contains("\"status\":\"ok\""), "{body:?}");
    assert_eq!(backend.signed().len(), 1);
    let signed = backend.signed().remove(0);
    assert_eq!(signed.purpose, SignPurpose::Qualified);
    assert_eq!(signed.operation, SignOperation::Document);
    assert_eq!(signed.consent_digest, None);
    assert_eq!(signed.data, b"qualified document");
}

/// A JWT body that is neither JWS nor JWE is refused.
#[test]
fn jwt_branch_counts_dots() {
    let backend = backend();
    let manager = TransactionManager::new();
    let now = UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS);
    let response = dispatch(
        &request("POST", "/sign", Some("application/jwt")),
        b"one",
        now,
        &backend,
        &manager,
    );
    assert!(
        body_text(&response).contains("JWT body is not compact JWS or JWE"),
        "{response:?}"
    );
    // Five segments selects execute, which finds no transaction.
    let response = dispatch(
        &request("POST", "/sign", Some("application/jwt")),
        b"a.b.c.d.e",
        now,
        &backend,
        &manager,
    );
    assert!(
        body_text(&response).contains("no active transaction"),
        "{response:?}"
    );
}

/// Missing, plain-HTTP, and malformed origins are refused before any parsing.
#[test]
fn json_origin_gate() {
    let backend = backend();
    let manager = TransactionManager::new();
    let now = UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS);
    for origin in [
        None,
        Some("http://example.com"),
        Some("https://trusted.example@attacker.example"),
        Some("https://example.com/path"),
        Some("https://example.com?query"),
        Some("https://example.com#fragment"),
        Some("https://example.com;other"),
        Some("https://evil\texample.com"),
        Some("https://ää.example.com"),
        Some("https://.example.com"),
    ] {
        let response = dispatch(
            &request_with_origin("POST", "/sign", origin, Some("application/json")),
            b"{}",
            now,
            &backend,
            &manager,
        );
        let body = body_json(&response);
        assert_eq!(
            body.get("reasonCode").and_then(serde_json::Value::as_u64),
            reason(values::REASON_FORBIDDEN),
            "{origin:?}"
        );
    }
    assert!(backend.signed().is_empty());
}

/// Content-Type must have essence application/json or application/jwt;
/// simple request types and missing content-type are refused.
#[test]
fn content_type_gate() {
    let backend = backend();
    let manager = TransactionManager::new();
    let now = UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS);
    for ct in [
        None,
        Some("text/plain"),
        Some("text/plain; x=application/jwt"),
        Some("application/x-www-form-urlencoded"),
        Some("multipart/form-data"),
    ] {
        let response = dispatch(
            &request_with_origin("POST", "/sign", Some(ORIGIN), ct),
            b"{}",
            now,
            &backend,
            &manager,
        );
        let body = body_json(&response);
        assert_eq!(
            body.get("reasonCode").and_then(serde_json::Value::as_u64),
            reason(values::REASON_BAD_REQUEST),
            "{ct:?}"
        );
    }
    // Parameters after semicolon are allowed on valid essence
    let response = dispatch(
        &request_with_origin(
            "POST",
            "/sign",
            Some(ORIGIN),
            Some("application/json; charset=utf-8"),
        ),
        b"{}",
        now,
        &backend,
        &manager,
    );
    let body = body_json(&response);
    // Reaches json decode, which fails on empty object with missing fields
    assert_eq!(
        body.get("reasonCode").and_then(serde_json::Value::as_u64),
        reason(values::REASON_BAD_REQUEST)
    );
}

/// Non-loopback Host headers are rejected with 403 Forbidden.
#[test]
fn host_gate() {
    let backend = backend();
    let manager = TransactionManager::new();
    let now = UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS);
    let mut req = request("GET", "/version", None);
    req.host = Some("evil.example".to_owned());
    let response = dispatch(&req, b"", now, &backend, &manager);
    let text = core::str::from_utf8(&response).expect("ascii");
    assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{text:?}");

    // Loopback host is allowed
    req.host = Some("127.0.0.1:53952".to_owned());
    let response = dispatch(&req, b"", now, &backend, &manager);
    let text = core::str::from_utf8(&response).expect("ascii");
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
}

/// A requested digest is honored; an unknown one is refused as
/// unimplemented rather than silently substituted.
#[test]
fn json_hash_is_honored() {
    use refineid_digest::HashAlg;
    let backend = backend();
    let manager = TransactionManager::new();
    let now = UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS);
    let nonce = "n".repeat(values::NONCE_MINIMUM_LENGTH);
    let body = format!(
        "{{\"content\":\"{}\",\"contentType\":\"data\",\"hashAlgorithm\":\"SHA384\"}}",
        base64::encode(format!("{ORIGIN};{nonce}").as_bytes())
    );
    let response = dispatch(
        &request("POST", "/sign", Some("application/json")),
        body.as_bytes(),
        now,
        &backend,
        &manager,
    );
    let body = body_json(&response);
    assert_eq!(
        body.get("signatureAlgorithm")
            .and_then(serde_json::Value::as_str),
        Some("SHA384withRSA")
    );
    assert_eq!(backend.signed().remove(0).hash, HashAlg::Sha384);
    let body = "{\"content\":\"eA==\",\"contentType\":\"data\",\"hashAlgorithm\":\"SHA1\"}";
    let response = dispatch(
        &request("POST", "/sign", Some("application/json")),
        body.as_bytes(),
        now,
        &backend,
        &manager,
    );
    assert_eq!(
        body_json(&response)
            .get("reasonCode")
            .and_then(serde_json::Value::as_u64),
        reason(values::REASON_NOT_IMPLEMENTED)
    );
}

/// CMS forms are refused on JSON with a pointer to the
/// transaction path.
#[test]
fn json_signature_type_points_at_transactions() {
    let backend = backend();
    let manager = TransactionManager::new();
    let now = UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS);
    let body = "{\"content\":\"eA==\",\"contentType\":\"data\",\"signatureType\":\"cms-pades\"}";
    let response = dispatch(
        &request("POST", "/sign", Some("application/json")),
        body.as_bytes(),
        now,
        &backend,
        &manager,
    );
    let body = body_json(&response);
    assert_eq!(
        body.get("reasonCode").and_then(serde_json::Value::as_u64),
        reason(values::REASON_NOT_IMPLEMENTED)
    );
    assert!(
        body.get("reasonText")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|text| text.contains("transaction path"))
    );
    assert_eq!(backend.signed().len(), 0);
}

/// A JSON sign while the flight is held is refused without
/// touching the backend.
#[test]
fn json_sign_yields_the_flight() {
    let backend = backend();
    let manager = TransactionManager::new();
    let now = UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS);
    let _held = manager.reserve_sign(now).expect("reserves");
    let nonce = "n".repeat(values::NONCE_MINIMUM_LENGTH);
    let body = format!(
        "{{\"content\":\"{}\",\"contentType\":\"data\"}}",
        base64::encode(format!("{ORIGIN};{nonce}").as_bytes())
    );
    let response = dispatch(
        &request("POST", "/sign", Some("application/json")),
        body.as_bytes(),
        now,
        &backend,
        &manager,
    );
    assert_eq!(
        body_json(&response)
            .get("reasonCode")
            .and_then(serde_json::Value::as_u64),
        reason(values::REASON_FORBIDDEN)
    );
    assert!(backend.signed().is_empty());
}
