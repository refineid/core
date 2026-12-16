// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    BackendFailure, Duration, KeyAlgorithm, ORIGIN, RAW_PAYLOAD_FILL, RAW_PAYLOAD_LENGTH,
    SIGNS_AFTER_BEGIN, SIGNS_AFTER_EXECUTE, ScriptedBackend, SignOperation, SignPurpose,
    TransactionError, TransactionManager, backend, backend_with, base64, begin_payload,
    mint_certificate, mint_jws, qualified_begin_payload, service, shared_array, test_now,
};

/// Begin, then execute: the channel carries one signature, and
/// the SCS binds the challenge to the agreement it made.
#[test]
fn begin_then_execute_signs() {
    use refineid_digest::HashAlg;
    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &begin_payload(&service));
    let answer = manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("begin succeeds");
    assert_eq!(answer.split('.').count(), crate::values::JWS_SEGMENT_COUNT);
    assert_eq!(backend.signed().len(), SIGNS_AFTER_BEGIN);
    let begin_sign = backend.signed().remove(0);
    assert_eq!(begin_sign.purpose, SignPurpose::Authentication);
    assert_eq!(begin_sign.hash, HashAlg::Sha256);
    assert_eq!(begin_sign.operation, SignOperation::BeginHandshake);
    assert_eq!(begin_sign.consent_digest, None);
    // The caller sends origin;nonce; the card signs the bound triple.
    let key = shared_array(&service, &answer);
    let nonce = "n".repeat(crate::values::NONCE_MINIMUM_LENGTH);
    let challenge = format!("{ORIGIN};{nonce}");
    let execute = format!(
        "{{\"version\":\"1.3\",\"content\":\"{}\",\"contentType\":\"data\"}}",
        base64::encode(challenge.as_bytes())
    );
    let envelope = crate::jwe::encrypt(execute.as_bytes(), &key).expect("encrypts");
    let sealed = manager
        .execute(envelope.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("execute succeeds");
    let plaintext = crate::jwe::decrypt(sealed.as_bytes(), &key).expect("decrypts");
    let response: serde_json::Value = serde_json::from_slice(&plaintext).expect("JSON");
    assert_eq!(
        response.get("status").and_then(serde_json::Value::as_str),
        Some("ok")
    );
    assert_eq!(
        response
            .get("signature")
            .and_then(serde_json::Value::as_str),
        Some(base64::encode(b"card-signature")).as_deref()
    );
    assert_eq!(
        response
            .get("signatureAlgorithm")
            .and_then(serde_json::Value::as_str),
        Some("SHA256withRSA")
    );
    assert_eq!(backend.signed().len(), SIGNS_AFTER_EXECUTE);
    let bound = format!("{challenge};{}", base64::encode(&service.spki_der));
    let execute_sign = backend.signed().remove(1);
    assert_eq!(execute_sign.data, bound.as_bytes());
    assert_eq!(
        execute_sign.operation,
        SignOperation::AuthenticationChallenge
    );
    assert_eq!(execute_sign.consent_digest, None);
}

/// A pre-bound triple is refused: the caller sends the pair.
#[test]
fn prebound_triple_is_refused() {
    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &begin_payload(&service));
    let answer = manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("begin succeeds");
    let key = shared_array(&service, &answer);
    let nonce = "n".repeat(crate::values::NONCE_MINIMUM_LENGTH);
    let triple = format!("{ORIGIN};{nonce};{}", base64::encode(&service.spki_der));
    let execute = format!(
        "{{\"version\":\"1.3\",\"content\":\"{}\",\"contentType\":\"data\"}}",
        base64::encode(triple.as_bytes())
    );
    let envelope = crate::jwe::encrypt(execute.as_bytes(), &key).expect("encrypts");
    assert_eq!(
        manager.execute(envelope.as_bytes(), Some(ORIGIN), test_now(), &backend),
        Err(TransactionError::bad_request(
            "authentication challenge must be origin;nonce"
        ))
    );
}

/// The signature algorithm defaults to the card key and refuses a
/// mismatch.
#[test]
fn signature_algorithm_follows_the_key() {
    let service = service();
    let backend = backend_with(KeyAlgorithm::Ecdsa);
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &begin_payload(&service));
    let answer = manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("begin succeeds");
    let key = shared_array(&service, &answer);
    // Omitted: the ECDSA default answers, and the raw pair signs
    // as DER.
    let nonce = "n".repeat(crate::values::NONCE_MINIMUM_LENGTH);
    let execute = format!(
        "{{\"version\":\"1.3\",\"content\":\"{}\",\"contentType\":\"data\"}}",
        base64::encode(format!("{ORIGIN};{nonce}").as_bytes())
    );
    let envelope = crate::jwe::encrypt(execute.as_bytes(), &key).expect("encrypts");
    let sealed = manager
        .execute(envelope.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("execute succeeds");
    let plaintext = crate::jwe::decrypt(sealed.as_bytes(), &key).expect("decrypts");
    let response: serde_json::Value = serde_json::from_slice(&plaintext).expect("JSON");
    assert_eq!(
        response
            .get("signatureAlgorithm")
            .and_then(serde_json::Value::as_str),
        Some("SHA256withECDSA")
    );
}

/// An explicit signature algorithm that contradicts the card key
/// is refused.
#[test]
fn mismatched_signature_algorithm_is_refused() {
    let service = service();
    let backend = backend_with(KeyAlgorithm::Ecdsa);
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &begin_payload(&service));
    let answer = manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("begin succeeds");
    let key = shared_array(&service, &answer);
    let nonce = "n".repeat(crate::values::NONCE_MINIMUM_LENGTH);
    let execute = format!(
        "{{\"version\":\"1.3\",\"content\":\"{}\",\"contentType\":\"data\",\"signatureAlgorithm\":\"RSA\"}}",
        base64::encode(format!("{ORIGIN};{nonce}").as_bytes())
    );
    let envelope = crate::jwe::encrypt(execute.as_bytes(), &key).expect("encrypts");
    assert_eq!(
        manager.execute(envelope.as_bytes(), Some(ORIGIN), test_now(), &backend),
        Err(TransactionError::bad_request(
            "signature algorithm RSA does not match the card key"
        ))
    );
}

/// A second begin while one is pending is forbidden, and execute
/// consumes the transaction either way.
#[test]
fn pending_transaction_is_exclusive_and_consumed() {
    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &begin_payload(&service));
    manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("first begin succeeds");
    assert_eq!(
        manager.begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend),
        Err(TransactionError::forbidden(
            "another signature request is already active"
        ))
    );
    // A garbage execute still consumes the pending transaction.
    assert!(
        manager
            .execute(b"not-a-jwe", Some(ORIGIN), test_now(), &backend)
            .is_err()
    );
    assert_eq!(
        manager.execute(b"not-a-jwe", Some(ORIGIN), test_now(), &backend),
        Err(TransactionError::bad_request("no active transaction"))
    );
}

/// An agreed transaction the caller never executes expires.
#[test]
fn abandoned_transaction_expires() {
    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &begin_payload(&service));
    manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("begin succeeds");
    let late = test_now() + crate::values::TRANSACTION_TIME_TO_LIVE + Duration::from_secs(1);
    assert_eq!(
        manager.execute(b"not-a-jwe", Some(ORIGIN), late, &backend),
        Err(TransactionError::bad_request("transaction expired"))
    );
    // And the flight is free again.
    manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), late, &backend)
        .expect("begin succeeds after expiry");
}

/// Execute from another origin is forbidden.
#[test]
fn execute_origin_must_match_begin() {
    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &begin_payload(&service));
    let answer = manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("begin succeeds");
    let key = shared_array(&service, &answer);
    let envelope = crate::jwe::encrypt(b"{}", &key).expect("encrypts");
    assert_eq!(
        manager.execute(
            envelope.as_bytes(),
            Some("https://other.example"),
            test_now(),
            &backend
        ),
        Err(TransactionError::forbidden(
            "execute Origin does not match begin Origin"
        ))
    );
}

/// A backend with no certificate fails the begin before any
/// signing.
#[test]
fn empty_chain_refuses_begin() {
    let service = service();
    let backend = ScriptedBackend::answering(Vec::new(), KeyAlgorithm::Rsa, Vec::new());
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &begin_payload(&service));
    assert_eq!(
        manager.begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend),
        Err(TransactionError::internal_error(
            "signing backend returned no end-user certificate"
        ))
    );
    assert!(backend.signed().is_empty());
}

/// A backend refusal fails the begin with the backend's reason.
#[test]
fn backend_refusal_fails_begin() {
    let service = service();
    let minted = mint_certificate();
    let backend = ScriptedBackend::refusing_sign(
        [minted.der].into(),
        BackendFailure::CredentialRefused("no card".to_owned()),
    );
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &begin_payload(&service));
    assert_eq!(
        manager.begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend),
        Err(TransactionError {
            code: crate::values::REASON_UNAUTHORIZED,
            message: "Unauthorized: no card".to_owned(),
        })
    );
}

/// cms-pades with contentType "data" hashes the document data and
/// places the digest in consent_digest rather than raw payload bytes.
#[test]
fn cms_pades_data_content_hashes_and_sets_consent() {
    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &qualified_begin_payload(&service));
    let answer = manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("begin succeeds");
    let key = shared_array(&service, &answer);
    let raw_data = [RAW_PAYLOAD_FILL; RAW_PAYLOAD_LENGTH];
    let execute = format!(
        "{{\"version\":\"1.3\",\"content\":\"{}\",\"contentType\":\"data\",\"signatureType\":\"cms-pades\"}}",
        base64::encode(&raw_data)
    );
    let envelope = crate::jwe::encrypt(execute.as_bytes(), &key).expect("encrypts");
    let sealed = manager
        .execute(envelope.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("execute succeeds");
    let plaintext = crate::jwe::decrypt(sealed.as_bytes(), &key).expect("decrypts");
    let response: serde_json::Value = serde_json::from_slice(&plaintext).expect("JSON");
    assert_eq!(
        response.get("status").and_then(serde_json::Value::as_str),
        Some("ok")
    );
    assert_eq!(backend.signed().len(), SIGNS_AFTER_EXECUTE);
    let execute_sign = backend.signed().remove(1);
    assert_eq!(execute_sign.purpose, SignPurpose::Qualified);
    assert_eq!(execute_sign.operation, SignOperation::CmsPades);
    let expected_digest = refineid_digest::Sha256::of(&raw_data).as_bytes().to_vec();
    assert_eq!(execute_sign.consent_digest, Some(expected_digest.clone()));
    assert!(execute_sign.consent_digest.as_deref() != Some(raw_data.as_slice()));
}

/// cms-pades with arbitrary length contentType "data" succeeds and hashes.
#[test]
fn cms_pades_data_arbitrary_length_succeeds() {
    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &qualified_begin_payload(&service));
    let answer = manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("begin succeeds");
    let key = shared_array(&service, &answer);
    let raw_data = b"arbitrary-length-pdf-document-bytes";
    let execute = format!(
        "{{\"version\":\"1.3\",\"content\":\"{}\",\"contentType\":\"data\",\"signatureType\":\"cms-pades\"}}",
        base64::encode(raw_data)
    );
    let envelope = crate::jwe::encrypt(execute.as_bytes(), &key).expect("encrypts");
    let sealed = manager
        .execute(envelope.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("execute succeeds");
    let plaintext = crate::jwe::decrypt(sealed.as_bytes(), &key).expect("decrypts");
    let response: serde_json::Value = serde_json::from_slice(&plaintext).expect("JSON");
    assert_eq!(
        response.get("status").and_then(serde_json::Value::as_str),
        Some("ok")
    );
    assert_eq!(backend.signed().len(), SIGNS_AFTER_EXECUTE);
    let execute_sign = backend.signed().remove(1);
    assert_eq!(execute_sign.purpose, SignPurpose::Qualified);
    assert_eq!(execute_sign.operation, SignOperation::CmsPades);
    let expected_digest = refineid_digest::Sha256::of(raw_data).as_bytes().to_vec();
    assert_eq!(execute_sign.consent_digest, Some(expected_digest));
}

/// cms-pades with omitted contentType defaults to data and hashes.
#[test]
fn cms_pades_omitted_content_type_defaults_to_data() {
    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &qualified_begin_payload(&service));
    let answer = manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("begin succeeds");
    let key = shared_array(&service, &answer);
    let raw_data = b"omitted-content-type-payload";
    let execute = format!(
        "{{\"version\":\"1.3\",\"content\":\"{}\",\"signatureType\":\"cms-pades\"}}",
        base64::encode(raw_data)
    );
    let envelope = crate::jwe::encrypt(execute.as_bytes(), &key).expect("encrypts");
    let sealed = manager
        .execute(envelope.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("execute succeeds");
    let plaintext = crate::jwe::decrypt(sealed.as_bytes(), &key).expect("decrypts");
    let response: serde_json::Value = serde_json::from_slice(&plaintext).expect("JSON");
    assert_eq!(
        response.get("status").and_then(serde_json::Value::as_str),
        Some("ok")
    );
    assert_eq!(backend.signed().len(), SIGNS_AFTER_EXECUTE);
    let execute_sign = backend.signed().remove(1);
    assert_eq!(execute_sign.purpose, SignPurpose::Qualified);
    assert_eq!(execute_sign.operation, SignOperation::CmsPades);
    let expected_digest = refineid_digest::Sha256::of(raw_data).as_bytes().to_vec();
    assert_eq!(execute_sign.consent_digest, Some(expected_digest));
}

/// cms-pades with contentType "digest" accepts 32-byte digests.
#[test]
fn cms_pades_digest_content_accepts_valid_length() {
    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &qualified_begin_payload(&service));
    let answer = manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("begin succeeds");
    let key = shared_array(&service, &answer);

    let valid_digest = [RAW_PAYLOAD_FILL; RAW_PAYLOAD_LENGTH];
    let execute = format!(
        "{{\"version\":\"1.3\",\"content\":\"{}\",\"contentType\":\"digest\",\"signatureType\":\"cms-pades\"}}",
        base64::encode(&valid_digest)
    );
    let envelope = crate::jwe::encrypt(execute.as_bytes(), &key).expect("encrypts");
    let sealed = manager
        .execute(envelope.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("execute succeeds");
    let plaintext = crate::jwe::decrypt(sealed.as_bytes(), &key).expect("decrypts");
    let response: serde_json::Value = serde_json::from_slice(&plaintext).expect("JSON");
    assert_eq!(
        response.get("status").and_then(serde_json::Value::as_str),
        Some("ok")
    );
    assert_eq!(backend.signed().len(), SIGNS_AFTER_EXECUTE);
    let execute_sign = backend.signed().remove(1);
    assert_eq!(execute_sign.purpose, SignPurpose::Qualified);
    assert_eq!(execute_sign.operation, SignOperation::CmsPades);
    assert_eq!(execute_sign.consent_digest, Some(valid_digest.to_vec()));
}
