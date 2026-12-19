// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    Duration, INVALID_DIGEST_FILL, INVALID_DIGEST_LENGTH, ORIGIN, RAW_PAYLOAD_FILL,
    RAW_PAYLOAD_LENGTH, TransactionManager, backend, base64, mint_jws, qualified_begin_payload,
    service, shared_array, test_now,
};

/// cms-pades with contentType "digest" rejects invalid digest lengths.
#[test]
fn cms_pades_digest_content_rejects_invalid_length() {
    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &qualified_begin_payload(&service));
    let answer = manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("begin succeeds");
    let key = shared_array(&service, &answer);

    let invalid_digest = [INVALID_DIGEST_FILL; INVALID_DIGEST_LENGTH];
    let execute_invalid = format!(
        "{{\"version\":\"1.3\",\"content\":\"{}\",\"contentType\":\"digest\",\"signatureType\":\"cms-pades\"}}",
        base64::encode(&invalid_digest)
    );
    let envelope_invalid = crate::jwe::encrypt(execute_invalid.as_bytes(), &key).expect("encrypts");
    let err = manager
        .execute(
            envelope_invalid.as_bytes(),
            Some(ORIGIN),
            test_now(),
            &backend,
        )
        .expect_err("wrong digest length fails");
    assert_eq!(err.code, crate::values::REASON_BAD_REQUEST);
    assert!(err.message.contains("SHA256 digest must be 32 bytes"));
}

#[test]
fn wrong_origin_execute_does_not_consume_active_transaction() {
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

    let wrong_origin_err = manager
        .execute(
            envelope.as_bytes(),
            Some("https://attacker.example"),
            test_now(),
            &backend,
        )
        .expect_err("wrong origin is forbidden");
    assert_eq!(wrong_origin_err.code, crate::values::REASON_FORBIDDEN);

    let sealed = manager
        .execute(envelope.as_bytes(), Some(ORIGIN), test_now(), &backend)
        .expect("legitimate execute still succeeds after wrong-origin probe");
    let plaintext = crate::jwe::decrypt(sealed.as_bytes(), &key).expect("decrypts");
    let response: serde_json::Value = serde_json::from_slice(&plaintext).expect("JSON");
    assert_eq!(
        response.get("status").and_then(serde_json::Value::as_str),
        Some("ok")
    );
}

#[test]
fn begin_rate_limits_prompt_fatigue_flood_per_origin() {
    const ADVANCE_AFTER_TTL_SECS: u64 = 1;

    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let begin_jws = mint_jws(&service.key, &qualified_begin_payload(&service));
    let now = test_now();

    for _ in 0..super::super::BEGIN_MAX_PER_WINDOW {
        let answer = manager
            .begin(begin_jws.as_bytes(), Some(ORIGIN), now, &backend)
            .expect("within window succeeds");
        // Consume transaction via execute so the single-flight slot is free.
        let key = shared_array(&service, &answer);
        let valid_digest = [RAW_PAYLOAD_FILL; RAW_PAYLOAD_LENGTH];
        let execute = format!(
            "{{\"version\":\"1.3\",\"content\":\"{}\",\"contentType\":\"digest\",\"signatureType\":\"cms-pades\"}}",
            base64::encode(&valid_digest)
        );
        let envelope = crate::jwe::encrypt(execute.as_bytes(), &key).expect("encrypts");
        manager
            .execute(envelope.as_bytes(), Some(ORIGIN), now, &backend)
            .expect("execute succeeds");
    }

    let err = manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), now, &backend)
        .expect_err("flood beyond rate limit is forbidden");
    assert_eq!(err.code, crate::values::REASON_FORBIDDEN);

    // A different origin is unaffected, and after the window passes ORIGIN recovers.
    let later = now + super::super::BEGIN_RATE_WINDOW + Duration::from_secs(ADVANCE_AFTER_TTL_SECS);
    manager
        .begin(begin_jws.as_bytes(), Some(ORIGIN), later, &backend)
        .expect("recovers after rate window");
}

#[test]
fn invalid_begin_jws_does_not_exhaust_origin_rate_limit() {
    let service = service();
    let backend = backend();
    let manager = TransactionManager::new();
    let now = test_now();
    let bad_jws = b"e30.e30.invalid";

    for _ in 0..super::super::BEGIN_MAX_PER_WINDOW {
        assert!(
            manager.begin(bad_jws, Some(ORIGIN), now, &backend).is_err(),
            "forged JWS must fail"
        );
    }

    let valid_jws = mint_jws(&service.key, &qualified_begin_payload(&service));
    manager
        .begin(valid_jws.as_bytes(), Some(ORIGIN), now, &backend)
        .expect("unauthenticated failures must not consume ORIGIN quota");
}
