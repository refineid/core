// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::TransactionManager;

pub(super) use crate::backend::{BackendFailure, SignOperation};

pub(super) use crate::base64;

pub(super) use crate::error::TransactionError;

pub(super) use crate::purpose::{KeyAlgorithm, SignPurpose};

pub(super) use crate::test_support::{ScriptedBackend, mint_certificate, mint_jws};

pub(super) use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod part_1;

mod part_2;

/// Unix seconds of 2023-11-14T22:13:20Z, inside every test window.
const TEST_NOW_SECONDS: u64 = 1_700_000_000;

/// The test origin.
const ORIGIN: &str = "https://example.com";

/// A moment inside the test windows.
fn test_now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(TEST_NOW_SECONDS)
}

/// One relying-service identity: the minted certificate, whose key
/// signs the JWS and agrees the channel.
struct Service {
    cert_der: Vec<u8>,
    key: p256::ecdsa::SigningKey,
    spki_der: Vec<u8>,
}

/// Mint the service identity.
fn service() -> Service {
    let minted = mint_certificate();
    let point = minted.key.verifying_key().to_sec1_point(false);
    let spki_der =
        crate::localhost::subject_public_key_info(point.as_bytes()).expect("service SPKI encodes");
    Service {
        cert_der: minted.der,
        key: minted.key,
        spki_der,
    }
}

/// The service's agreement scalar.
fn service_scalar(service: &Service) -> &elliptic_curve::NonZeroScalar<p256::NistP256> {
    service.key.as_nonzero_scalar()
}

/// A begin payload for `service`.
fn begin_payload(service: &Service) -> serde_json::Value {
    serde_json::from_str(&format!(
        "{{\"version\":\"1.3\",\"serverKey\":\"{}\",\"serverCert\":\"{}\"}}",
        base64::encode(&service.spki_der),
        base64::encode(&service.cert_der),
    ))
    .expect("payload parses")
}

/// The shared key of `service` with the begin answer's ephemeral
/// key.
fn shared_key(service: &Service, begin_answer: &str) -> Vec<u8> {
    let segments: Vec<&str> = begin_answer.split('.').collect();
    assert_eq!(segments.len(), crate::values::JWS_SEGMENT_COUNT);
    let payload = segments[1];
    let payload = base64::decode_url(payload).expect("payload decodes");
    let response: serde_json::Value = serde_json::from_slice(&payload).expect("JSON");
    let transaction = response
        .get("transaction")
        .and_then(serde_json::Value::as_str)
        .expect("transaction key");
    let peer_der = base64::decode(transaction).expect("SPKI decodes");
    let peer = crate::codec::p256_spki_key(&peer_der).expect("peer parses");
    let shared = elliptic_curve::ecdh::diffie_hellman(service_scalar(service), peer.as_affine());
    shared.raw_secret_bytes().as_slice().to_vec()
}

/// The shared key as the fixed transaction array.
fn shared_array(
    service: &Service,
    begin_answer: &str,
) -> [u8; crate::values::TRANSACTION_KEY_LENGTH] {
    shared_key(service, begin_answer)
        .as_slice()
        .try_into()
        .expect("32-byte key")
}

/// A backend answering a fixed signature for the minted chain.
fn backend() -> ScriptedBackend {
    backend_with(KeyAlgorithm::Rsa)
}

/// A backend answering a fixed signature behind `algorithm`.
fn backend_with(algorithm: KeyAlgorithm) -> ScriptedBackend {
    let minted = mint_certificate();
    ScriptedBackend::answering([minted.der].into(), algorithm, b"card-signature".to_vec())
}

/// Signs placed by a begin alone.
const SIGNS_AFTER_BEGIN: usize = 1;

/// Signs placed by a begin and its execute.
const SIGNS_AFTER_EXECUTE: usize = 2;

const RAW_PAYLOAD_LENGTH: usize = 32;

const RAW_PAYLOAD_FILL: u8 = 0x5a;

const INVALID_DIGEST_LENGTH: usize = 16;

const INVALID_DIGEST_FILL: u8 = 0x24;

fn qualified_begin_payload(service: &Service) -> serde_json::Value {
    serde_json::from_str(&format!(
        "{{\"version\":\"1.3\",\"serverKey\":\"{}\",\"serverCert\":\"{}\",\"selector\":{{\"keyusages\":[\"nonRepudiation\"]}}}}",
        base64::encode(&service.spki_der),
        base64::encode(&service.cert_der),
    ))
    .expect("payload parses")
}
