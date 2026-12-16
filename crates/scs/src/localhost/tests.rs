// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    COMMON_NAME, IssuedChain, LocalhostError, ROOT_COMMON_NAME, issue_chain, issue_chain_with,
    make, subject_public_key_info,
};
use crate::values;

/// Length of a P-256 private key secret, in bytes.
const SECRET_LENGTH: usize = 32;

/// Byte value used to initialize test server key.
const SERVER_SECRET_FILL: u8 = 1;

/// Byte value used to initialize test root key.
const ROOT_SECRET_FILL: u8 = 2;

/// Serial number for root test certificate.
const TEST_ROOT_SERIAL: &[u8] = &[10];

/// Serial number for leaf test certificate.
const TEST_LEAF_SERIAL: &[u8] = &[20];

/// Unix seconds of 2023-11-14T22:13:20Z.
const NOT_BEFORE: i64 = 1_700_000_000;

#[test]
fn issues_verifiable_chain_and_destroys_root_key() {
    let leaf_key = p256::ecdsa::SigningKey::from_slice(&[SERVER_SECRET_FILL; SECRET_LENGTH])
        .expect("leaf key parses");
    let leaf_point = leaf_key.verifying_key().to_sec1_point(false);

    let chain = issue_chain(leaf_point.as_bytes(), NOT_BEFORE).expect("issues chain");

    assert!(!chain.leaf_der.is_empty());
    assert!(!chain.root_der.is_empty());
    assert_eq!(
        chain.chain_der().len(),
        chain.leaf_der.len() + chain.root_der.len()
    );

    let leaf_cert = refineid_cms::x509::Certificate::from_der(&chain.leaf_der)
        .expect("leaf parses as RFC 5280 X.509");
    let root_cert = refineid_cms::x509::Certificate::from_der(&chain.root_der)
        .expect("root parses as RFC 5280 X.509");

    // Root CA is self-signed and verifies itself.
    root_cert
        .verify_signed_by(root_cert)
        .expect("root CA self-signature verifies");

    // Server leaf is signed by Root CA.
    leaf_cert
        .verify_signed_by(root_cert)
        .expect("server leaf verifies against root CA");

    // Leaf is not signed by itself.
    assert!(leaf_cert.verify_signed_by(leaf_cert).is_err());

    // Validate Root CA facts.
    let root_exts = root_cert.extensions.expect("root extensions present");
    let root_bc = refineid_cms::x509::extract_basic_constraints(root_exts);
    assert!(root_bc.ca);
    assert_eq!(root_bc.path_len, Some(values::ROOT_PATH_LENGTH.into()));
    assert!(root_bc.critical);

    let root_ku = refineid_cms::x509::extract_key_usage(root_exts).expect("root key usage");
    assert!(root_ku.key_cert_sign);
    assert!(root_ku.crl_sign);
    assert!(!root_ku.digital_signature);

    // Root extensions.
    assert!(
        root_exts
            .windows(refineid_cms::oid::known::NAME_CONSTRAINTS.as_bytes().len())
            .any(|w| w == refineid_cms::oid::known::NAME_CONSTRAINTS.as_bytes())
    );
    assert!(
        !root_exts
            .windows(refineid_cms::oid::known::EXT_KEY_USAGE.as_bytes().len())
            .any(|w| w == refineid_cms::oid::known::EXT_KEY_USAGE.as_bytes())
    );

    // Root names.
    assert!(
        chain
            .root_der
            .windows(ROOT_COMMON_NAME.len())
            .any(|window| window == ROOT_COMMON_NAME.as_bytes())
    );

    // Validate Leaf facts.
    let leaf_exts = leaf_cert.extensions.expect("leaf extensions present");
    let leaf_bc = refineid_cms::x509::extract_basic_constraints(leaf_exts);
    assert!(!leaf_bc.ca);
    assert!(leaf_bc.critical);

    let leaf_ku = refineid_cms::x509::extract_key_usage(leaf_exts).expect("leaf key usage");
    assert!(leaf_ku.digital_signature);
    assert!(leaf_ku.key_encipherment);
    assert!(!leaf_ku.key_cert_sign);

    let leaf_eku = refineid_cms::x509::extract_extended_key_usage(leaf_exts);
    assert!(
        leaf_eku
            .iter()
            .any(|oid| oid == "1.3.6.1.5.5.7.3.1" || oid.contains("serverAuth"))
    );

    assert!(
        leaf_exts
            .windows(
                refineid_cms::oid::known::AUTHORITY_KEY_IDENTIFIER
                    .as_bytes()
                    .len()
            )
            .any(|w| w == refineid_cms::oid::known::AUTHORITY_KEY_IDENTIFIER.as_bytes())
    );
    assert!(
        !leaf_exts
            .windows(refineid_cms::oid::known::NAME_CONSTRAINTS.as_bytes().len())
            .any(|w| w == refineid_cms::oid::known::NAME_CONSTRAINTS.as_bytes())
    );

    // Validity windows.
    assert!(leaf_cert.not_after > leaf_cert.not_before);
    assert!(root_cert.not_after > root_cert.not_before);
    assert!(root_cert.not_after > leaf_cert.not_after);

    // Leaf names.
    assert!(
        chain
            .leaf_der
            .windows(COMMON_NAME.len())
            .any(|window| window == COMMON_NAME.as_bytes())
    );
    assert!(
        chain
            .leaf_der
            .windows(b"localhost".len())
            .any(|window| window == b"localhost")
    );
    assert!(
        chain
            .leaf_der
            .windows(values::LOOPBACK_ADDRESS.len())
            .any(|window| window == values::LOOPBACK_ADDRESS)
    );
    assert!(
        chain
            .leaf_der
            .windows(values::LOOPBACK_IPV6_ADDRESS.len())
            .any(|window| window == values::LOOPBACK_IPV6_ADDRESS)
    );
}

#[test]
fn deterministic_issuance_and_alias() {
    let server_key = p256::ecdsa::SigningKey::from_slice(&[SERVER_SECRET_FILL; SECRET_LENGTH])
        .expect("server key parses");
    let root_key = p256::ecdsa::SigningKey::from_slice(&[ROOT_SECRET_FILL; SECRET_LENGTH])
        .expect("root key parses");
    let server_point = server_key.verifying_key().to_sec1_point(false);

    let chain1 = issue_chain_with(
        server_point.as_bytes(),
        &root_key,
        TEST_ROOT_SERIAL,
        TEST_LEAF_SERIAL,
        NOT_BEFORE,
    )
    .expect("deterministic chain 1");

    let chain2 = issue_chain_with(
        server_point.as_bytes(),
        &root_key,
        TEST_ROOT_SERIAL,
        TEST_LEAF_SERIAL,
        NOT_BEFORE,
    )
    .expect("deterministic chain 2");

    assert_eq!(chain1, chain2);

    // Convenience make alias works.
    let chain_make: Result<IssuedChain, LocalhostError> = make(server_point.as_bytes(), NOT_BEFORE);
    assert!(chain_make.is_ok());
}

#[test]
fn accepts_spki_and_compressed_sec1() {
    let server_key = p256::ecdsa::SigningKey::from_slice(&[SERVER_SECRET_FILL; SECRET_LENGTH])
        .expect("server key parses");
    let uncompressed = server_key.verifying_key().to_sec1_point(false);
    let compressed = server_key.verifying_key().to_sec1_point(true);
    let spki = subject_public_key_info(uncompressed.as_bytes()).expect("spki");

    let chain_from_spki = issue_chain(&spki, NOT_BEFORE).expect("issues from SPKI");
    let chain_from_comp =
        issue_chain(compressed.as_bytes(), NOT_BEFORE).expect("issues from compressed SEC1");

    assert!(!chain_from_spki.leaf_der.is_empty());
    assert!(!chain_from_comp.leaf_der.is_empty());
}

#[test]
fn rejects_invalid_public_key() {
    assert_eq!(
        issue_chain(&[], NOT_BEFORE),
        Err(LocalhostError::InvalidKey)
    );
    assert_eq!(
        issue_chain(&[0_u8; SECRET_LENGTH], NOT_BEFORE),
        Err(LocalhostError::InvalidKey)
    );
}

#[test]
fn unrepresentable_window_refuses() {
    let key = p256::ecdsa::SigningKey::from_slice(&[SERVER_SECRET_FILL; SECRET_LENGTH])
        .expect("key parses");
    let point = key.verifying_key().to_sec1_point(false);
    let outcome = issue_chain(point.as_bytes(), i64::MIN);
    assert_eq!(outcome, Err(LocalhostError::UnrepresentableTime));
}
