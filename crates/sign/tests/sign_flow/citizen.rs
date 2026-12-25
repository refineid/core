// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Citizen card signing, RSA decipher, and signing error-handling tests.

use refineid_apdu::{ResponseApdu, StatusWord};
use refineid_auth::PinReferenceScheme;
use refineid_digest::{Sha256, Sha384, Sha512};
use refineid_sign::commands::{
    DecipherAlgRef, ExternalHashValue, MseSetCt, PsoDecipher, SHA256_LEN, SHA384_LEN, SHA512_LEN,
    SignatureAlgRef,
};
use refineid_sign::{
    ECDSA_P256_SIG_BYTES, ECDSA_P384_SIG_BYTES, KEY_REF_SIGN, KeyRef, RSA_3072_SIG_BYTES,
    RsaCryptogram, SignError, SignOps, SignScheme,
};

use crate::harness::{
    DIGEST_FILL, EXPECTED_P256_LE, EXPECTED_P256_SIG_LEN, Path, SIG_FILL, Scripted, TRIES_PRISTINE,
    ecdsa_le, ecdsa_p256_le, mse_wire, pin2, probe_pin2_wire, probe_served, pso_cds_empty_wire,
    pso_hash_wire, rsa_le, success, verify_pin2_wire,
};

#[test]
fn citizen_rsa_sha256_drives_the_three_command_chain() {
    let digest = [DIGEST_FILL; SHA256_LEN];
    let signature = vec![SIG_FILL; RSA_3072_SIG_BYTES];
    let mut transport = Scripted::new(vec![
        (
            mse_wire(
                SignScheme::Citizen,
                SignatureAlgRef::SHA256_RSA_PKCS1,
                KeyRef::Auth,
            ),
            success(vec![]),
        ),
        (
            pso_hash_wire(ExternalHashValue::Sha256(Sha256::from_bytes(digest))),
            success(vec![]),
        ),
        (pso_cds_empty_wire(rsa_le()), success(signature.clone())),
    ]);

    let result = transport
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha256_rsa(Sha256::from_bytes(digest))
        .expect("scripted RSA sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert_eq!(result.len(), RSA_3072_SIG_BYTES);
    assert!(transport.drained());
}

#[test]
fn citizen_rsa_sha384_drives_the_three_command_chain() {
    let digest = [DIGEST_FILL; SHA384_LEN];
    let signature = vec![SIG_FILL; RSA_3072_SIG_BYTES];
    let mut transport = Scripted::new(vec![
        (
            mse_wire(
                SignScheme::Citizen,
                SignatureAlgRef::SHA384_RSA_PKCS1,
                KeyRef::Auth,
            ),
            success(vec![]),
        ),
        (
            pso_hash_wire(ExternalHashValue::Sha384(Sha384::from_bytes(digest))),
            success(vec![]),
        ),
        (pso_cds_empty_wire(rsa_le()), success(signature.clone())),
    ]);

    let result = transport
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha384_rsa(Sha384::from_bytes(digest))
        .expect("scripted SHA-384 RSA sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert_eq!(result.len(), RSA_3072_SIG_BYTES);
    assert!(transport.drained());
}

#[test]
fn citizen_rsa_sha512_drives_the_three_command_chain() {
    let digest = [DIGEST_FILL; SHA512_LEN];
    let signature = vec![SIG_FILL; RSA_3072_SIG_BYTES];
    let mut transport = Scripted::new(vec![
        (
            mse_wire(
                SignScheme::Citizen,
                SignatureAlgRef::SHA512_RSA_PKCS1,
                KeyRef::Auth,
            ),
            success(vec![]),
        ),
        (
            pso_hash_wire(ExternalHashValue::Sha512(Sha512::from_bytes(digest))),
            success(vec![]),
        ),
        (pso_cds_empty_wire(rsa_le()), success(signature.clone())),
    ]);

    let result = transport
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha512_rsa(Sha512::from_bytes(digest))
        .expect("scripted SHA-512 RSA sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert_eq!(result.len(), RSA_3072_SIG_BYTES);
    assert!(transport.drained());
}

#[test]
fn citizen_qualified_ecdsa_p384_verifies_pin2_in_place_and_signs_over_the_loaded_hash() {
    let digest = [DIGEST_FILL; SHA384_LEN];
    let signature = vec![SIG_FILL; ECDSA_P384_SIG_BYTES];
    // No SELECT: the citizen card is sent PIN 2 in the context the caller
    // selected, then the three-command chain under the citizen key
    // reference.
    let mse = mse_wire(
        SignScheme::Citizen,
        SignatureAlgRef::SHA384_ECDSA,
        KeyRef::Sign,
    );
    assert_eq!(mse.last().copied(), Some(KEY_REF_SIGN));
    let mut transport = Scripted::with_paths(vec![
        (
            Path::Plain,
            probe_pin2_wire(PinReferenceScheme::Citizen),
            probe_served(TRIES_PRISTINE),
        ),
        super::harness::configured_pin(refineid_auth::PinSlot::Pin1),
        super::harness::configured_pin(refineid_auth::PinSlot::Pin2),
        (
            Path::Credential,
            verify_pin2_wire(PinReferenceScheme::Citizen),
            success(vec![]),
        ),
        (Path::Plain, mse, success(vec![])),
        (
            Path::Plain,
            pso_hash_wire(ExternalHashValue::Sha384(Sha384::from_bytes(digest))),
            success(vec![]),
        ),
        (
            Path::Plain,
            pso_cds_empty_wire(ecdsa_le()),
            success(signature.clone()),
        ),
    ]);

    let result = transport
        .unlock_qualified_key(SignScheme::Citizen, pin2())
        .expect("scripted PIN 2 is accepted")
        .sign_prehashed_sha384_ecdsa(Sha384::from_bytes(digest))
        .expect("scripted ECDSA sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert!(transport.drained());
}

#[test]
fn citizen_ecdsa_p384_sha256_uses_the_negotiated_hash_reference() {
    let digest = [DIGEST_FILL; SHA256_LEN];
    let signature = vec![SIG_FILL; ECDSA_P384_SIG_BYTES];
    let mut transport = Scripted::new(vec![
        (
            mse_wire(
                SignScheme::Citizen,
                SignatureAlgRef::SHA256_ECDSA,
                KeyRef::Auth,
            ),
            success(vec![]),
        ),
        (
            pso_hash_wire(ExternalHashValue::Sha256(Sha256::from_bytes(digest))),
            success(vec![]),
        ),
        (pso_cds_empty_wire(ecdsa_le()), success(signature.clone())),
    ]);

    let result = transport
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha256_ecdsa(Sha256::from_bytes(digest))
        .expect("scripted SHA-256 ECDSA sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert!(transport.drained());
}

#[test]
fn citizen_rsa_pss_signs_over_the_loaded_hash_under_the_pss_reference() {
    let digest = [DIGEST_FILL; SHA256_LEN];
    let signature = vec![SIG_FILL; RSA_3072_SIG_BYTES];
    let mut transport = Scripted::new(vec![
        (
            mse_wire(
                SignScheme::Citizen,
                SignatureAlgRef::SHA256_RSA_PSS,
                KeyRef::Auth,
            ),
            success(vec![]),
        ),
        (
            pso_hash_wire(ExternalHashValue::Sha256(Sha256::from_bytes(digest))),
            success(vec![]),
        ),
        (pso_cds_empty_wire(rsa_le()), success(signature.clone())),
    ]);

    let result = transport
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha256_rsa_pss(Sha256::from_bytes(digest))
        .expect("scripted PSS sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert_eq!(result.len(), RSA_3072_SIG_BYTES);
    assert!(transport.drained());
}

#[test]
fn citizen_rsa_pss_sha384_uses_the_matching_hash_and_pss_reference() {
    let digest = [DIGEST_FILL; SHA384_LEN];
    let signature = vec![SIG_FILL; RSA_3072_SIG_BYTES];
    let mut transport = Scripted::new(vec![
        (
            mse_wire(
                SignScheme::Citizen,
                SignatureAlgRef::SHA384_RSA_PSS,
                KeyRef::Auth,
            ),
            success(vec![]),
        ),
        (
            pso_hash_wire(ExternalHashValue::Sha384(Sha384::from_bytes(digest))),
            success(vec![]),
        ),
        (pso_cds_empty_wire(rsa_le()), success(signature.clone())),
    ]);

    let result = transport
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha384_rsa_pss(Sha384::from_bytes(digest))
        .expect("scripted SHA-384 PSS sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert_eq!(result.len(), RSA_3072_SIG_BYTES);
    assert!(transport.drained());
}

#[test]
fn citizen_rsa_pss_sha512_uses_the_matching_hash_and_pss_reference() {
    let digest = [DIGEST_FILL; SHA512_LEN];
    let signature = vec![SIG_FILL; RSA_3072_SIG_BYTES];
    let mut transport = Scripted::new(vec![
        (
            mse_wire(
                SignScheme::Citizen,
                SignatureAlgRef::SHA512_RSA_PSS,
                KeyRef::Auth,
            ),
            success(vec![]),
        ),
        (
            pso_hash_wire(ExternalHashValue::Sha512(Sha512::from_bytes(digest))),
            success(vec![]),
        ),
        (pso_cds_empty_wire(rsa_le()), success(signature.clone())),
    ]);

    let result = transport
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha512_rsa_pss(Sha512::from_bytes(digest))
        .expect("scripted SHA-512 PSS sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert_eq!(result.len(), RSA_3072_SIG_BYTES);
    assert!(transport.drained());
}

#[test]
fn rsa_decipher_sets_the_confidentiality_template_and_chains_the_cryptogram() {
    // A modulus-wide cryptogram; with the padding indicator it exceeds the
    // short form and must chain.
    let cryptogram =
        RsaCryptogram::from_bytes(vec![DIGEST_FILL; RSA_3072_SIG_BYTES]).expect("modulus-wide");
    let plaintext = b"recovered content".to_vec();
    // A body on a non-final chained response is not part of the recovered
    // plaintext; only the final command's response carries it.
    let interim = b"interim block".to_vec();

    let mse = MseSetCt {
        alg_ref: DecipherAlgRef::RSA_PKCS1,
        key_ref: KeyRef::Auth
            .reference(SignScheme::Citizen)
            .expect("citizen auth key has a reference"),
    }
    .into_apdu()
    .expect("MSE:Set CT encodes")
    .as_bytes()
    .to_vec();
    let chain = PsoDecipher {
        cryptogram: &cryptogram,
    }
    .into_chain()
    .expect("cryptogram chains");
    assert!(chain.len() > 1, "a modulus-wide cryptogram chains");

    let mut steps = vec![(mse, success(vec![]))];
    let last_index = chain.len() - 1;
    for (index, command) in chain.iter().enumerate() {
        let response = if index == last_index {
            success(plaintext.clone())
        } else {
            success(interim.clone())
        };
        steps.push((command.as_bytes().to_vec(), response));
    }
    let mut transport = Scripted::new(steps);

    let result = transport
        .decipher_rsa(
            SignScheme::Citizen,
            KeyRef::Auth,
            DecipherAlgRef::RSA_PKCS1,
            &cryptogram,
        )
        .expect("scripted decipher succeeds");
    assert_eq!(result.as_bytes(), plaintext.as_slice());
    assert!(transport.drained());
}

#[test]
fn an_unexpected_signature_length_is_rejected() {
    let digest = [DIGEST_FILL; SHA256_LEN];
    // The card returns a short signature: an RSA key that is not
    // RSA-3072, or a misconfiguration.
    let short = vec![SIG_FILL; ECDSA_P384_SIG_BYTES];
    let mut transport = Scripted::new(vec![
        (
            mse_wire(
                SignScheme::Citizen,
                SignatureAlgRef::SHA256_RSA_PKCS1,
                KeyRef::Auth,
            ),
            success(vec![]),
        ),
        (
            pso_hash_wire(ExternalHashValue::Sha256(Sha256::from_bytes(digest))),
            success(vec![]),
        ),
        (pso_cds_empty_wire(rsa_le()), success(short)),
    ]);

    let error = transport
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha256_rsa(Sha256::from_bytes(digest))
        .expect_err("a short signature is rejected");
    assert!(matches!(
        error,
        SignError::UnexpectedSignatureLength {
            got: ECDSA_P384_SIG_BYTES,
            expected: RSA_3072_SIG_BYTES,
        }
    ));
}

#[test]
fn a_status_word_failure_names_the_stage() {
    let digest = [DIGEST_FILL; SHA256_LEN];
    let [sw1, sw2] = StatusWord::SecurityNotSatisfied.as_u16().to_be_bytes();
    let rejected = ResponseApdu {
        body: vec![],
        sw1,
        sw2,
    };
    let mut transport = Scripted::new(vec![(
        mse_wire(
            SignScheme::Citizen,
            SignatureAlgRef::SHA256_RSA_PKCS1,
            KeyRef::Auth,
        ),
        rejected,
    )]);

    let error = transport
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha256_rsa(Sha256::from_bytes(digest))
        .expect_err("a rejected MSE fails");
    assert!(matches!(
        error,
        SignError::Status("MSE:Set", StatusWord::SecurityNotSatisfied)
    ));
}

#[test]
fn citizen_ecdsa_p256_sha256_requests_p256_length_and_checks_signature_width() {
    assert_eq!(ECDSA_P256_SIG_BYTES, EXPECTED_P256_SIG_LEN);
    assert_eq!(ecdsa_p256_le(), EXPECTED_P256_LE);

    let digest = [DIGEST_FILL; SHA256_LEN];
    let signature = vec![SIG_FILL; EXPECTED_P256_SIG_LEN];
    let mut transport = Scripted::new(vec![
        (
            mse_wire(
                SignScheme::Citizen,
                SignatureAlgRef::SHA256_ECDSA,
                KeyRef::Auth,
            ),
            success(vec![]),
        ),
        (
            pso_hash_wire(ExternalHashValue::Sha256(Sha256::from_bytes(digest))),
            success(vec![]),
        ),
        (
            pso_cds_empty_wire(EXPECTED_P256_LE),
            success(signature.clone()),
        ),
    ]);

    let result = transport
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha256_ecdsa_p256(Sha256::from_bytes(digest))
        .expect("scripted P-256 ECDSA sign succeeds");
    assert_eq!(result.as_bytes(), signature.as_slice());
    assert_eq!(result.len(), EXPECTED_P256_SIG_LEN);
    assert!(transport.drained());

    let wrong_len = vec![SIG_FILL; ECDSA_P384_SIG_BYTES];
    let mut wrong_len_transport = Scripted::new(vec![
        (
            mse_wire(
                SignScheme::Citizen,
                SignatureAlgRef::SHA256_ECDSA,
                KeyRef::Auth,
            ),
            success(vec![]),
        ),
        (
            pso_hash_wire(ExternalHashValue::Sha256(Sha256::from_bytes(digest))),
            success(vec![]),
        ),
        (pso_cds_empty_wire(EXPECTED_P256_LE), success(wrong_len)),
    ]);
    let error = wrong_len_transport
        .authentication_key(SignScheme::Citizen)
        .sign_prehashed_sha256_ecdsa_p256(Sha256::from_bytes(digest))
        .expect_err("wrong-length P-256 signature is rejected");
    assert!(matches!(
        error,
        SignError::UnexpectedSignatureLength {
            got: ECDSA_P384_SIG_BYTES,
            expected: EXPECTED_P256_SIG_LEN,
        }
    ));
}
