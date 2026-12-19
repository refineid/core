// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{SignOperation, SignRequest};
use crate::purpose::SignPurpose;
use refineid_digest::HashAlg;

const EXPLICIT_FILL: u8 = 0x42;

#[test]
fn sign_request_effective_digest_prefers_consent_digest() {
    let explicit = vec![EXPLICIT_FILL; refineid_digest::SHA256_LEN];
    let request = SignRequest {
        purpose: SignPurpose::Qualified,
        hash: HashAlg::Sha256,
        data: b"signed-attributes-der".to_vec(),
        origin: Some("https://example.com".to_owned()),
        operation: SignOperation::CmsPades,
        consent_digest: Some(explicit.clone()),
        expected_leaf_cert_sha256: None,
    };
    assert_eq!(request.effective_digest(), explicit);
}

#[test]
fn sign_request_effective_digest_falls_back_to_data_digest() {
    let request = SignRequest {
        purpose: SignPurpose::Authentication,
        hash: HashAlg::Sha256,
        data: b"challenge-data".to_vec(),
        origin: Some("https://example.com".to_owned()),
        operation: SignOperation::AuthenticationChallenge,
        consent_digest: None,
        expected_leaf_cert_sha256: None,
    };
    assert_eq!(
        request.effective_digest(),
        HashAlg::Sha256.digest(b"challenge-data").as_bytes()
    );
}
