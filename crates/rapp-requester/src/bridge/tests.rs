// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use refineid_rapp::{CardKeyProfile, CardOperation, SignatureAlgorithm};
use refineid_remote::{DigestHash, DisplayText, RemoteKeyProfile, SignatureRequest};

use super::browser_authenticate_operation;

const SHA384_LEN: usize = 48;
const SHA256_LEN: usize = 32;
const FILL: u8 = 0x42;

#[test]
fn raw_ecdsa_48_byte_digest_maps_for_both_p256_and_p384() {
    let request = SignatureRequest::ecdsa_raw(vec![FILL; SHA384_LEN]).expect("raw 48-byte");
    let context = DisplayText::new("Firefox on laptop".to_owned()).expect("context");

    for (profile, expected_profile) in [
        (RemoteKeyProfile::EcdsaP256, CardKeyProfile::EcdsaP256),
        (RemoteKeyProfile::EcdsaP384, CardKeyProfile::EcdsaP384),
    ] {
        let op = browser_authenticate_operation(&request, profile, &context)
            .expect("compatible ECDSA profile");
        let expected = CardOperation::BrowserAuthenticate {
            origin: refineid_rapp::DisplayText::reconstruct("Firefox on laptop".to_owned())
                .expect("valid origin"),
            key_profile: expected_profile,
            algorithm: SignatureAlgorithm::EcdsaSha384,
            digest: vec![FILL; SHA384_LEN],
        };
        assert_eq!(op, expected);
    }

    assert_eq!(
        browser_authenticate_operation(&request, RemoteKeyProfile::Rsa3072, &context),
        None
    );
}

#[test]
fn rsa_pkcs1_request_rejects_ecdsa_profile() {
    let request =
        SignatureRequest::rsa_pkcs1(DigestHash::Sha256, vec![FILL; SHA256_LEN]).expect("rsa");
    let context = DisplayText::new("Firefox on laptop".to_owned()).expect("context");
    assert!(
        browser_authenticate_operation(&request, RemoteKeyProfile::Rsa3072, &context).is_some()
    );
    assert_eq!(
        browser_authenticate_operation(&request, RemoteKeyProfile::EcdsaP384, &context),
        None
    );
}
