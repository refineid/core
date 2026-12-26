// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{Padding, PrehashedRequest, SigningKeyProfile};
use refineid_digest::{Sha2Digest, Sha256, Sha384, Sha512};
#[test]
fn only_supported_key_digest_and_padding_combinations_bind() {
    let short = Sha2Digest::Sha256(Sha256::of(b"request"));
    let medium = Sha2Digest::Sha384(Sha384::of(b"request"));
    let long = Sha2Digest::Sha512(Sha512::of(b"request"));
    let rsa = SigningKeyProfile::Rsa { allow_pss: true };
    let legacy = SigningKeyProfile::Rsa { allow_pss: false };
    for digest in [short, medium, long] {
        assert!(PrehashedRequest::select(rsa, Padding::Pss, digest).is_some());
        assert!(PrehashedRequest::select(legacy, Padding::Pss, digest).is_none());
        assert!(PrehashedRequest::select(legacy, Padding::Default, digest).is_some());
        assert!(
            PrehashedRequest::select(SigningKeyProfile::EcP384, Padding::Pss, digest).is_none()
        );
        assert_eq!(
            PrehashedRequest::select(SigningKeyProfile::EcP256, Padding::Default, digest).is_some(),
            digest == short
        );
        assert_eq!(
            PrehashedRequest::select(SigningKeyProfile::EcP384, Padding::Default, digest).is_some(),
            digest != long
        );
    }
}
