// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::types::{CardKeyProfile, CardOperationError, SignatureAlgorithm};
use refineid_web_eid::Binding;
pub(super) use refineid_web_eid::valid_web_origin;
use sha2::{Sha256, Sha384};

pub(super) fn validate_web_digest(
    origin: &str,
    profile: CardKeyProfile,
    algorithm: SignatureAlgorithm,
    nonce_hash: &[u8],
    digest: &[u8],
) -> Result<(), CardOperationError> {
    if nonce_hash.len() != digest.len() {
        return Err(CardOperationError::WrongDigestLength);
    }
    let matches = match (profile, algorithm) {
        (CardKeyProfile::EcdsaP256, SignatureAlgorithm::EcdsaSha256)
        | (CardKeyProfile::Rsa2048 | CardKeyProfile::Rsa3072, SignatureAlgorithm::RsaPkcs1Sha256) => {
            Binding::<Sha256>::matches(origin, nonce_hash, digest)
        }
        (CardKeyProfile::EcdsaP384, SignatureAlgorithm::EcdsaSha384) => {
            Binding::<Sha384>::matches(origin, nonce_hash, digest)
        }
        _ => return Err(CardOperationError::KeyAlgorithmMismatch),
    };
    if !matches {
        return Err(CardOperationError::InvalidField("digest"));
    }
    Ok(())
}
