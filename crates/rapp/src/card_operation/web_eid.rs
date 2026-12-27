// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::types::{CardKeyProfile, CardOperationError, SignatureAlgorithm};
use sha2::{Digest, Sha256, Sha384};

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
    let expected = match (profile, algorithm) {
        (CardKeyProfile::EcdsaP256, SignatureAlgorithm::EcdsaSha256)
        | (CardKeyProfile::Rsa2048 | CardKeyProfile::Rsa3072, SignatureAlgorithm::RsaPkcs1Sha256) => {
            Sha256::new()
                .chain_update(Sha256::digest(origin))
                .chain_update(nonce_hash)
                .finalize()
                .to_vec()
        }
        (CardKeyProfile::EcdsaP384, SignatureAlgorithm::EcdsaSha384) => Sha384::new()
            .chain_update(Sha384::digest(origin))
            .chain_update(nonce_hash)
            .finalize()
            .to_vec(),
        _ => return Err(CardOperationError::KeyAlgorithmMismatch),
    };
    if digest != expected {
        return Err(CardOperationError::InvalidField("digest"));
    }
    Ok(())
}

pub(super) fn valid_web_origin(origin: &str) -> bool {
    const MAX_LABEL_BYTES: usize = 63;
    let Some(authority) = origin.strip_prefix("https://") else {
        return false;
    };
    let host = if let Some((host, port)) = authority.split_once(':') {
        if port.starts_with('0')
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return false;
        }
        host
    } else {
        authority
    };
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_LABEL_BYTES
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}
