// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Compact JWE in the one shape the SCS transaction uses: direct
//! encryption with A256GCM under the transaction key agreed at `begin`
//! (DVV SCS specification v1.3; RFC 7516).
//!
//! The protected header is the additional authenticated data, the key
//! segment stays empty (direct encryption), the IV is 96 bits and the
//! tag 128, all base64url.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::base64;
use crate::error::TransactionError;
use crate::values;

/// The fixed protected header for `alg=dir`, `enc=A256GCM`, already
/// base64url.
const PROTECTED_HEADER: &str = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0";

/// Decrypt a compact JWE under `key`.
pub fn decrypt(
    compact: &[u8],
    key: &[u8; values::TRANSACTION_KEY_LENGTH],
) -> Result<Vec<u8>, TransactionError> {
    let text = core::str::from_utf8(compact)
        .map_err(|_| TransactionError::bad_request("JWE body is not UTF-8"))?;
    let parts: Vec<&str> = text.split('.').collect();
    let Ok([header_seg, key_seg, iv_seg, ciphertext_seg, tag_seg]): Result<
        [&str; values::JWE_SEGMENT_COUNT],
        _,
    > = parts.try_into() else {
        return Err(TransactionError::bad_request(
            "execute transaction must be compact direct-encryption JWE",
        ));
    };
    if !key_seg.is_empty() {
        return Err(TransactionError::bad_request(
            "execute transaction must be compact direct-encryption JWE",
        ));
    }
    let header_data = base64::decode_url(header_seg)
        .map_err(|_| TransactionError::bad_request("JWE must use alg=dir and enc=A256GCM"))?;
    let header = crate::codec::parse_json_strict(&header_data)
        .map_err(|()| TransactionError::bad_request("JWE must use alg=dir and enc=A256GCM"))?;
    let Some(header_map) = header.as_object() else {
        return Err(TransactionError::bad_request(
            "JWE must use alg=dir and enc=A256GCM",
        ));
    };
    /// Only `alg` and `enc` are allowed in the SCS direct-encryption JWE
    /// protected header (RFC 7516 sec.4.1.1, sec.4.1.2; DVV SCS v1.3).
    const EXPECTED_HEADER_FIELDS: usize = 2;
    let only_alg_and_enc = header_map.len() == EXPECTED_HEADER_FIELDS
        && header_map.contains_key("alg")
        && header_map.contains_key("enc");
    let direct = only_alg_and_enc
        && header_map.get("alg").and_then(serde_json::Value::as_str) == Some("dir")
        && header_map.get("enc").and_then(serde_json::Value::as_str) == Some("A256GCM");
    if !direct {
        return Err(TransactionError::bad_request(
            "JWE must use alg=dir and enc=A256GCM",
        ));
    }
    let initialization_vector = base64::decode_url(iv_seg)
        .map_err(|_| TransactionError::bad_request("JWE IV must be 96 bits of base64url"))?;
    if initialization_vector.len() != values::JWE_INITIALIZATION_VECTOR_LENGTH {
        return Err(TransactionError::bad_request(
            "JWE IV must be 96 bits of base64url",
        ));
    }
    let ciphertext = base64::decode_url(ciphertext_seg)
        .map_err(|_| TransactionError::bad_request("JWE ciphertext is not base64url"))?;
    let tag = base64::decode_url(tag_seg).map_err(|_| {
        TransactionError::bad_request("JWE authentication tag must be 128 bits of base64url")
    })?;
    if tag.len() != values::JWE_TAG_LENGTH {
        return Err(TransactionError::bad_request(
            "JWE authentication tag must be 128 bits of base64url",
        ));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| TransactionError::internal_error("open transaction envelope"))?;
    let nonce = Nonce::try_from(initialization_vector.as_slice())
        .map_err(|_| TransactionError::bad_request("JWE IV must be 96 bits of base64url"))?;
    let mut combined = ciphertext;
    combined.extend_from_slice(&tag);
    let payload = aes_gcm::aead::Payload {
        msg: &combined,
        aad: header_seg.as_bytes(),
    };
    cipher
        .decrypt(&nonce, payload)
        .map_err(|_| TransactionError::forbidden("JWE authentication failed"))
}

/// Encrypt `plaintext` under `key` into a compact JWE.
pub fn encrypt(
    plaintext: &[u8],
    key: &[u8; values::TRANSACTION_KEY_LENGTH],
) -> Result<String, TransactionError> {
    let mut initialization_vector = [0_u8; values::JWE_INITIALIZATION_VECTOR_LENGTH];
    getrandom::fill(&mut initialization_vector)
        .map_err(|_| TransactionError::internal_error("encrypt transaction response"))?;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| TransactionError::internal_error("encrypt transaction response"))?;
    let payload = aes_gcm::aead::Payload {
        msg: plaintext,
        aad: PROTECTED_HEADER.as_bytes(),
    };
    let nonce = Nonce::from(initialization_vector);
    let sealed = cipher
        .encrypt(&nonce, payload)
        .map_err(|_| TransactionError::internal_error("encrypt transaction response"))?;
    let split = sealed
        .len()
        .checked_sub(values::JWE_TAG_LENGTH)
        .ok_or_else(|| TransactionError::internal_error("encrypt transaction response"))?;
    let (ciphertext, tag) = sealed.split_at(split);
    Ok(PROTECTED_HEADER.to_owned()
        + ".."
        + &base64::encode_url(&initialization_vector)
        + "."
        + &base64::encode_url(ciphertext)
        + "."
        + &base64::encode_url(tag))
}

#[cfg(test)]
mod tests;
