// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The `execute` step's validation, signing, and response rules (DVV
//! SCS specification v1.3 sec.2.7.3), split from the transaction
//! manager so each half stays readable.

use std::time::SystemTime;

use refineid_digest::HashAlg;

use crate::backend::{SignOperation, SignRequest, SigningBackend};
use crate::base64;
use crate::document::ExecuteDocument;
use crate::document::ExecuteResponseDocument;
use crate::error::TransactionError;
use crate::hash;
use crate::purpose::SignPurpose;
use crate::transaction::AgreedTransaction;
use crate::values;

/// Run one decrypted `execute` payload to its encrypted answer.
pub(crate) fn respond(
    payload: &ExecuteDocument,
    state: AgreedTransaction,
    backend: &dyn SigningBackend,
    now: SystemTime,
) -> Result<String, TransactionError> {
    let key_algorithm = backend.key_algorithm(state.purpose);
    if let Some(refused) = refusal(payload, state.purpose, key_algorithm) {
        return Err(refused);
    }
    let Some(hash) = hash::hash_named(&payload.hash_algorithm) else {
        return Err(TransactionError::internal_error(
            "refused hash algorithm reached signing",
        ));
    };
    let content = base64::decode(&payload.content)
        .map_err(|_| TransactionError::bad_request("execute content is not base64"))?;
    let now_unix = crate::time::system_unix(now)
        .map_err(|_| TransactionError::internal_error("read the system clock"))?;
    let current_chain = backend.certificate_chain(state.purpose);
    let Some(leaf_der) = current_chain.first().filter(|der| !der.is_empty()) else {
        return Err(TransactionError::internal_error(
            "signing backend returned no end-user certificate",
        ));
    };
    let current_leaf_sha256: [u8; refineid_digest::SHA256_LEN] = refineid_digest::HashAlg::Sha256
        .digest(leaf_der)
        .as_bytes()
        .try_into()
        .map_err(|_| TransactionError::internal_error("unexpected digest length"))?;
    if current_leaf_sha256 != state.leaf_cert_sha256 {
        return Err(TransactionError::forbidden(
            "signing certificate changed during transaction",
        ));
    }
    let sign_ctx = ExecuteSignContext {
        content: &content,
        payload,
        hash,
        key_algorithm,
        state: &state,
        certificate_chain: &current_chain,
        now_unix,
    };
    let produced = signature(&sign_ctx, backend)?;
    let response = ExecuteResponseDocument {
        chain: current_chain
            .iter()
            .map(|certificate| base64::encode(certificate))
            .collect(),
        reason_code: values::REASON_OK,
        reason_text: "Signature generated".to_owned(),
        signature: base64::encode(&produced),
        signature_algorithm: key_algorithm.scs_name(hash),
        signature_type: payload.signature_type.clone(),
        status: "ok".to_owned(),
        version: values::VERSION.to_owned(),
    };
    let plaintext = serde_json::to_vec(&response.encode())
        .map_err(|_| TransactionError::internal_error("serialize execute response"))?;
    state.encrypt_response(&plaintext)
}

/// Why the decrypted `execute` payload is refused, or `None`.
pub(crate) fn refusal(
    payload: &ExecuteDocument,
    purpose: SignPurpose,
    key_algorithm: crate::purpose::KeyAlgorithm,
) -> Option<TransactionError> {
    if payload.version != values::VERSION {
        return Some(TransactionError::bad_request(format!(
            "unsupported transaction version {}",
            payload.version
        )));
    }
    if hash::hash_named(&payload.hash_algorithm).is_none() {
        return Some(TransactionError::not_implemented(format!(
            "unsupported hash algorithm {}",
            payload.hash_algorithm
        )));
    }
    match &payload.signature_algorithm {
        None => {}
        Some(name) if name == "RSA" || name == "ECDSA" => {
            let serves = matches!(
                (key_algorithm, name.as_str()),
                (crate::purpose::KeyAlgorithm::Rsa, "RSA")
                    | (crate::purpose::KeyAlgorithm::Ecdsa, "ECDSA")
            );
            if !serves {
                return Some(TransactionError::bad_request(format!(
                    "signature algorithm {name} does not match the card key"
                )));
            }
        }
        Some(other) => {
            return Some(TransactionError::not_implemented(format!(
                "unsupported signature algorithm {other}"
            )));
        }
    }
    if payload.signature_type != "signature" && payload.signature_type != "cms-pades" {
        return Some(TransactionError::not_implemented(format!(
            "unsupported signature type {}",
            payload.signature_type
        )));
    }
    if purpose == SignPurpose::Authentication && payload.signature_type != "signature" {
        return Some(TransactionError::bad_request(
            "authentication requests use only the signature type",
        ));
    }
    match payload.content_type.as_str() {
        "data" => {}
        "digest" if purpose == SignPurpose::Authentication => {
            return Some(TransactionError::bad_request(
                "authentication requests cannot use digest content",
            ));
        }
        "digest" if payload.signature_type == "cms-pades" => {}
        "digest" => {
            return Some(TransactionError::not_implemented(
                "pre-hashed raw card signing is not implemented",
            ));
        }
        other => {
            return Some(TransactionError::bad_request(format!(
                "unsupported content type {other}"
            )));
        }
    }
    None
}

/// Borrowed inputs for producing one validated `execute` signature.
struct ExecuteSignContext<'a> {
    content: &'a [u8],
    payload: &'a ExecuteDocument,
    hash: HashAlg,
    key_algorithm: crate::purpose::KeyAlgorithm,
    state: &'a AgreedTransaction,
    certificate_chain: &'a [Vec<u8>],
    now_unix: i64,
}

/// Produce the signature bytes for one validated `execute`.
fn signature(
    ctx: &ExecuteSignContext<'_>,
    backend: &dyn SigningBackend,
) -> Result<Vec<u8>, TransactionError> {
    let purpose = ctx.state.purpose;
    if ctx.payload.signature_type != "cms-pades" {
        let (data, operation) = if purpose == SignPurpose::Authentication {
            (
                bound_challenge(
                    &ctx.payload.content,
                    &ctx.state.server_key,
                    &ctx.state.origin,
                )?,
                SignOperation::AuthenticationChallenge,
            )
        } else {
            (ctx.content.to_vec(), SignOperation::Document)
        };
        let raw = backend
            .sign(SignRequest {
                purpose,
                hash: ctx.hash,
                data,
                origin: Some(ctx.state.origin.clone()),
                operation,
                consent_digest: None,
                expected_leaf_cert_sha256: Some(ctx.state.leaf_cert_sha256),
            })
            .map_err(TransactionError::wrapping)?;
        return crate::codec::ecdsa_adjust(raw, ctx.key_algorithm);
    }
    let digest = if ctx.payload.content_type == "digest" {
        ctx.content.to_vec()
    } else {
        ctx.hash.digest(ctx.content).as_bytes().to_vec()
    };
    let prepared = crate::cms::prepare(
        &digest,
        ctx.certificate_chain,
        ctx.hash,
        ctx.key_algorithm,
        ctx.now_unix,
    )?;
    let card_signature = backend
        .sign(SignRequest {
            purpose,
            hash: ctx.hash,
            data: prepared.signed_attributes().to_vec(),
            origin: Some(ctx.state.origin.clone()),
            operation: SignOperation::CmsPades,
            consent_digest: Some(digest),
            expected_leaf_cert_sha256: Some(ctx.state.leaf_cert_sha256),
        })
        .map_err(TransactionError::wrapping)?;
    prepared.signed_data(&card_signature)
}

/// The transaction form of the origin-bound challenge: the caller
/// sends `origin;nonce`, and the SCS appends `;serverKey` from the
/// agreement it actually made before the card signs (v1.3 sec.2.1).
/// Answers the bytes to sign.
fn bound_challenge(
    content: &str,
    server_key: &str,
    origin: &str,
) -> Result<Vec<u8>, TransactionError> {
    let not_utf8 = || TransactionError::bad_request("authentication challenge must be UTF-8");
    let raw = match base64::decode(content) {
        Ok(raw) => raw,
        Err(_) => return Err(not_utf8()),
    };
    let challenge = match core::str::from_utf8(&raw) {
        Ok(text) => text,
        Err(_) => return Err(not_utf8()),
    };
    if raw.len() > values::CHALLENGE_MAXIMUM_LENGTH {
        return Err(TransactionError::bad_request(format!(
            "challenge longer than {} octets",
            values::CHALLENGE_MAXIMUM_LENGTH
        )));
    }
    let Some((challenge_origin, nonce)) = challenge.split_once(';') else {
        return Err(TransactionError::bad_request(
            "challenge missing ; separator (expected origin;nonce)",
        ));
    };
    if nonce.contains(';') {
        return Err(TransactionError::bad_request(
            "authentication challenge must be origin;nonce",
        ));
    }
    if challenge_origin != origin {
        return Err(TransactionError::forbidden(
            "transaction authentication challenge is not bound to Origin and serverKey",
        ));
    }
    if nonce.len() < values::NONCE_MINIMUM_LENGTH {
        return Err(TransactionError::bad_request(format!(
            "authentication challenge nonce is shorter than {} octets",
            values::NONCE_MINIMUM_LENGTH
        )));
    }
    let mut bound = challenge.as_bytes().to_vec();
    bound.push(b';');
    bound.extend_from_slice(server_key.as_bytes());
    Ok(bound)
}
