// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The `execute` step's validation, signing, and response rules (DVV
//! SCS specification v1.3 sec.2.7.3), split from the transaction
//! manager so each half stays readable.

use std::time::SystemTime;

use refineid_digest::HashAlg;

use crate::backend::SigningBackend;
use crate::base64;
use crate::document::ExecuteDocument;
use crate::document::ExecuteResponseDocument;
use crate::error::TransactionError;
use crate::hash;
use crate::purpose::SignPurpose;
use crate::reader::{Operation, ScsReader};
use crate::transaction::AgreedTransaction;
use crate::values;
use refineid_remote::DocumentReader;

/// Run one decrypted `execute` payload to its encrypted answer.
pub(crate) fn respond(
    payload: &ExecuteDocument,
    state: AgreedTransaction,
    backend: &dyn SigningBackend,
    now: SystemTime,
) -> Result<String, TransactionError> {
    let reader = ScsReader::resume(backend, &state)?;
    let key_algorithm = reader.algorithm();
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
    let sign_ctx = ExecuteSignContext {
        content: &content,
        payload,
        hash,
        key_algorithm,
        state: &state,
        reader: &reader,
        now_unix,
    };
    let produced = signature(&sign_ctx)?;
    let response = ExecuteResponseDocument {
        chain: reader.encoded_chain(),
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
    reader: &'a ScsReader<'a>,
    now_unix: i64,
}

/// Produce the signature bytes for one validated `execute`.
fn signature(ctx: &ExecuteSignContext<'_>) -> Result<Vec<u8>, TransactionError> {
    let purpose = ctx.state.purpose;
    if ctx.payload.signature_type != "cms-pades" {
        let challenge;
        let bytes = if purpose == SignPurpose::Authentication {
            challenge = bound_challenge(ctx.content, &ctx.state.server_key, &ctx.state.origin)?;
            challenge.as_bytes()
        } else {
            ctx.content
        };
        let raw = ctx
            .reader
            .bind(Operation::Execute {
                message: refineid_cms::x509::SignedMessage::new(bytes),
                hash: ctx.hash,
            })
            .run()
            .map_err(TransactionError::wrapping)?;
        return crate::codec::ecdsa_adjust(raw, ctx.key_algorithm);
    }
    let digest = if ctx.payload.content_type == "digest" {
        crate::cms::decode_digest(ctx.hash, ctx.content)?
    } else {
        ctx.hash.digest(ctx.content)
    };
    let prepared = crate::cms::prepare_typed(
        digest,
        ctx.reader.leaf(),
        ctx.reader.issuers(),
        ctx.key_algorithm,
        ctx.now_unix,
    )?;
    let card_signature = ctx
        .reader
        .bind(Operation::Cms { plan: &prepared })
        .run()
        .map_err(TransactionError::wrapping)?;
    prepared.signed_data(card_signature.as_bytes())
}

/// The transaction form of the origin-bound challenge: the caller
/// sends `origin;nonce`, and the SCS appends `;serverKey` from the
/// agreement it actually made before the card signs (v1.3 sec.2.1).
/// Use the already decoded content and retain the validated text.
fn bound_challenge(raw: &[u8], server_key: &str, origin: &str) -> Result<String, TransactionError> {
    let challenge = core::str::from_utf8(raw)
        .map_err(|_| TransactionError::bad_request("authentication challenge must be UTF-8"))?;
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
    let bound = format!("{challenge};{server_key}");
    Ok(bound)
}
