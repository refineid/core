// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Verification of the `begin` transaction's compact JWS against the
//! relying service's certificate (DVV SCS specification v1.3; RFC
//! 7515).
//!
//! The certificate rides in the payload itself; what verification
//! establishes is that the party who published the server key also
//! authorised this transaction, and that its certificate is inside
//! its validity window. Chain building is deliberately not attempted
//! here -- the origin-bound challenge, not the certificate chain, is
//! what protects the holder.

use std::time::SystemTime;

use refineid_cms::ecdsa::EcdsaError;
use refineid_cms::x509::{
    Certificate, EcCurve, MessageSignatureAlgorithm, PublicKeyAlgorithm, SpkiDer, VerifyError,
    X509Error,
};

use crate::error::TransactionError;
use crate::time;

/// Raw ES256 JWS signatures are r||s at 64 bytes (RFC 7518 sec.3.4).
const ES256_SIGNATURE_LENGTH: usize = 64;

/// Why the JWS is refused, or `None` when it verifies at `now`.
pub fn refusal(
    algorithm: &str,
    certificate_der: &[u8],
    signing_input: &[u8],
    signature: &[u8],
    now: SystemTime,
) -> Option<TransactionError> {
    let certificate = match Certificate::from_der(certificate_der) {
        Ok(certificate) => certificate,
        Err(X509Error::InvalidTime) => {
            return Some(TransactionError::bad_request(
                "serverCert has no readable validity window",
            ));
        }
        Err(_) => {
            return Some(TransactionError::bad_request("serverCert is not DER X.509"));
        }
    };
    let Ok(now) = time::system_date_time(now) else {
        return Some(TransactionError::internal_error("read the system clock"));
    };
    if now < certificate.not_before || now > certificate.not_after {
        return Some(TransactionError::forbidden(
            "serverCert is not currently valid",
        ));
    }
    match algorithm {
        "RS256" => rsa_refusal(certificate.spki, signing_input, signature),
        "ES256" => ec_refusal(certificate.spki, signing_input, signature),
        other => Some(TransactionError::bad_request(format!(
            "unsupported JWS algorithm {other}"
        ))),
    }
}

/// Verify an RS256 JWS against the certificate's RSA key.
fn rsa_refusal(
    spki: SpkiDer<'_>,
    signing_input: &[u8],
    signature: &[u8],
) -> Option<TransactionError> {
    match spki.verify_message_signature(
        MessageSignatureAlgorithm::RsaPkcs1Sha256,
        refineid_cms::x509::SignedMessage::new(signing_input),
        refineid_cms::x509::UnvalidatedSignature::new(signature),
    ) {
        Ok(()) => None,
        Err(VerifyError::BadIssuerKey) => {
            Some(TransactionError::bad_request("serverCert is not DER X.509"))
        }
        Err(VerifyError::Rsa(_) | VerifyError::Ecdsa(_) | VerifyError::Unsupported(_)) => Some(
            TransactionError::forbidden("begin transaction JWS signature is invalid"),
        ),
    }
}

/// Verify an ES256 JWS against the certificate's P-256 key.
fn ec_refusal(
    spki: SpkiDer<'_>,
    signing_input: &[u8],
    signature: &[u8],
) -> Option<TransactionError> {
    if signature.len() != ES256_SIGNATURE_LENGTH {
        return Some(TransactionError::bad_request(
            "ES256 signature is not raw r||s",
        ));
    }
    if spki.algorithm() != PublicKeyAlgorithm::Ec(EcCurve::Secp256r1) {
        return Some(TransactionError::bad_request("serverCert is not DER X.509"));
    }
    match spki.verify_message_signature(
        MessageSignatureAlgorithm::EcdsaSha256Raw,
        refineid_cms::x509::SignedMessage::new(signing_input),
        refineid_cms::x509::UnvalidatedSignature::new(signature),
    ) {
        Ok(()) => None,
        Err(VerifyError::BadIssuerKey | VerifyError::Ecdsa(EcdsaError::BadPublicKey)) => {
            Some(TransactionError::bad_request("serverCert is not DER X.509"))
        }
        Err(VerifyError::Ecdsa(EcdsaError::BadSignature | EcdsaError::SigOutOfRange)) => Some(
            TransactionError::bad_request("ES256 signature is not raw r||s"),
        ),
        Err(
            VerifyError::Ecdsa(EcdsaError::VerifyFailed)
            | VerifyError::Rsa(_)
            | VerifyError::Unsupported(_),
        ) => Some(TransactionError::forbidden(
            "begin transaction JWS signature is invalid",
        )),
    }
}

#[cfg(test)]
mod tests;
