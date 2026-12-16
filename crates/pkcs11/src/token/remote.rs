// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Phone-served remote token objects and remote signature requests.

use std::time::Instant;

use refineid_cms::x509::OwnedCert;
use refineid_digest::{SHA256_LEN, SHA384_LEN, SHA512_LEN};
use refineid_remote::{DigestHash, DisplayText, RemoteOperationError, SignatureRequest};

use crate::ck::{CKR_DATA_LEN_RANGE, CKR_DEVICE_ERROR, CKR_MECHANISM_INVALID, CkRv};
use crate::remote::{REMOTE_SIGN_DEADLINE, RemoteSignError, RemoteTokenSource, SessionCertificate};
use crate::sign::{
    DigestInfoHash, ECDSA_P384_SIGNATURE_BYTES, Mechanism, RSA3072_SIGNATURE_BYTES,
    parse_digest_info, reject_degenerate_digest,
};
use crate::slot_kind::RemoteSlotId;

use super::objects::{KeyGate, TokenObjects};
use super::trust::{attach_ca_chain, ca_chain_for_leaf, load_eu_trusted_list_cas};

/// Ask the paired phone of `pair_id` for the signature of `input`
/// under `mechanism`.
///
/// The request is built once at this border: for `CKM_RSA_PKCS` the
/// caller's `DigestInfo` names the hash and carries the digest; for
/// `CKM_ECDSA` the mechanism names no hash, so the request carries the
/// raw digest and its byte length as a length alone, with nothing about
/// the key or curve. The phone verifies PIN 1 on the device, so no
/// credential leaves this computer. One call per `C_Sign`; an answer
/// that misses [`REMOTE_SIGN_DEADLINE`], a signature of the wrong
/// length, or an unclassifiable outcome is reported and never retried.
///
/// # Errors
/// [`crate::ck::CKR_DATA_INVALID`] / [`CKR_DATA_LEN_RANGE`] on bad input, the
/// [`RemoteSignError::ck_rv`] of the source's answer, or
/// [`CKR_DEVICE_ERROR`] when the signature is not the length the
/// key produces.
pub(crate) fn remote_card_sign(
    source: &dyn RemoteTokenSource,
    pair_id: &RemoteSlotId,
    key: RemoteKey,
    context: &DisplayText,
    mechanism: Mechanism,
    input: &[u8],
) -> Result<Vec<u8>, CkRv> {
    let request = remote_signature_request(key, mechanism, input)?;
    let started = Instant::now();
    let signature = source
        .sign(pair_id, &request, context, REMOTE_SIGN_DEADLINE)
        .map_err(RemoteSignError::ck_rv)?;
    if started.elapsed() > REMOTE_SIGN_DEADLINE {
        crate::diag::diag!("remote_card_sign: the answer missed the deadline");
        return Err(RemoteSignError::Expired.ck_rv());
    }
    if signature.len() != key.signature_len() {
        crate::diag::diag!("remote_card_sign: signature length is not the key's");
        return Err(CKR_DEVICE_ERROR);
    }
    Ok(signature)
}

/// Build the typed request a phone signs, from the caller's PKCS#11
/// input shape.
///
/// # Errors
/// [`crate::ck::CKR_DATA_INVALID`] on a malformed or degenerate digest,
/// [`CKR_DATA_LEN_RANGE`] on an ECDSA digest of no SHA-2 length,
/// [`CKR_MECHANISM_INVALID`] when the mechanism does not fit the key.
pub(super) fn remote_signature_request(
    key: RemoteKey,
    mechanism: Mechanism,
    input: &[u8],
) -> Result<SignatureRequest, CkRv> {
    let request = match (key, mechanism) {
        (RemoteKey::Rsa3072, Mechanism::RsaPkcs) => {
            let (hash, digest) = parse_digest_info(input)?;
            let hash = match hash {
                DigestInfoHash::Sha256 => DigestHash::Sha256,
                DigestInfoHash::Sha384 => DigestHash::Sha384,
                DigestInfoHash::Sha512 => DigestHash::Sha512,
            };
            SignatureRequest::rsa_pkcs1(hash, digest.to_vec())
        }
        (RemoteKey::EcdsaP384, Mechanism::Ecdsa) => {
            match input.len() {
                SHA256_LEN | SHA384_LEN | SHA512_LEN => {}
                _ => return Err(CKR_DATA_LEN_RANGE),
            }
            reject_degenerate_digest(input)?;
            SignatureRequest::ecdsa_raw(input.to_vec())
        }
        (RemoteKey::Rsa3072, Mechanism::Ecdsa) | (RemoteKey::EcdsaP384, Mechanism::RsaPkcs) => {
            return Err(CKR_MECHANISM_INVALID);
        }
    };
    request.map_err(|error| match error {
        RemoteOperationError::UnsupportedScheme => CKR_MECHANISM_INVALID,
        RemoteOperationError::DigestLength { .. }
        | RemoteOperationError::UnsupportedDigestLength { .. } => CKR_DATA_LEN_RANGE,
        RemoteOperationError::UnknownName
        | RemoteOperationError::EmptyDisplayText
        | RemoteOperationError::DisplayTextTooLong
        | RemoteOperationError::InvalidDisplayText => CKR_DEVICE_ERROR,
    })
}

/// The key a remote token serves: one of the two authentication key
/// profiles a FINEID card carries, decided from the certificate's
/// public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteKey {
    /// RSA-3072 (FINEID S4-1 v3.1).
    Rsa3072,
    /// ECDSA over P-384 (FINEID S4-1 v4.0).
    EcdsaP384,
}

impl RemoteKey {
    /// The length of every signature the key produces: the PKCS#1
    /// block for RSA, the fixed-width `r || s` for ECDSA.
    #[must_use]
    pub(crate) const fn signature_len(self) -> usize {
        match self {
            Self::Rsa3072 => RSA3072_SIGNATURE_BYTES,
            Self::EcdsaP384 => ECDSA_P384_SIGNATURE_BYTES,
        }
    }
}

/// Token objects for a phone-served card, from the certificate the
/// source checked on its session; the serial names the pairing, the
/// persisted CA certificates complete the chain, and the phone gates
/// the key ([`KeyGate::Device`]).
///
/// # Errors
/// [`CKR_DEVICE_ERROR`] if the certificate does not parse or carries
/// a key outside the two FINEID authentication profiles.
pub(crate) fn remote_token_objects(
    pair_id: &RemoteSlotId,
    certificate: &SessionCertificate,
) -> Result<TokenObjects, CkRv> {
    let eu_tl_cas = load_eu_trusted_list_cas();
    remote_token_objects_with_eu_cas(pair_id, certificate, &eu_tl_cas)
}

pub(super) fn remote_token_objects_with_eu_cas(
    pair_id: &RemoteSlotId,
    certificate: &SessionCertificate,
    eu_tl_cas: &[OwnedCert],
) -> Result<TokenObjects, CkRv> {
    let mut objects = TokenObjects::from_cert_der(certificate.as_der().to_vec(), KeyGate::Device)?;
    objects.remote_key()?;
    objects.set_token_serial(pair_id.token_serial());
    let chain = ca_chain_for_leaf(objects.auth_cert(), eu_tl_cas);
    attach_ca_chain(&mut objects, chain, eu_tl_cas);
    Ok(objects)
}
