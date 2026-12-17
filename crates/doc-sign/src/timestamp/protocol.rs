// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! RFC 3161 request encoding and response/token verification entrypoints.

use super::asn1::{
    DER_TRUE, STATUS_GRANTED, STATUS_GRANTED_WITH_MODS, TAG_BOOLEAN, TAG_INTEGER, TAG_OCTET_STRING,
    TAG_SEQUENCE, VERSION_V1, positive_integer, status_info_size,
};
use super::signer::{VerifiedBinding, authenticate_signer};
use super::tst_info::{TstInfo, parse_status_info, parse_tst_info};
use super::{TimestampError, VerifiedTimestampToken};
use crate::ber::{BerTlv, BerTlvAny, Sequence, tlv};
use crate::cades::DigestAlgorithm;
use crate::cms::SignedData;
use refineid_cms::oid::Oid;
use refineid_cms::x509::DateTime;

/// Build a `TimeStampReq` over `digest`.
///
/// `digest` is the hash of the signature value, under `algorithm`.
///
/// `nonce` is passed to the TSA, which uses it to keep from replaying
/// an older token. Omitting it is legal and some TSAs ignore it.
///
/// `request_certificate` asks the TSA to embed its own certificate in
/// the token. Say yes: a token whose signer certificate has to be
/// fetched separately is a token that stops verifying the day that
/// fetch fails, which defeats the point of having one.
#[must_use]
pub fn request(
    digest: &[u8],
    algorithm: DigestAlgorithm,
    nonce: Option<&[u8]>,
    request_certificate: bool,
) -> Vec<u8> {
    // MessageImprint ::= SEQUENCE { hashAlgorithm, hashedMessage }
    let mut imprint = algorithm.algorithm_identifier();
    imprint.extend_from_slice(&tlv(TAG_OCTET_STRING, digest));

    let mut body = tlv(TAG_INTEGER, &[VERSION_V1]);
    body.extend_from_slice(&tlv(TAG_SEQUENCE, &imprint));
    if let Some(nonce) = nonce {
        body.extend_from_slice(&tlv(TAG_INTEGER, &positive_integer(nonce)));
    }
    // DEFAULT FALSE, so the field is only written when it is true.
    if request_certificate {
        body.extend_from_slice(&tlv(TAG_BOOLEAN, &[DER_TRUE]));
    }
    tlv(TAG_SEQUENCE, &body)
}

/// Extract the `TimeStampToken` from a `TimeStampResp`.
///
/// The token is returned as its own DER, ready to be attached as an
/// unsigned attribute. It is a CMS `ContentInfo` in its own right.
///
/// # Errors
/// [`TimestampError::Rejected`] when the TSA refused,
/// [`TimestampError::NoToken`] when it granted without sending one, and
/// [`TimestampError::Malformed`] when the response does not parse.
pub fn token(
    response: &[u8],
    expected_digest: &[u8],
    expected_algorithm: DigestAlgorithm,
    nonce: Option<&[u8]>,
) -> Result<Vec<u8>, TimestampError> {
    verified_token(response, expected_digest, expected_algorithm, nonce)
        .map(|verified| verified.token)
}

/// Extract and cryptographically verify a `TimeStampToken`, retaining
/// the authenticated signer certificate and generation time.
///
/// # Errors
/// Returns [`TimestampError`] for malformed responses, request-binding
/// failures, ambiguous signer selection, signature or ESS failures, and
/// TSA certificates outside the required RFC 3161 profile.
pub fn verified_token(
    response: &[u8],
    expected_digest: &[u8],
    expected_algorithm: DigestAlgorithm,
    nonce: Option<&[u8]>,
) -> Result<VerifiedTimestampToken, TimestampError> {
    // TimeStampResp ::= SEQUENCE { status PKIStatusInfo,
    //                              timeStampToken TimeStampToken OPTIONAL }
    let response_tlv = BerTlv::<Sequence>::parse(response)
        .map_err(|_ignored| TimestampError::Malformed("not a SEQUENCE"))?;
    if response_tlv.size() != response.len() {
        return Err(TimestampError::Malformed(
            "trailing bytes after TimeStampResp",
        ));
    }
    let body = response_tlv.value();

    let status_info = BerTlvAny::parse(body)
        .map_err(|_ignored| TimestampError::Malformed("no PKIStatusInfo"))?
        .expect::<Sequence>()
        .map_err(|_ignored| TimestampError::Malformed("PKIStatusInfo is not a SEQUENCE"))?;
    let status = parse_status_info(status_info)?;

    // Whatever follows the status is the token, and it is wanted whole
    // -- tag and length included -- because it gets re-emitted as an
    // attribute value rather than taken apart.
    let after_status = body
        .get(status_info_size(body)?..)
        .ok_or(TimestampError::Malformed("truncated after status"))?;
    let token = if after_status.is_empty() {
        None
    } else {
        let token_tlv = BerTlvAny::parse(after_status)
            .map_err(|_ignored| TimestampError::Malformed("token does not parse"))?;
        if token_tlv.size() != after_status.len() {
            return Err(TimestampError::Malformed(
                "trailing bytes after timestamp token",
            ));
        }
        Some(
            after_status
                .get(..token_tlv.size())
                .ok_or(TimestampError::Malformed("token truncated"))?,
        )
    };
    if status != STATUS_GRANTED && status != STATUS_GRANTED_WITH_MODS {
        return Err(TimestampError::Rejected { status });
    }
    let token = token.ok_or(TimestampError::NoToken)?;
    let binding = check_binding(token, expected_digest, expected_algorithm, nonce)?;
    Ok(VerifiedTimestampToken {
        token: token.to_vec(),
        signer_certificate: binding.signer_certificate,
        embedded_certificates: binding.embedded_certificates,
        embedded_revocation: binding.embedded_revocation,
        generated_at: binding.generated_at,
    })
}

/// Verify a `TimeStampToken` found in a document, where the token
/// itself names the imprint algorithm.
///
/// A verifier reading a signature does not know which digest the
/// authority was asked for; the token's `TSTInfo.messageImprint` says.
/// `imprint_of` computes the digest of the timestamped data under that
/// algorithm, and the token is accepted when it matches. The signer
/// certificate, its ESS binding and its fitness for timestamping at
/// `genTime` are checked as for a fresh response; chaining the signer
/// to a trust anchor remains the caller's work.
///
/// # Errors
/// [`TimestampError::Malformed`] for a malformed token, an imprint
/// algorithm this crate does not digest under, or an imprint whose
/// length is not that algorithm's; [`TimestampError::ImprintMismatch`]
/// for an imprint over other data; the signer errors of
/// [`verified_token`] for a token whose signer does not authenticate.
pub fn verify_token(
    token: &[u8],
    imprint_of: impl FnOnce(DigestAlgorithm) -> Vec<u8>,
) -> Result<VerifiedTimestampToken, TimestampError> {
    let (signed_data, tst_info) = parse_token(token)?;
    let algorithm = DigestAlgorithm::from_oid(
        Oid::new(tst_info.imprint_algorithm_oid)
            .map_err(|_ignored| TimestampError::Malformed("imprint algorithm is not an OID"))?,
    )
    .ok_or(TimestampError::Malformed("imprint algorithm unsupported"))?;
    if tst_info.message_imprint.len() != algorithm.digest_len() {
        return Err(TimestampError::Malformed(
            "messageImprint length differs from its hash algorithm",
        ));
    }
    if tst_info.message_imprint != imprint_of(algorithm).as_slice() {
        return Err(TimestampError::ImprintMismatch);
    }
    let binding = authenticate_signer(&signed_data, &tst_info)?;
    Ok(VerifiedTimestampToken {
        token: token.to_vec(),
        signer_certificate: binding.signer_certificate,
        embedded_certificates: binding.embedded_certificates,
        embedded_revocation: binding.embedded_revocation,
        generated_at: binding.generated_at,
    })
}

/// Check the token answers this request and no other.
fn check_binding(
    token: &[u8],
    expected_digest: &[u8],
    expected_algorithm: DigestAlgorithm,
    nonce: Option<&[u8]>,
) -> Result<VerifiedBinding, TimestampError> {
    let (signed_data, tst_info) = parse_token(token)?;
    if tst_info.imprint_algorithm_oid != expected_algorithm.oid().as_bytes()
        || tst_info.message_imprint != expected_digest
    {
        return Err(TimestampError::ImprintMismatch);
    }
    if let Some(nonce) = nonce
        && tst_info.nonce != Some(positive_integer(nonce).as_slice())
    {
        return Err(TimestampError::NonceMismatch);
    }
    authenticate_signer(&signed_data, &tst_info)
}

/// The `TSTInfo.genTime` a token claims, read without verifying the
/// token: what it says, not what it proves. `None` when the token does
/// not parse as far as its `TSTInfo` (RFC 3161 sec.2.4.2).
#[must_use]
pub fn claimed_generation_time(token: &[u8]) -> Option<DateTime> {
    parse_token(token)
        .ok()
        .map(|(_signed_data, tst_info)| tst_info.gen_time)
}

/// Parse the token as an attached `SignedData` over a `TSTInfo` with
/// signed attributes, the shape RFC 3161 sec.2.4.2 requires.
fn parse_token(token: &[u8]) -> Result<(SignedData<'_>, TstInfo<'_>), TimestampError> {
    let signed_data = SignedData::parse(token)
        .map_err(|_ignored| TimestampError::Malformed("token is not CMS SignedData"))?;
    if signed_data.econtent_type() != crate::oids::TST_INFO {
        return Err(TimestampError::Malformed(
            "token eContentType is not TSTInfo",
        ));
    }
    if signed_data.signer().signed_attributes_der().is_none() {
        return Err(TimestampError::Malformed(
            "token signerInfo has no signed attributes",
        ));
    }
    let tst_info = parse_tst_info(
        signed_data
            .econtent()
            .ok_or(TimestampError::Malformed("token carries no TSTInfo"))?,
    )?;
    Ok((signed_data, tst_info))
}
