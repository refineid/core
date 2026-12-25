// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Revocation status collection and verification over OCSP and CRLs.

use super::provider::{StatusEvidence, bounded_certificate_addresses};
use super::types::{
    MAX_CRL_BYTES, MAX_FETCH_BYTES, MAX_OCSP_AGE_WITHOUT_NEXT_UPDATE, MaterialError, NoncePolicy,
};
use crate::crl::{OwnedCrl, VerifiedCrl};
use crate::http;
use crate::ocsp;
use crate::revocation::{self, RevocationStatus};
// How far a responder's clock may run ahead of ours before its answer
// is treated as wrong rather than merely skewed. `now` is read once
// before the walk, so every response is compared against a reading
// that predates its own round trip.
use crate::verification::trust::MAX_CLOCK_SKEW;
use crate::x509_ext::CertificateExt;
use refineid_cms::x509::{Certificate, DateTime, OwnedCert};

/// Obtain an authenticated, current status answer for `subject`.
///
/// Every bounded OCSP service and CRL distribution point is checked so
/// an authenticated revoked verdict from any source outweighs an earlier
/// good answer. Among good answers, OCSP is preferred over CRL for
/// embedding. Absence of all usable evidence is an error rather than
/// partial LT material.
pub(super) fn collect_status(
    nonce_policy: NoncePolicy,
    subject: &Certificate<'_>,
    issuer: &Certificate<'_>,
    evidence_time: DateTime,
) -> Result<StatusEvidence, MaterialError> {
    if subject.extensions_der().as_deref().is_none() {
        return Err(MaterialError::Revocation(
            "certificate has no revocation extensions".to_owned(),
        ));
    }
    let mut failures = Vec::new();
    let (ocsp_response, random_failure) =
        collect_ocsp_status(nonce_policy, subject, issuer, evidence_time, &mut failures)?;
    let crl_response = collect_crl_status(subject, issuer, evidence_time, &mut failures)?;
    if let Some(response) = ocsp_response {
        return Ok(StatusEvidence::Ocsp(response));
    }
    if let Some(list) = crl_response {
        return Ok(StatusEvidence::Crl(list));
    }
    if let Some(why) = random_failure {
        return Err(MaterialError::Rng(why));
    }
    if failures.is_empty() {
        return Err(MaterialError::Revocation(
            "certificate advertises neither OCSP nor a CRL distribution point".to_owned(),
        ));
    }
    Err(MaterialError::Revocation(failures.join("; ")))
}

/// Try all advertised OCSP services, retaining the first usable good
/// answer while continuing to check remaining responders for revocation.
fn collect_ocsp_status(
    nonce_policy: NoncePolicy,
    subject: &Certificate<'_>,
    issuer: &Certificate<'_>,
    reference_time: DateTime,
    failures: &mut Vec<String>,
) -> Result<(Option<Vec<u8>>, Option<String>), MaterialError> {
    let key_hash = ocsp::IssuerKeyHash::from_subject_public_key(&issuer.spki);
    let name_hash = ocsp::IssuerNameHash::from_name(subject.issuer);
    let mut first_good = None;

    for url in bounded_certificate_addresses(subject.ocsp_urls()) {
        let nonce = match ocsp::OcspNonce::random() {
            Ok(nonce) => nonce,
            Err(why) => {
                return Ok((first_good, Some(why.to_string())));
            }
        };
        let request =
            ocsp::build_request_with_nonce(name_hash, key_hash, &subject.serial(), &nonce);
        let response = match http::post(
            &url,
            "application/ocsp-request",
            request.as_der(),
            MAX_FETCH_BYTES,
        ) {
            Ok(response) => response,
            Err(why) => {
                failures.push(format!("{url}: {why}"));
                continue;
            }
        };
        match check_response(
            nonce_policy,
            &response,
            subject,
            issuer,
            &nonce,
            reference_time,
        ) {
            Ok(()) => {
                if first_good.is_none() {
                    first_good = Some(response);
                }
            }
            Err(revoked @ MaterialError::Revoked { .. }) => return Err(revoked),
            Err(why) => failures.push(format!("{url}: {why}")),
        }
    }
    Ok((first_good, None))
}

/// Try all advertised full CRLs, retaining the first usable good answer
/// while continuing to check remaining distribution points for revocation.
fn collect_crl_status(
    subject: &Certificate<'_>,
    issuer: &Certificate<'_>,
    reference_time: DateTime,
    failures: &mut Vec<String>,
) -> Result<Option<Vec<u8>>, MaterialError> {
    let mut first_good = None;
    for url in bounded_certificate_addresses(subject.crl_distribution_urls()) {
        let der = match http::get(&url, MAX_CRL_BYTES) {
            Ok(der) => der,
            Err(why) => {
                failures.push(format!("{url}: {why}"));
                continue;
            }
        };
        match check_crl(&der, subject, issuer, reference_time) {
            Ok(()) => {
                if first_good.is_none() {
                    first_good = Some(der);
                }
            }
            Err(MaterialError::Revoked {
                revoked_at,
                reason,
                detail,
            }) => {
                return Err(MaterialError::Revoked {
                    revoked_at,
                    reason,
                    detail: format!("{url}: {detail}"),
                });
            }
            Err(why) => failures.push(format!("{url}: {why}")),
        }
    }
    Ok(first_good)
}

/// Check one full CRL about `subject`: it parses, is current at
/// `reference_time`, is signed by `issuer`, and says good.
///
/// # Errors
/// [`MaterialError::Revoked`] when the list revokes `subject`;
/// [`MaterialError::Revocation`] when it is no usable answer.
pub(crate) fn check_crl(
    der: &[u8],
    subject: &Certificate<'_>,
    issuer: &Certificate<'_>,
    reference_time: DateTime,
) -> Result<(), MaterialError> {
    let list = OwnedCrl::from_der(der)
        .map_err(|why| MaterialError::Revocation(format!("parse: {why}")))?;
    let view = list.view();
    check_crl_times(view.this_update, view.next_update, reference_time)
        .map_err(|why| MaterialError::Revocation(why.to_owned()))?;
    let verified = VerifiedCrl::verify(&view, *issuer)
        .map_err(|why| MaterialError::Revocation(why.to_string()))?;
    match revocation::check_against_crl(*subject, &verified, reference_time) {
        RevocationStatus::Good => Ok(()),
        RevocationStatus::Revoked { at, reason } => Err(MaterialError::Revoked {
            revoked_at: at,
            reason,
            detail: format!("revoked {at} ({reason:?})"),
        }),
        other => Err(MaterialError::Revocation(format!(
            "list unusable ({other:?})"
        ))),
    }
}

/// Require a bounded, current validity interval on a CRL.
pub(super) fn check_crl_times(
    this_update: DateTime,
    next_update: Option<DateTime>,
    reference_time: DateTime,
) -> Result<(), &'static str> {
    let future_limit = reference_time
        .unix_duration()
        .saturating_add(MAX_CLOCK_SKEW);
    if this_update.unix_duration() > future_limit {
        return Err("CRL thisUpdate is in the future");
    }
    let Some(next_update) = next_update else {
        return Err("CRL has no nextUpdate");
    };
    if next_update <= this_update {
        return Err("CRL nextUpdate is not after thisUpdate");
    }
    if reference_time.unix_duration() > next_update.unix_duration().saturating_add(MAX_CLOCK_SKEW) {
        return Err("CRL is past nextUpdate");
    }
    Ok(())
}

/// Refuse an OCSP response that does not stand up.
///
/// Four checks, each covering something a stale cache or an attacker on
/// a plain-HTTP path could otherwise slip past: the responder signed it
/// and the signature verifies against the issuer or a responder the
/// issuer delegated to; the nonce comes back unchanged, which is what
/// ties this answer to this request; the entry is about this
/// certificate; and the status is good rather than revoked or unknown.
///
/// The exact status entry is read through `VerifiedOcspResponse`, so a
/// status can only be read after signer identity, authorization, and
/// signature verification; the type system says so rather than a
/// comment.
pub(crate) fn check_response(
    nonce_policy: NoncePolicy,
    der: &[u8],
    subject: &Certificate<'_>,
    issuer: &Certificate<'_>,
    nonce: &ocsp::OcspNonce,
    now: DateTime,
) -> Result<(), MaterialError> {
    let owned = ocsp::OwnedOcspResponse::from_der(der)
        .map_err(|e| MaterialError::Revocation(format!("parse: {e}")))?;
    let response = owned.view();
    if response.status != ocsp::OcspResponseStatus::Successful {
        return Err(MaterialError::Revocation(format!(
            "responder returned {:?}",
            response.status
        )));
    }
    let basic = response
        .basic
        .ok_or_else(|| MaterialError::Revocation("no basic response".to_owned()))?;

    // Signed by the issuer, or by a responder the issuer delegated to
    // (RFC 6960 sec.4.2.2.2); `ResponderID` selects which one.
    let embedded: Vec<OwnedCert> = basic
        .embedded_cert_ders
        .iter()
        .filter_map(|der| OwnedCert::from_der(der).ok())
        .collect();
    let mut refusal = None;
    let verified = core::iter::once(*issuer)
        .chain(embedded.iter().map(OwnedCert::view))
        .find_map(
            |signer| match ocsp::VerifiedOcspResponse::verify(&basic, signer, *issuer) {
                Ok(verified) => Some(verified),
                Err(ocsp::OcspVerifyError::ResponderIdMismatch) => None,
                Err(why) => {
                    refusal = Some(why);
                    None
                }
            },
        )
        .ok_or_else(|| {
            MaterialError::Revocation(refusal.map_or_else(
                || "no certificate matches the response's ResponderID".to_owned(),
                |why| format!("responder not authorized: {why}"),
            ))
        })?;

    // The nonce is what makes this answer this request's, rather than
    // one recorded earlier and replayed.
    match basic
        .nonce
        .as_ref()
        .map(crate::ocsp::ResponseNonce::as_bytes)
    {
        Some(echoed) if echoed == nonce.as_bytes() => {}
        Some(_) => {
            return Err(MaterialError::Revocation(
                "nonce came back changed".to_owned(),
            ));
        }
        // A responder that echoes nothing has not tied its answer to
        // this request. For the signer's own certificate that is
        // refused: an old "good", replayed, is exactly what a long-term
        // signature must not carry.
        //
        // For a timestamp authority's certificate the calculus runs the
        // other way. Many public responders serve pre-produced answers
        // without a nonce, so refusing them embeds no revocation at all,
        // and a validator detecting the long-term profile wants one per
        // timestamp certificate. The answer is still signed by the
        // responder, still about this serial, still inside its own
        // window; what it lacks is proof of freshness, and the archive
        // timestamp over the whole document is what supplies that.
        None if nonce_policy == NoncePolicy::RequireEcho => {
            return Err(MaterialError::Revocation(
                "responder echoed no nonce, so the answer cannot be tied to this request"
                    .to_owned(),
            ));
        }
        None => {}
    }

    let Some(answer) = verified.response_for(*subject) else {
        return Err(MaterialError::Revocation(
            "response carries no SingleResponse for this request's CertID".to_owned(),
        ));
    };
    check_ocsp_times(
        basic.produced_at,
        answer.this_update,
        answer.next_update,
        now,
    )?;

    // Read the exact CertID match checked above. A serial-only lookup
    // could select an entry for another issuer if a malformed signed
    // response carried the same serial more than once.
    match answer.status {
        ocsp::CertStatus::Good => Ok(()),
        ocsp::CertStatus::Revoked { revoked_at, reason } => Err(MaterialError::Revoked {
            revoked_at,
            reason,
            detail: format!("revoked at {revoked_at}"),
        }),
        ocsp::CertStatus::Unknown => Err(MaterialError::Revocation(
            "responder does not know this certificate".to_owned(),
        )),
    }
}

/// Enforce the freshness window on one matching OCSP answer.
pub(super) fn check_ocsp_times(
    produced_at: DateTime,
    this_update: DateTime,
    next_update: Option<DateTime>,
    now: DateTime,
) -> Result<(), MaterialError> {
    // The request is sent after `now` is sampled, so a small future
    // allowance covers the round trip and independently skewed clocks.
    if produced_at.unix_duration() > now.unix_duration().saturating_add(MAX_CLOCK_SKEW) {
        return Err(MaterialError::Revocation(format!(
            "response producedAt {produced_at} is further ahead than clock skew explains"
        )));
    }
    // Same allowance as producedAt above, and for the same reason with
    // one addition: `now` is read once before the walk, and the walk
    // grew. With one authority it is a few seconds of round trip; with
    // five it is five timestamp requests, then a chain fetch and a
    // responder call for each, and a responder that mints its answer on
    // demand -- APED does -- stamps it well after our reading. Zero
    // tolerance here rejected exactly those answers, so the material
    // that reaches the document depended on how many authorities were
    // asked. Measured: one authority embedded five OCSP answers and
    // graded BASELINE-LTA; five authorities embedded the same five and
    // graded BASELINE-T, because two were thrown away for being dated
    // after a clock reading taken minutes earlier.
    if this_update.unix_duration() > now.unix_duration().saturating_add(MAX_CLOCK_SKEW) {
        return Err(MaterialError::Revocation(
            "response thisUpdate is further ahead than clock skew explains".to_owned(),
        ));
    }
    if this_update.unix_duration() > produced_at.unix_duration().saturating_add(MAX_CLOCK_SKEW) {
        return Err(MaterialError::Revocation(
            "response thisUpdate is later than producedAt".to_owned(),
        ));
    }
    if let Some(next_update) = next_update {
        if next_update <= this_update {
            return Err(MaterialError::Revocation(
                "response nextUpdate is not after thisUpdate".to_owned(),
            ));
        }
        if now.unix_duration() > next_update.unix_duration().saturating_add(MAX_CLOCK_SKEW) {
            return Err(MaterialError::Revocation(
                "response is past its nextUpdate".to_owned(),
            ));
        }
    } else if now.unix_duration()
        > this_update
            .unix_duration()
            .saturating_add(MAX_OCSP_AGE_WITHOUT_NEXT_UPDATE)
            .saturating_add(MAX_CLOCK_SKEW)
    {
        return Err(MaterialError::Revocation(
            "response without nextUpdate is too old".to_owned(),
        ));
    }
    Ok(())
}
