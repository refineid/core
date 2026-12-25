// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signature and archive timestamp collection, validation evidence, and
//! path-coverage gating.

use crate::cades::{DigestAlgorithm, SignerParameters};
use crate::document::{DocumentError, DocumentPlan};
use crate::material::{ChainAnchor, ChainStart, NoncePolicy};
use crate::timestamp::VerifiedTimestampToken;
use crate::validation::ValidationMaterial;
use refineid_cms::x509::OwnedCert;

use super::error::{
    ARCHIVE_TIMESTAMP_WITHOUT_EVIDENCE, ArchiveTimestampRefusal, MaterialPath,
    NO_ARCHIVE_TIMESTAMP, NO_SIGNATURE_TIMESTAMP, SIGNATURE_TIMESTAMP_WITHOUT_EVIDENCE,
    SignErrorKind, TimestampEvidenceError,
};
use super::request::DocumentRequest;
use super::tsa::{
    TimestampCredentials, fetch_timestamp, request_token, retry_transient_authority_failures,
};

pub(super) struct CollectedTimestamps {
    pub(super) tokens: Vec<VerifiedTimestampToken>,
    pub(super) material: ValidationMaterial,
    pub(super) warnings: Vec<String>,
}

/// The one authority a request names, when it names exactly one.
///
/// Its failures are the signing's own: no alternative is left to try.
fn sole_authority(authorities: &[String]) -> Option<&str> {
    match authorities {
        [only] => Some(only.as_str()),
        _ => None,
    }
}

/// Obtain and verify every signature timestamp that remains usable.
///
/// Authorities are alternatives: a refused answer is reported and
/// skipped, while loss of every requested answer is fatal. The
/// authority itself is trusted as configured -- whoever names one
/// answers for it. LT/LTA additionally collects chain and current
/// revocation evidence for each retained token, anchored on the
/// certificates the token itself carries.
pub(super) fn collect_document_timestamps(
    request: &DocumentRequest,
    authorities: &[String],
    plan: &DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature_bytes: &[u8],
) -> Result<CollectedTimestamps, SignErrorKind> {
    let keep_material = request.requires_long_term_material();
    let credentials = request.timestamp_credentials.as_ref();
    let mut tokens = Vec::with_capacity(authorities.len());
    let mut material = ValidationMaterial::default();
    let mut refusals = Vec::new();
    for url in authorities {
        let token = match fetch_timestamp(
            url,
            credentials,
            retry_transient_authority_failures(authorities.len()),
            plan,
            parameters,
            signature_bytes,
            parameters.digest_algorithm,
        ) {
            Ok(token) => token,
            Err(why) => {
                refusals.push(format!("{url}: {why}"));
                continue;
            }
        };
        if keep_material {
            let timestamp_anchors: Vec<&[u8]> = request
                .timestamp_anchors
                .iter()
                .map(Vec::as_slice)
                .collect();
            match timestamp_validation_material(&token, &timestamp_anchors) {
                Ok(evidence) => merge_material(&mut material, evidence),
                Err(TimestampEvidenceError::Material(error))
                    if sole_authority(authorities).is_some() =>
                {
                    return Err(SignErrorKind::Material {
                        path: MaterialPath::SignatureTimestamp {
                            authority: url.clone(),
                        },
                        error,
                    });
                }
                Err(why) => {
                    refusals.push(format!(
                        "{url}: {SIGNATURE_TIMESTAMP_WITHOUT_EVIDENCE}: {why}"
                    ));
                    continue;
                }
            }
        }
        tokens.push(token);
    }
    if (!authorities.is_empty() || keep_material) && tokens.is_empty() {
        let detail = if refusals.is_empty() {
            "no timestamp authority was configured".to_owned()
        } else {
            refusals.join("; ")
        };
        return Err(SignErrorKind::Timestamp(format!(
            "{NO_SIGNATURE_TIMESTAMP} -- {detail}"
        )));
    }
    Ok(CollectedTimestamps {
        tokens,
        material,
        warnings: refusals,
    })
}

/// Wrap `pdf` in a `PAdES` document timestamp.
///
/// A further revision whose `/Contents` is an RFC 3161 token over the
/// whole file, this dictionary included. It attests that the signature
/// and the evidence beside it existed intact at a time a third party
/// vouches for -- which is what makes the evidence archivable rather
/// than merely present.
pub(super) fn archive_timestamp(
    pdf: &[u8],
    urls: &[String],
    credentials: Option<&TimestampCredentials>,
    algorithm: DigestAlgorithm,
    covered_material: &ValidationMaterial,
    timestamp_anchors: &[&[u8]],
    warnings: &mut Vec<String>,
) -> Result<Vec<u8>, SignErrorKind> {
    /// Room for the token. Generous: a token with the authority's
    /// certificate chain in it runs to a few kilobytes.
    const CAPACITY: usize = 16_384;
    let placeholder = crate::pades::prepare_document_timestamp(pdf, CAPACITY)
        .map_err(|e| SignErrorKind::Document(DocumentError::Pdf(e)))?;
    let token = first_answering_token(
        urls,
        credentials,
        &placeholder.digest(algorithm),
        algorithm,
        covered_material,
        timestamp_anchors,
        warnings,
    )?;
    placeholder
        .finish(token.token())
        .map_err(|e| SignErrorKind::Document(DocumentError::Pdf(e)))
}

/// A token from the first authority that answers.
///
/// An archive timestamp is one token, not a set: the PDF revision has a
/// single `/Contents` and the `ASiC` archive manifest names a single
/// file. The authorities are tried in the order given, so put the one
/// most trusted first; a refusal moves to the next rather than ending
/// the signing, and only silence from all of them is fatal.
pub(super) fn first_answering_token(
    urls: &[String],
    credentials: Option<&TimestampCredentials>,
    digest: &[u8],
    algorithm: DigestAlgorithm,
    covered_material: &ValidationMaterial,
    timestamp_anchors: &[&[u8]],
    warnings: &mut Vec<String>,
) -> Result<VerifiedTimestampToken, SignErrorKind> {
    let mut refusals = Vec::new();
    for url in urls {
        match request_token(
            url,
            credentials,
            retry_transient_authority_failures(urls.len()),
            digest,
            algorithm,
        ) {
            Ok(token) => {
                match authenticate_archive_timestamp(&token, covered_material, timestamp_anchors) {
                    Ok(()) => {}
                    Err(ArchiveTimestampRefusal::Evidence(TimestampEvidenceError::Material(
                        error,
                    ))) if sole_authority(urls).is_some() => {
                        return Err(SignErrorKind::Material {
                            path: MaterialPath::ArchiveTimestamp {
                                authority: url.clone(),
                            },
                            error,
                        });
                    }
                    Err(why) => {
                        refusals.push(format!(
                            "{url} {ARCHIVE_TIMESTAMP_WITHOUT_EVIDENCE} ({why}), trying the next"
                        ));
                        continue;
                    }
                }
                warnings.extend(refusals);
                return Ok(token);
            }
            Err(why) => refusals.push(format!("{url} declined ({why}), trying the next")),
        }
    }
    Err(SignErrorKind::Timestamp(if urls.is_empty() {
        "an archive timestamp needs an authority".to_owned()
    } else {
        format!("{NO_ARCHIVE_TIMESTAMP} -- {}", refusals.join("; "))
    }))
}

/// Prove the outer timestamp has complete current validation evidence
/// before selecting it.
///
/// The returned evidence is deliberately only an acceptance gate. It
/// cannot be embedded in the revision the token signs without changing
/// those signed bytes; a later archive revision is where evidence for
/// the preceding outer timestamp belongs.
fn authenticate_archive_timestamp(
    token: &VerifiedTimestampToken,
    covered_material: &ValidationMaterial,
    timestamp_anchors: &[&[u8]],
) -> Result<(), ArchiveTimestampRefusal> {
    authenticate_archive_timestamp_with(
        token,
        covered_material,
        timestamp_anchors,
        timestamp_validation_material,
    )
}

pub(super) fn authenticate_archive_timestamp_with<F>(
    token: &VerifiedTimestampToken,
    covered_material: &ValidationMaterial,
    timestamp_anchors: &[&[u8]],
    collect_evidence: F,
) -> Result<(), ArchiveTimestampRefusal>
where
    F: FnOnce(
        &VerifiedTimestampToken,
        &[&[u8]],
    ) -> Result<ValidationMaterial, TimestampEvidenceError>,
{
    let path = embedded_timestamp_path(token, timestamp_anchors)
        .map_err(ArchiveTimestampRefusal::Evidence)?;
    require_archive_path_covered(&path, covered_material)?;
    let _verified_current_evidence =
        collect_evidence(token, timestamp_anchors).map_err(ArchiveTimestampRefusal::Evidence)?;
    Ok(())
}

/// Require every certificate verified for the outer token to be
/// inside the LT store that token is about to cover.
///
/// Exact DER comparison includes the TSA leaf, intermediates, and the
/// chain's anchor. A signer rotation after the inner signature
/// timestamps were collected therefore moves to the next authority
/// instead of producing an archive whose path is outside its signed
/// validation store.
pub(super) fn require_archive_path_covered(
    path: &[Vec<u8>],
    covered_material: &ValidationMaterial,
) -> Result<(), ArchiveTimestampRefusal> {
    if path.is_empty() {
        return Err(ArchiveTimestampRefusal::EmptyPath);
    }
    if path
        .iter()
        .all(|certificate| covered_material.certificates.contains(certificate))
    {
        return Ok(());
    }
    Err(ArchiveTimestampRefusal::PathNotCovered)
}

/// The token's certificate path, verified from its signer certificate
/// through the token's embedded certificates to an approved timestamp
/// anchor ([`ChainAnchor::Approved`]).
pub(super) fn embedded_timestamp_path(
    token: &VerifiedTimestampToken,
    timestamp_anchors: &[&[u8]],
) -> Result<Vec<Vec<u8>>, TimestampEvidenceError> {
    let ders = embedded_certificate_ders(token);
    let embedded: Vec<_> = ders.iter().map(Vec::as_slice).collect();
    if embedded.is_empty() {
        return Err(TimestampEvidenceError::NoEmbeddedCertificate);
    }
    crate::material::verify_chain_to_anchor(
        &token.signer_certificate().to_der(),
        token.generated_at(),
        ChainAnchor::Approved(timestamp_anchors),
        &embedded,
    )
    .map_err(TimestampEvidenceError::EmbeddedPath)
}

/// The certificates the token embeds, as DER.
fn embedded_certificate_ders(token: &VerifiedTimestampToken) -> Vec<Vec<u8>> {
    token
        .embedded_certificates()
        .iter()
        .map(OwnedCert::to_der)
        .collect()
}

/// Collect chain and current revocation evidence for one token,
/// anchored on the caller's policy-approved timestamp anchors.
///
/// LT and LTA retain the result for their validation store; level T
/// has no store and skips this entirely.
pub(super) fn timestamp_validation_material(
    token: &VerifiedTimestampToken,
    timestamp_anchors: &[&[u8]],
) -> Result<ValidationMaterial, TimestampEvidenceError> {
    let ders = embedded_certificate_ders(token);
    let embedded: Vec<_> = ders.iter().map(Vec::as_slice).collect();
    if embedded.is_empty() {
        return Err(TimestampEvidenceError::NoEmbeddedCertificate);
    }
    crate::material::collect_chains_with_candidates(
        &[ChainStart {
            leaf_der: &token.signer_certificate().to_der(),
            reference_time: token.generated_at(),
            anchor: ChainAnchor::Approved(timestamp_anchors),
            nonce_policy: NoncePolicy::AllowMissingEcho,
            include_leaf: true,
            include_anchor: true,
        }],
        &embedded,
    )
    .map_err(TimestampEvidenceError::Material)
}

/// Merge independently authenticated evidence without storing the same
/// DER object more than once.
pub(super) fn merge_material(into: &mut ValidationMaterial, from: ValidationMaterial) {
    merge_unique(&mut into.certificates, from.certificates);
    merge_unique(&mut into.ocsp_responses, from.ocsp_responses);
    merge_unique(&mut into.crls, from.crls);
}

fn merge_unique(into: &mut Vec<Vec<u8>>, from: Vec<Vec<u8>>) {
    for item in from {
        if !into.contains(&item) {
            into.push(item);
        }
    }
}
