// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Post-signature document assembly, development-build level fallback,
//! and archival container finalization.

use crate::cades::SignerParameters;
use crate::document::DocumentPlan;
#[cfg(debug_assertions)]
use crate::material::MaterialError;
use crate::material::{ChainAnchor, ChainStart, NoncePolicy, now_date_time};
use crate::signed_name::BestSignatureTime;
use crate::timestamp::VerifiedTimestampToken;
use crate::validation::ValidationMaterial;
use refineid_cms::x509::OwnedCert;

use super::error::{MaterialPath, SignErrorKind};
use super::evidence::{
    CollectedTimestamps, archive_timestamp, collect_document_timestamps, first_answering_token,
    merge_material,
};
#[cfg(debug_assertions)]
use super::level::BaselineLevel;
use super::level::{BelowRequestedLevel, SigningBuild};
use super::request::{DocumentRequest, SignSlot, document_signer};

/// Finish one document from the signature its signer returned: the
/// one path after the private-key operation, whether a card in this
/// computer's reader or the paired phone's card signed.
///
/// The signature has already been verified against `cert`'s public
/// key over [`DocumentPlan::to_be_signed`]. The signer parameters are
/// rebuilt from `cert` exactly as the plan was built, so the finished
/// structure names the digest and algorithm the signature carries.
pub(crate) fn finish_document(
    request: &DocumentRequest,
    plan: DocumentPlan,
    cert: &OwnedCert,
    slot: SignSlot,
    signature_bytes: &[u8],
) -> Result<AssembledDocument, SignErrorKind> {
    let view = cert.view();
    let parameters = document_signer(&view, view.spki.algorithm(), slot, request.signing_time)?;
    assemble_document(request, plan, &parameters, signature_bytes, &cert.to_der())
}

/// Fetch the timestamps and evidence a document signature asked for,
/// then assemble it, as the request's [`SigningBuild`] says.
///
/// Everything here needs the network and the signature both, so it can
/// only run once the signer has answered; it runs with no card session
/// held.
fn assemble_document(
    request: &DocumentRequest,
    plan: DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature_bytes: &[u8],
    leaf_der: &[u8],
) -> Result<AssembledDocument, SignErrorKind> {
    match request.build {
        SigningBuild::Release => {
            assemble_at_requested_level(request, plan, parameters, signature_bytes, leaf_der)
        }
        #[cfg(debug_assertions)]
        SigningBuild::Development => {
            assemble_at_highest_level(request, &plan, parameters, signature_bytes, leaf_der)
        }
    }
}

/// A development build's assembly: the requested level, or else the
/// highest level below it that can be reached, with the reasons the
/// higher ones failed.
///
/// Only a failure to obtain the level's material lowers it: a
/// timestamp that cannot be had, or validation material that cannot be
/// collected (no anchor, no issuer, no revocation answer). A verified
/// answer that a certificate is revoked, a certificate that is
/// malformed, expired or wrongly issued, and every other failure are
/// never lowered past.
#[cfg(debug_assertions)]
fn assemble_at_highest_level(
    request: &DocumentRequest,
    plan: &DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature_bytes: &[u8],
    leaf_der: &[u8],
) -> Result<AssembledDocument, SignErrorKind> {
    let requested = request.requested_level();
    let mut level = requested;
    let mut reasons: Vec<String> = Vec::new();
    loop {
        let attempt = request.lowered_to(level);
        match assemble_at_requested_level(
            &attempt,
            plan.clone(),
            parameters,
            signature_bytes,
            leaf_der,
        ) {
            Ok(mut assembled) => {
                // An assembly succeeds only at the level it was asked for.
                let reached = attempt.requested_level();
                if reached < requested {
                    assembled.below_requested = Some(BelowRequestedLevel {
                        format: request.format,
                        requested,
                        reached,
                        reasons,
                    });
                }
                return Ok(assembled);
            }
            Err(error) => {
                let Some(next) = level_below_failure(level, &error) else {
                    return Err(error);
                };
                let reason = error.to_string();
                if reasons.last() != Some(&reason) {
                    reasons.push(reason);
                }
                level = next;
            }
        }
    }
}

/// The level a development build tries after `error` at `level`, or
/// `None` when `error` is not one a lower level answers.
///
/// The signer's own path fails the same way at LT as at LTA, so a
/// signer-path failure goes straight to `B-T`.
#[cfg(debug_assertions)]
pub(super) const fn level_below_failure(
    level: BaselineLevel,
    error: &SignErrorKind,
) -> Option<BaselineLevel> {
    match error {
        SignErrorKind::Material { path, error } if material_missing(error) => match path {
            MaterialPath::Signer if matches!(level, BaselineLevel::Lt | BaselineLevel::Lta) => {
                Some(BaselineLevel::T)
            }
            _ => level.lower(),
        },
        SignErrorKind::Timestamp(_) => level.lower(),
        _ => None,
    }
}

/// Whether `error` says the material could not be had, rather than
/// that a certificate on the path is unusable.
#[cfg(debug_assertions)]
const fn material_missing(error: &MaterialError) -> bool {
    matches!(
        error,
        MaterialError::NoChain
            | MaterialError::NoTrustAnchor
            | MaterialError::NoIssuer(_)
            | MaterialError::Revocation(_)
            | MaterialError::Rng(_)
    )
}

/// Assemble the document at exactly the level `request` asks for, or
/// fail: every path that cannot reach the level returns an error, so
/// an `Ok` is a document at that level.
fn assemble_at_requested_level(
    request: &DocumentRequest,
    plan: DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature_bytes: &[u8],
    leaf_der: &[u8],
) -> Result<AssembledDocument, SignErrorKind> {
    // The timestamp is over the signature, so it can only be
    // fetched now.
    let authorities = request.timestamp_authorities.as_slice();
    let CollectedTimestamps {
        tokens,
        material: mut timestamp_material,
        mut warnings,
    } = collect_document_timestamps(request, authorities, &plan, parameters, signature_bytes)?;
    let keep_material = request.requires_long_term_material();
    let material = if keep_material {
        // The tokens go in too, so the store answers for the
        // authorities that attested the time as well as for the
        // signer. The archive timestamp below cannot add new evidence
        // after this store is written without changing the bytes it
        // signs. It must therefore reuse a TSA path already frozen here;
        // selection checks that exact coverage and revalidates current
        // evidence before accepting the outer token. A later archive
        // revision is where refreshed evidence for that token belongs.
        let signer_anchors: Vec<&[u8]> = request.signer_anchors.iter().map(Vec::as_slice).collect();
        let reference_time = tokens
            .iter()
            .map(|token| token.generated_at())
            .min()
            .unwrap_or_else(now_date_time);
        let signer_material = crate::material::collect_chains(&[ChainStart {
            leaf_der,
            reference_time,
            anchor: ChainAnchor::Approved(&signer_anchors),
            nonce_policy: NoncePolicy::RequireEcho,
            include_leaf: false,
            include_anchor: true,
        }])
        .map_err(|error| SignErrorKind::Material {
            path: MaterialPath::Signer,
            error,
        })?;
        merge_material(&mut timestamp_material, signer_material);
        timestamp_material
    } else {
        ValidationMaterial::default()
    };
    let token_bytes: Vec<Vec<u8>> = tokens.iter().map(|token| token.token().to_vec()).collect();
    // The containers and CMS signatures archive through octets built
    // from the finished signature -- a second manifest for ASiC-E with
    // CAdES, the ArchiveTimeStamp input for XAdES, the
    // archive-time-stamp-v3 input for CAdES -- so they branch here
    // rather than after assembly.
    if request.archive
        && let Some(archive_input) =
            plan.archive_input(parameters, signature_bytes, &token_bytes, &material)
    {
        let timestamp_anchors: Vec<&[u8]> = request
            .timestamp_anchors
            .iter()
            .map(Vec::as_slice)
            .collect();
        let archived = archived_container(
            plan,
            parameters,
            signature_bytes,
            &token_bytes,
            &material,
            &archive_input,
            |digest| {
                first_answering_token(
                    authorities,
                    request.timestamp_credentials.as_ref(),
                    digest,
                    parameters.digest_algorithm,
                    &material,
                    &timestamp_anchors,
                    &mut warnings,
                )
            },
        )?;
        return Ok(AssembledDocument::new(archived, &tokens, true, warnings));
    }
    let document = plan
        .finish(parameters, signature_bytes, &token_bytes, &material)
        .map_err(SignErrorKind::Document)?;
    // The archive timestamp goes over the finished document,
    // validation store and all, so it can only be taken once
    // everything else is in place.
    let (bytes, archive_timestamp_obtained) = if request.archive {
        let timestamp_anchors: Vec<&[u8]> = request
            .timestamp_anchors
            .iter()
            .map(Vec::as_slice)
            .collect();
        (
            archive_timestamp(
                &document,
                authorities,
                request.timestamp_credentials.as_ref(),
                parameters.digest_algorithm,
                &material,
                &timestamp_anchors,
                &mut warnings,
            )?,
            true,
        )
    } else {
        (document, false)
    };
    Ok(AssembledDocument::new(
        bytes,
        &tokens,
        archive_timestamp_obtained,
        warnings,
    ))
}

/// A container or CMS signature at level LTA: `archive_input` from
/// [`DocumentPlan::archive_input`] of the same arguments, its digest
/// handed to `obtain`, and the token `obtain` returns written in.
///
/// `obtain` answers for the token being acceptable: in production
/// [`first_answering_token`], which also requires the token's path to
/// be inside `material`. When it fails, nothing is assembled.
pub(crate) fn archived_container(
    plan: DocumentPlan,
    parameters: &SignerParameters<'_>,
    signature_bytes: &[u8],
    token_bytes: &[Vec<u8>],
    material: &ValidationMaterial,
    archive_input: &[u8],
    obtain: impl FnOnce(&[u8]) -> Result<VerifiedTimestampToken, SignErrorKind>,
) -> Result<Vec<u8>, SignErrorKind> {
    let token = obtain(&parameters.digest_algorithm.digest(archive_input))?;
    plan.finish_archived(
        parameters,
        signature_bytes,
        token_bytes,
        material,
        archive_input,
        token.token(),
    )
    .map_err(SignErrorKind::Document)
}

/// A finished document and what its timestamps established.
pub(crate) struct AssembledDocument {
    /// The document.
    pub(crate) bytes: Vec<u8>,
    /// Timestamp tokens obtained, the archive timestamp included.
    pub(crate) timestamps: usize,
    /// The earliest validated signature timestamp's `genTime`.
    pub(crate) best_signature_time: Option<BestSignatureTime>,
    /// Set when a development build saved the document below the
    /// requested level.
    pub(crate) below_requested: Option<BelowRequestedLevel>,
    /// Non-fatal timestamp authority refusals when another authority
    /// succeeded.
    pub(crate) timestamp_warnings: Vec<String>,
}

impl AssembledDocument {
    /// `bytes`, timestamped by `signature_timestamps` and, when
    /// `archive_timestamp_obtained`, an archive timestamp.
    fn new(
        bytes: Vec<u8>,
        signature_timestamps: &[VerifiedTimestampToken],
        archive_timestamp_obtained: bool,
        timestamp_warnings: Vec<String>,
    ) -> Self {
        Self {
            bytes,
            timestamps: reported_timestamp_tokens(
                signature_timestamps.len(),
                archive_timestamp_obtained,
            ),
            best_signature_time: BestSignatureTime::of_signature_timestamps(signature_timestamps),
            below_requested: None,
            timestamp_warnings,
        }
    }
}

pub(super) fn reported_timestamp_tokens(
    signature_timestamps: usize,
    archive_timestamp_obtained: bool,
) -> usize {
    signature_timestamps.saturating_add(usize::from(archive_timestamp_obtained))
}
