// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Public entry points for collecting validation material and checking
//! certificate path reachability.

use super::path::{approved_anchors, verify_chain_with, walk};
use super::provider::{
    Collection, EvidenceProvider, HttpEvidenceProvider, OfflineEvidence, push_candidate,
};
use super::types::{ChainAnchor, ChainStart, MaterialError, now_date_time};
use crate::validation::ValidationMaterial;
use refineid_cms::x509::{DateTime, OwnedCert};

fn seed_leaf(collection: &mut Collection, der: &[u8]) -> Result<OwnedCert, MaterialError> {
    let leaf = OwnedCert::from_der(der)
        .map_err(|e| MaterialError::Certificate(format!("path certificate parse: {e}")))?;
    push_candidate(collection, &leaf);
    Ok(leaf)
}

fn seed_candidates(collection: &mut Collection, ders: &[&[u8]]) {
    for candidate in ders.iter().filter_map(|der| OwnedCert::from_der(der).ok()) {
        push_candidate(collection, &candidate);
    }
}

/// Collect authenticated LT material for every supplied chain.
///
/// Every non-anchor certificate must have a cryptographically verified,
/// current OCSP response or CRL. Every child-to-issuer signature is
/// verified, and a path ends only at a byte-identical anchor of that
/// specific [`ChainStart`]. Partial material is never returned. A
/// revoked answer does not end the walk: every certificate on every
/// path is still asked about, and the gravest revocation found is the
/// result.
///
/// # Errors
/// [`MaterialError`] when any path, issuer, trust anchor, or revocation
/// answer cannot be authenticated. Failing is deliberate: a caller who
/// asked for LT must not silently receive T.
pub fn collect_chains(starts: &[ChainStart<'_>]) -> Result<ValidationMaterial, MaterialError> {
    collect_chains_with(starts, now_date_time(), &HttpEvidenceProvider)
}

/// Collect authenticated LT material while making already-embedded
/// certificates available to path construction.
///
/// RFC 3161 tokens commonly carry their issuer chain beside the signer.
/// Those certificates are candidates, not anchors: every one still has
/// to issue the child cryptographically and the walk still has to end at
/// an exact policy-approved anchor from [`ChainStart`]. Retaining them
/// avoids a needless AIA dependency when the signed token already
/// supplied the required intermediate.
///
/// # Errors
/// The same authenticated-path and revocation failures as
/// [`collect_chains`].
pub fn collect_chains_with_candidates(
    starts: &[ChainStart<'_>],
    candidate_ders: &[&[u8]],
) -> Result<ValidationMaterial, MaterialError> {
    collect_chains_seeded_with(
        starts,
        candidate_ders,
        now_date_time(),
        &HttpEvidenceProvider,
    )
}

/// Verify one certificate path to an exact anchor of `anchor`.
///
/// This is the trust decision used for a level-T timestamp: certificate
/// signatures, issuer roles, validity at the authenticated token time,
/// cycles, and the terminal identity are all checked. It does
/// not require a revocation responder to be online and does not claim LT
/// evidence. Call [`collect_chains_with_candidates`] when the verified
/// path and current status objects must also be embedded.
///
/// The returned path contains the leaf first and the anchor last.
/// Supplied candidates may satisfy issuer links but never become
/// implicit anchors.
///
/// # Errors
/// [`MaterialError`] when the path is malformed, invalid, cyclic, too
/// deep, or cannot reach an anchor of `anchor`.
pub fn verify_chain_to_anchor(
    leaf_der: &[u8],
    reference_time: DateTime,
    anchor: ChainAnchor<'_>,
    candidate_ders: &[&[u8]],
) -> Result<Vec<Vec<u8>>, MaterialError> {
    let mut collection = Collection::default();
    let anchors = approved_anchors(anchor.anchor_ders())?;
    let leaf = seed_leaf(&mut collection, leaf_der)?;
    seed_candidates(&mut collection, candidate_ders);
    let path = verify_chain_with(
        &leaf,
        reference_time,
        &anchors,
        &HttpEvidenceProvider,
        &mut collection,
    )?;
    Ok(path.into_iter().map(OwnedCert::into_der).collect())
}

/// Whether `leaf_der` can still reach an exact anchor of `anchors`,
/// judged from the certificates at hand and without the network.
///
/// The check a signing makes before the PIN is asked for: a path whose
/// next link is neither among `anchors` nor reachable through a CA
/// Issuers address can never be completed, so the long-term material
/// the signature needs cannot be collected after the signature exists.
/// A link that would be fetched from a CA Issuers address is not
/// fetched here; it is left to the collection after signing, which
/// judges it.
///
/// # Errors
/// [`MaterialError`] when the path, judged offline, can never reach
/// an anchor of `anchors`: [`MaterialError::NoTrustAnchor`] without
/// one, [`MaterialError::NoIssuer`] at a certificate that names no CA
/// Issuers address and has no issuer among `anchors`, or a malformed,
/// expired or invalid link on the way.
pub fn check_path_reachable(
    leaf_der: &[u8],
    reference_time: DateTime,
    anchors: &[&[u8]],
) -> Result<(), MaterialError> {
    let leaf = OwnedCert::from_der(leaf_der)
        .map_err(|e| MaterialError::Certificate(format!("path certificate parse: {e}")))?;
    check_certificate_path(&leaf, reference_time, anchors)
}

pub(crate) fn check_certificate_path(
    leaf: &OwnedCert,
    reference_time: DateTime,
    anchors: &[&[u8]],
) -> Result<(), MaterialError> {
    let provider = OfflineEvidence::default();
    let mut collection = Collection::default();
    let anchors = approved_anchors(anchors)?;
    push_candidate(&mut collection, leaf);
    match verify_chain_with(leaf, reference_time, &anchors, &provider, &mut collection) {
        Ok(_path) => Ok(()),
        // The walk stops at the first link it would fetch: what that
        // link holds is the collection's to judge after signing.
        Err(MaterialError::NoIssuer(_)) if provider.deferred.get() => Ok(()),
        Err(error) => Err(error),
    }
}

pub(super) fn collect_chains_with<P: EvidenceProvider>(
    starts: &[ChainStart<'_>],
    evidence_time: DateTime,
    provider: &P,
) -> Result<ValidationMaterial, MaterialError> {
    collect_chains_seeded_with(starts, &[], evidence_time, provider)
}

pub(super) fn collect_chains_seeded_with<P: EvidenceProvider>(
    starts: &[ChainStart<'_>],
    candidate_ders: &[&[u8]],
    evidence_time: DateTime,
    provider: &P,
) -> Result<ValidationMaterial, MaterialError> {
    if starts.is_empty() {
        return Err(MaterialError::NoChain);
    }
    let mut collection = Collection::default();
    for start in starts {
        push_candidate(&mut collection, &start.leaf);
    }
    seed_candidates(&mut collection, candidate_ders);
    let mut revoked = None;
    for start in starts {
        walk(
            start,
            evidence_time,
            provider,
            &mut collection,
            &mut revoked,
        )?;
    }
    revoked.map_or(Ok(collection.material), Err)
}
