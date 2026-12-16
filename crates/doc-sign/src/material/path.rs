// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Certificate path construction, backtracking search, and link
//! validation.

use super::extensions::{PathExtensionProfile, validate_path_extensions};
use super::provider::{
    Collection, EvidenceProvider, bounded_certificate_addresses, push_candidate, push_certificate,
    push_status,
};
use super::types::{ChainStart, MAX_DEPTH, MaterialError};
use crate::verification::trust::graver;
use crate::x509_ext::CertificateExt;
use refineid_cms::x509::{Certificate, DateTime, OwnedCert};

/// Hard cap on backtracking nodes explored while building one anchored chain.
const MAX_PATH_EXPLORATION_STEPS: usize = 64;

/// Per-path cycle and depth guard.
#[derive(Debug, Default)]
pub(super) struct WalkGuard {
    visited: Vec<Vec<u8>>,
}

impl WalkGuard {
    pub(super) fn enter(&mut self, certificate_der: &[u8]) -> Result<(), MaterialError> {
        if self
            .visited
            .iter()
            .any(|visited| visited.as_slice() == certificate_der)
        {
            return Err(MaterialError::ChainCycle);
        }
        if self.visited.len() >= MAX_DEPTH {
            return Err(MaterialError::ChainTooDeep);
        }
        self.visited.push(certificate_der.to_vec());
        Ok(())
    }

    fn leave(&mut self) {
        let _ = self.visited.pop();
    }
}

/// Keep in `kept` the graver of it and `found`, both
/// [`MaterialError::Revoked`]: a compromise outranks any other reason,
/// then the earlier revocation time does.
fn keep_graver(kept: &mut Option<MaterialError>, found: MaterialError) {
    let MaterialError::Revoked {
        revoked_at, reason, ..
    } = found
    else {
        return;
    };
    let known = match kept {
        Some(MaterialError::Revoked {
            revoked_at, reason, ..
        }) => Some((*revoked_at, *reason)),
        _ => None,
    };
    match known {
        Some(pair) if graver(Some(pair), revoked_at, reason) == pair => {}
        _ => *kept = Some(found),
    }
}

/// Walk one path to one of its own anchors, backtracking across alternative
/// valid issuers (e.g. cross-signed intermediates) before failing, then
/// collecting revocation evidence for every link on the anchored path.
///
/// A revoked answer goes into `revoked` ([`keep_graver`]) and the walk
/// goes on; any other failure ends it.
pub(super) fn walk<P: EvidenceProvider>(
    start: ChainStart<'_>,
    evidence_time: DateTime,
    provider: &P,
    collection: &mut Collection,
    revoked: &mut Option<MaterialError>,
) -> Result<(), MaterialError> {
    let anchors = start.anchor.anchor_ders();
    let path = verify_chain_with(
        start.leaf_der,
        start.reference_time,
        anchors,
        provider,
        collection,
    )?;

    if start.include_leaf
        && let Some(leaf_der) = path.first()
    {
        push_certificate(&mut collection.material, leaf_der);
    }

    let mut subordinate_ca_count = 0_u32;
    for pair in path.windows(2) {
        let [current_der, issuer_der] = pair else {
            continue;
        };
        let current = OwnedCert::from_der(current_der)
            .map_err(|e| MaterialError::Certificate(format!("path certificate parse: {e}")))?;
        let current_view = current.view();
        let current_extensions = validate_non_anchor_extensions(&current_view)?;
        if current_extensions.basic_constraints.ca
            && current_view.issuer.as_der() != current_view.subject.as_der()
        {
            subordinate_ca_count = subordinate_ca_count.saturating_add(1);
        }
        let issuer = OwnedCert::from_der(issuer_der)
            .map_err(|e| MaterialError::InvalidIssuer(format!("parse: {e}")))?;
        let issuer_view = issuer.view();
        let issuer_is_anchor = is_approved_anchor(issuer_der, anchors);
        validate_direct_issuer_for_path(
            &current_view,
            &issuer_view,
            start.reference_time,
            subordinate_ca_count,
            issuer_is_anchor,
        )?;

        match provider.status(
            start.nonce_policy,
            &current_view,
            &issuer_view,
            evidence_time,
        ) {
            Ok(evidence) => push_status(&mut collection.material, evidence),
            Err(found @ MaterialError::Revoked { .. }) => keep_graver(revoked, found),
            Err(other) => return Err(other),
        }

        if !issuer_is_anchor || start.include_anchor {
            push_certificate(&mut collection.material, issuer_der);
        }
    }
    if path.len() == 1
        && start.include_anchor
        && let Some(anchor_der) = path.first()
    {
        push_certificate(&mut collection.material, anchor_der);
    }
    Ok(())
}

/// Construct and authenticate a path without collecting revocation
/// evidence, backtracking across alternative valid issuers when an
/// intermediate dead-ends. This is deliberately separate from [`walk`]:
/// reaching an approved timestamp identity establishes level-T trust,
/// while freezing current status for every link is the additional LT
/// operation.
struct PathSearch<'a, P: EvidenceProvider> {
    reference_time: DateTime,
    anchors: &'a [&'a [u8]],
    provider: &'a P,
    collection: &'a mut Collection,
    guard: WalkGuard,
    path: Vec<Vec<u8>>,
    budget: usize,
}

impl<P: EvidenceProvider> PathSearch<'_, P> {
    fn explore(
        &mut self,
        current_der: &[u8],
        subordinate_ca_count: u32,
    ) -> Result<(), MaterialError> {
        if self.budget == 0 {
            return Err(MaterialError::ChainTooDeep);
        }
        self.budget -= 1;

        let current = OwnedCert::from_der(current_der)
            .map_err(|e| MaterialError::Certificate(format!("path certificate parse: {e}")))?;
        let current_view = current.view();
        validate_certificate_time(&current_view, self.reference_time)?;
        self.guard.enter(current_der)?;
        self.path.push(current_der.to_vec());

        if is_approved_anchor(current_der, self.anchors) {
            return Ok(());
        }

        let step_result = (|| -> Result<(), MaterialError> {
            let current_extensions = validate_non_anchor_extensions(&current_view)?;
            let next_subordinate_ca_count = if current_extensions.basic_constraints.ca
                && current_view.issuer.as_der() != current_view.subject.as_der()
            {
                subordinate_ca_count.saturating_add(1)
            } else {
                subordinate_ca_count
            };

            let mut tried_local: Vec<Vec<u8>> = Vec::new();
            let mut first_error: Option<MaterialError> = None;

            // Try exact anchors first, then previously discovered candidates,
            // backtracking if an intermediate branch cannot reach an anchor.
            let local_issuers = find_local_issuers(
                &current_view,
                self.reference_time,
                next_subordinate_ca_count,
                self.anchors,
                &self.collection.candidates,
            );
            for issuer_der in local_issuers {
                tried_local.push(issuer_der.clone());
                match self.explore(&issuer_der, next_subordinate_ca_count) {
                    Ok(()) => {
                        push_candidate(self.collection, &issuer_der);
                        return Ok(());
                    }
                    Err(err) => {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            }

            let urls = bounded_certificate_addresses(current_view.ca_issuers_urls());
            if urls.is_empty() {
                return Err(first_error.unwrap_or_else(|| {
                    MaterialError::NoIssuer(
                        "certificate has no CA Issuers address and is not an approved anchor"
                            .to_owned(),
                    )
                }));
            }

            let mut failures = Vec::new();
            for url in urls {
                let candidate_der = match self.provider.fetch_issuer(&url) {
                    Ok(der) => der,
                    Err(why) => {
                        failures.push(format!("{url}: {why}"));
                        continue;
                    }
                };
                if tried_local.iter().any(|seen| seen == &candidate_der) {
                    continue;
                }
                let candidate = match OwnedCert::from_der(&candidate_der) {
                    Ok(cert) => cert,
                    Err(why) => {
                        failures.push(format!("{url}: parse: {why}"));
                        continue;
                    }
                };
                if let Err(why) = validate_direct_issuer_for_path(
                    &current_view,
                    &candidate.view(),
                    self.reference_time,
                    next_subordinate_ca_count,
                    is_approved_anchor(&candidate_der, self.anchors),
                ) {
                    failures.push(format!("{url}: {why}"));
                    continue;
                }
                push_candidate(self.collection, &candidate_der);
                tried_local.push(candidate_der.clone());
                match self.explore(&candidate_der, next_subordinate_ca_count) {
                    Ok(()) => return Ok(()),
                    Err(err) => {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            }
            Err(first_error.unwrap_or_else(|| MaterialError::NoIssuer(failures.join("; "))))
        })();

        if step_result.is_err() {
            let _ = self.path.pop();
            self.guard.leave();
        }
        step_result
    }
}

pub(super) fn verify_chain_with<P: EvidenceProvider>(
    leaf_der: &[u8],
    reference_time: DateTime,
    approved_anchor_ders: &[&[u8]],
    provider: &P,
    collection: &mut Collection,
) -> Result<Vec<Vec<u8>>, MaterialError> {
    if approved_anchor_ders.is_empty() {
        return Err(MaterialError::NoTrustAnchor);
    }
    let mut search = PathSearch {
        reference_time,
        anchors: approved_anchor_ders,
        provider,
        collection,
        guard: WalkGuard::default(),
        path: Vec::new(),
        budget: MAX_PATH_EXPLORATION_STEPS,
    };
    search.explore(leaf_der, 0)?;
    Ok(search.path)
}

/// Collect all directly valid local issuers (exact anchors first, then
/// candidates already discovered by other paths), deduplicated in order.
fn find_local_issuers(
    subject: &Certificate<'_>,
    reference_time: DateTime,
    subordinate_ca_count: u32,
    anchors: &[&[u8]],
    candidates: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    let mut matches: Vec<Vec<u8>> = Vec::new();
    for candidate_der in anchors
        .iter()
        .copied()
        .chain(candidates.iter().map(Vec::as_slice))
    {
        if candidate_der == subject.raw_der
            || matches.iter().any(|seen| seen.as_slice() == candidate_der)
        {
            continue;
        }
        let Ok(candidate) = OwnedCert::from_der(candidate_der) else {
            continue;
        };
        if validate_direct_issuer_for_path(
            subject,
            &candidate.view(),
            reference_time,
            subordinate_ca_count,
            is_approved_anchor(candidate_der, anchors),
        )
        .is_ok()
        {
            matches.push(candidate_der.to_vec());
        }
    }
    matches
}

/// Verify one link while keeping explicit trust anchors outside the
/// certification path's intermediate-certificate policy.
///
/// An exact caller-approved anchor contributes its name and public key as trust
/// input. Its certificate extensions are not silently promoted into policy.
/// Every non-anchor issuer, by contrast, must satisfy all supported CA
/// constraints and may not carry constraints this implementation cannot apply.
pub(super) fn validate_direct_issuer_for_path(
    subject: &Certificate<'_>,
    issuer: &Certificate<'_>,
    reference_time: DateTime,
    subordinate_ca_count: u32,
    issuer_is_anchor: bool,
) -> Result<(), MaterialError> {
    if subject.issuer.as_der() != issuer.subject.as_der() {
        return Err(MaterialError::InvalidIssuer(
            "subject issuer name does not equal candidate subject name".to_owned(),
        ));
    }
    if issuer_is_anchor {
        validate_certificate_time(issuer, reference_time)
            .map_err(|e| MaterialError::InvalidIssuer(e.to_string()))?;
    } else {
        let issuer_profile =
            validate_issuing_certificate(issuer, reference_time, subordinate_ca_count)?;
        if issuer_profile.time_stamping_extended_key_usage {
            let subject_profile = validate_non_anchor_extensions(subject)
                .map_err(|e| MaterialError::InvalidIssuer(format!("subject extensions: {e}")))?;
            if !subject_profile.time_stamping_extended_key_usage {
                return Err(MaterialError::InvalidIssuer(
                    "issuer restricted to Time Stamping cannot issue certificate without Time Stamping EKU"
                        .to_owned(),
                ));
            }
        }
    }
    subject
        .verify_signed_by(*issuer)
        .map_err(|e| MaterialError::InvalidIssuer(format!("certificate signature: {e}")))
}

fn validate_certificate_time(
    certificate: &Certificate<'_>,
    reference_time: DateTime,
) -> Result<(), MaterialError> {
    if reference_time < certificate.not_before {
        return Err(MaterialError::Certificate(format!(
            "not valid before {}",
            certificate.not_before
        )));
    }
    if reference_time > certificate.not_after {
        return Err(MaterialError::Certificate(format!(
            "expired at {}",
            certificate.not_after
        )));
    }
    Ok(())
}

pub(super) fn validate_issuing_certificate(
    issuer: &Certificate<'_>,
    reference_time: DateTime,
    subordinate_ca_count: u32,
) -> Result<PathExtensionProfile, MaterialError> {
    validate_certificate_time(issuer, reference_time)
        .map_err(|e| MaterialError::InvalidIssuer(e.to_string()))?;
    let profile = validate_path_extensions(issuer).map_err(MaterialError::InvalidIssuer)?;
    let constraints = profile.basic_constraints;
    if !constraints.present || !constraints.ca {
        return Err(MaterialError::InvalidIssuer(
            "issuer is not a CA".to_owned(),
        ));
    }
    if !constraints.critical {
        return Err(MaterialError::InvalidIssuer(
            "issuer Basic Constraints is not critical".to_owned(),
        ));
    }
    enforce_path_length(constraints.path_len, subordinate_ca_count)?;
    if !profile
        .key_usage
        .is_some_and(|usage| usage.key_usage.key_cert_sign)
    {
        return Err(MaterialError::InvalidIssuer(
            "issuer has no Key Usage permitting certificate signing".to_owned(),
        ));
    }
    Ok(profile)
}

pub(super) fn validate_non_anchor_extensions(
    certificate: &Certificate<'_>,
) -> Result<PathExtensionProfile, MaterialError> {
    validate_path_extensions(certificate).map_err(MaterialError::Certificate)
}

pub(super) fn enforce_path_length(
    path_len: Option<u32>,
    subordinate_ca_count: u32,
) -> Result<(), MaterialError> {
    if let Some(limit) = path_len
        && subordinate_ca_count > limit
    {
        return Err(MaterialError::InvalidIssuer(format!(
            "issuer Basic Constraints pathLen permits at most {limit} subordinate CA certificates, found {subordinate_ca_count}"
        )));
    }
    Ok(())
}

fn is_approved_anchor(certificate_der: &[u8], anchors: &[&[u8]]) -> bool {
    anchors.contains(&certificate_der)
}
