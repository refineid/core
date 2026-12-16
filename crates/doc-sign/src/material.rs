// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Gather the certificates and revocation answers a level-LT signature
//! carries.
//!
//! [`crate::validation::ValidationMaterial`] defines the shape; this
//! fills it. Doing so means going to the network -- following the
//! authority information access extension up the chain, and asking each
//! issuer's responder whether the certificate below it is still good --
//! which is why it lives here and not in the core.
//!
//! # Why it is worth the round trips
//!
//! Everything collected here is available to a verifier today, over the
//! same URLs. The point is that it will not always be. A FINEID
//! certificate is valid for five years and the responder answering for
//! it is a service someone operates; when either goes, a signature
//! without this material becomes uncheckable. Collecting it at signing
//! time freezes the evidence while it is still there to freeze.

use crate::crl::{CrlReason, OwnedCrl, VerifiedCrl};
use crate::ocsp;
use crate::revocation::{self, RevocationStatus};
use crate::uri::Uri;
use crate::validation::ValidationMaterial;
use crate::verification::trust::graver;
use crate::x509_ext::CertificateExt;
use refineid_cms::oid::Oid;
use refineid_cms::x509::{
    BasicConstraints, Certificate, DateTime, KeyUsage, KeyUsageMeta, OwnedCert,
};

use crate::ber::{
    BerTag, BerTlv, BerTlvAny, BerTlvIter, BitString, Boolean, Integer, OctetString, Oid as BerOid,
    Sequence,
};
use crate::http;
use crate::oids;

/// Current time as a lib-core `DateTime`, via the Unix epoch.
///
/// Ported from the sibling client's `card_check::now_date_time`.
/// A clock before the epoch (or a conversion failure) yields
/// `INFINITY` rather than a wrong signing time.
#[must_use]
pub fn now_date_time() -> DateTime {
    use core::time::Duration;
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    DateTime::from_unix_duration(Duration::from_secs(secs)).unwrap_or(DateTime::INFINITY)
}

/// Cap on a fetched certificate or OCSP response.
const MAX_FETCH_BYTES: usize = 64 * 1024;

// How far a responder's clock may run ahead of ours before its answer
// is treated as wrong rather than merely skewed. `now` is read once
// before the walk, so every response is compared against a reading
// that predates its own round trip.
use crate::verification::trust::MAX_CLOCK_SKEW;

/// Maximum age of an OCSP answer whose responder omitted `nextUpdate`.
///
/// RFC 6960 leaves that bound to the relying party. Seven days keeps
/// pre-produced responses usable without turning an unbounded answer
/// into permanent archival evidence.
const MAX_OCSP_AGE_WITHOUT_NEXT_UPDATE: core::time::Duration =
    core::time::Duration::from_hours(168);

/// Cap on a fetched revocation list.
///
/// Larger than the certificate cap because a list is not one answer but
/// every answer the issuer has ever had to give. The timestamp
/// authorities' lists run to a few hundred bytes; a public CA's can run
/// to megabytes, and a signature is not improved by carrying one.
const MAX_CRL_BYTES: usize = 1024 * 1024;

/// How far up the chain to walk before giving up.
///
/// A real chain is three or four links. A longer one is a loop or a
/// misconfiguration, and following it forever helps nobody.
const MAX_DEPTH: usize = 8;

/// Maximum distinct endpoints accepted from one certificate extension.
///
/// AIA and CRL locations are certificate-controlled input. Three leaves
/// room for redundant responders without allowing one certificate to turn
/// a signing operation into an unbounded sequence of network timeouts.
const MAX_CERTIFICATE_ADDRESSES: usize = 3;

/// What went wrong while collecting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MaterialError {
    /// No certificate chain was supplied, so no LT material could be
    /// authenticated.
    NoChain,
    /// A chain supplied no explicit policy-approved trust anchor.
    NoTrustAnchor,
    /// A certificate in the path was malformed, expired, premature,
    /// or otherwise unusable in its path role.
    Certificate(String),
    /// A child-to-issuer link did not satisfy X.509 name, signature,
    /// CA, key-usage, or time requirements.
    InvalidIssuer(String),
    /// Nothing above the signer could be fetched, so there is no chain
    /// to embed and no issuer to ask about revocation.
    NoIssuer(String),
    /// A certificate appeared twice in one path before an approved
    /// anchor was reached.
    ChainCycle,
    /// The bounded path length was exhausted before an approved anchor
    /// was reached.
    ChainTooDeep,
    /// The OS random source failed, so no nonce could be drawn.
    ///
    /// Fail closed rather than send a nonce-less request: a responder's
    /// answer to that is replayable, and an old "good" replayed into a
    /// long-term signature is exactly the thing LT exists to prevent.
    Rng(String),
    /// A responder was unreachable, or its answer did not hold up.
    Revocation(String),
    /// A verified answer says a certificate on the path is revoked.
    ///
    /// Not a failure of the machinery: the answer arrived, was checked,
    /// and says the key should no longer be used. Embedding it would
    /// build a long-term signature whose own evidence refutes it. Of
    /// several revoked certificates on a path the gravest is reported:
    /// a compromise before any other reason, then the earliest
    /// (the same rule as [`crate::verification::Revocation`]).
    Revoked {
        /// The revocation time the answer states.
        revoked_at: DateTime,
        /// The `CRLReason` the answer states, when it states one
        /// (RFC 5280 sec.5.3.1).
        reason: Option<CrlReason>,
        /// Where the answer came from and what it said.
        detail: String,
    },
}

impl core::fmt::Display for MaterialError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoChain => f.write_str("no certificate chain supplied"),
            Self::NoTrustAnchor => f.write_str("no approved trust anchor supplied"),
            Self::Certificate(detail) => write!(f, "certificate: {detail}"),
            Self::InvalidIssuer(detail) => write!(f, "invalid issuer: {detail}"),
            Self::NoIssuer(detail) => write!(f, "no issuer certificate: {detail}"),
            Self::ChainCycle => f.write_str("certificate chain contains a cycle"),
            Self::ChainTooDeep => f.write_str("certificate chain exceeds the depth limit"),
            Self::Rng(detail) => write!(f, "no random nonce: {detail}"),
            Self::Revocation(detail) => write!(f, "revocation: {detail}"),
            Self::Revoked { detail, .. } => write!(f, "certificate revoked: {detail}"),
        }
    }
}

impl core::error::Error for MaterialError {}

/// Whether an OCSP responder must echo the request nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoncePolicy {
    /// Require an exact nonce echo. Appropriate for the live card
    /// signer's certificate.
    RequireEcho,
    /// Accept a signed, current pre-produced answer that omits the
    /// nonce. Appropriate only when a caller's policy permits it.
    AllowMissingEcho,
}

/// Where a certificate path may stop.
#[derive(Debug, Clone, Copy)]
pub enum ChainAnchor<'a> {
    /// At one of these exact DER certificates, approved by policy for
    /// the path's role.
    Approved(&'a [&'a [u8]]),
}

impl<'a> ChainAnchor<'a> {
    /// The exact certificates a path may stop at.
    const fn anchor_ders(self) -> &'a [&'a [u8]] {
        match self {
            Self::Approved(anchors) => anchors,
        }
    }
}

/// One independently authenticated certificate path to preserve.
///
/// A signer path and every timestamp path get separate starts so each
/// can carry the policy anchors that authorize that exact role. In
/// particular, a public `WebPKI` root is not evidence that a timestamp
/// service is qualified.
#[derive(Debug, Clone, Copy)]
pub struct ChainStart<'a> {
    /// Certificate at which path construction begins.
    pub leaf_der: &'a [u8],
    /// Authenticated instant at which the path must be valid: signing
    /// time for the card signer, timestamp `genTime` for a TSA.
    pub reference_time: DateTime,
    /// Where this path is allowed to stop.
    pub anchor: ChainAnchor<'a>,
    /// Freshness rule for the path's OCSP requests.
    pub nonce_policy: NoncePolicy,
    /// Whether the leaf itself belongs in the output store. The card
    /// signer is already carried by the primary signature; a TSA leaf
    /// may need to be copied into a format-specific validation store.
    pub include_leaf: bool,
    /// Whether the exact approved terminal certificate belongs in the
    /// output store. A card root can be omitted because it is already a
    /// local trust decision; a TSA path's anchor must travel with the
    /// path so an offline validator can reconstruct it.
    pub include_anchor: bool,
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
    push_candidate(&mut collection, leaf_der);
    for candidate in candidate_ders {
        push_candidate(&mut collection, candidate);
    }
    verify_chain_with(
        leaf_der,
        reference_time,
        anchor.anchor_ders(),
        &HttpEvidenceProvider,
        &mut collection,
    )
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
    let provider = OfflineEvidence::default();
    let mut collection = Collection::default();
    push_candidate(&mut collection, leaf_der);
    match verify_chain_with(
        leaf_der,
        reference_time,
        anchors,
        &provider,
        &mut collection,
    ) {
        Ok(_path) => Ok(()),
        // The walk stops at the first link it would fetch: what that
        // link holds is the collection's to judge after signing.
        Err(MaterialError::NoIssuer(_)) if provider.deferred.get() => Ok(()),
        Err(error) => Err(error),
    }
}

/// Evidence from nothing: records that a link would have been fetched
/// from a CA Issuers address, and fetches nothing.
#[derive(Debug, Default)]
struct OfflineEvidence {
    deferred: core::cell::Cell<bool>,
}

impl EvidenceProvider for OfflineEvidence {
    fn fetch_issuer(&self, _url: &Uri) -> Result<Vec<u8>, String> {
        self.deferred.set(true);
        Err("left to the collection after signing".to_owned())
    }

    fn status(
        &self,
        _nonce_policy: NoncePolicy,
        _subject: &Certificate<'_>,
        _issuer: &Certificate<'_>,
        _evidence_time: DateTime,
    ) -> Result<StatusEvidence, MaterialError> {
        Err(MaterialError::Revocation(
            "status is not asked before signing".to_owned(),
        ))
    }
}

/// Material plus every certificate available for later path starts.
/// Candidate retention is separate from output retention: a card signer
/// already carried by the signature may still issue another supplied
/// path, without being duplicated into the DSS.
#[derive(Debug, Default)]
struct Collection {
    material: ValidationMaterial,
    candidates: Vec<Vec<u8>>,
}

/// Authenticated revocation bytes returned by the production evidence
/// provider. The enum prevents OCSP and CRL encodings from being put in
/// the wrong output collection.
#[derive(Debug, Clone, PartialEq, Eq)]
enum StatusEvidence {
    Ocsp(Vec<u8>),
    Crl(Vec<u8>),
}

/// Private seam around network evidence. The public collector always
/// uses [`HttpEvidenceProvider`]; tests substitute deterministic results
/// to exercise path policy without network I/O.
trait EvidenceProvider {
    fn fetch_issuer(&self, url: &Uri) -> Result<Vec<u8>, String>;

    fn status(
        &self,
        nonce_policy: NoncePolicy,
        subject: &Certificate<'_>,
        issuer: &Certificate<'_>,
        evidence_time: DateTime,
    ) -> Result<StatusEvidence, MaterialError>;
}

#[derive(Debug, Clone, Copy)]
struct HttpEvidenceProvider;

impl EvidenceProvider for HttpEvidenceProvider {
    fn fetch_issuer(&self, url: &Uri) -> Result<Vec<u8>, String> {
        let fetched = http::get(url, MAX_FETCH_BYTES).map_err(|e| e.to_string())?;
        // A `.crt` served as PEM is ordinary, whatever the content
        // type says. The validation store carries the canonical DER.
        crate::text::decode_cert_pem_or_der(&fetched)
            .ok_or_else(|| "response is neither one DER nor one PEM certificate".to_owned())
    }

    fn status(
        &self,
        nonce_policy: NoncePolicy,
        subject: &Certificate<'_>,
        issuer: &Certificate<'_>,
        evidence_time: DateTime,
    ) -> Result<StatusEvidence, MaterialError> {
        collect_status(nonce_policy, subject, issuer, evidence_time)
    }
}

fn collect_chains_with<P: EvidenceProvider>(
    starts: &[ChainStart<'_>],
    evidence_time: DateTime,
    provider: &P,
) -> Result<ValidationMaterial, MaterialError> {
    collect_chains_seeded_with(starts, &[], evidence_time, provider)
}

fn collect_chains_seeded_with<P: EvidenceProvider>(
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
        push_candidate(&mut collection, start.leaf_der);
    }
    for candidate in candidate_ders {
        push_candidate(&mut collection, candidate);
    }
    let mut revoked = None;
    for start in starts {
        walk(
            *start,
            evidence_time,
            provider,
            &mut collection,
            &mut revoked,
        )?;
    }
    revoked.map_or(Ok(collection.material), Err)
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

/// Hard cap on backtracking nodes explored while building one anchored chain.
const MAX_PATH_EXPLORATION_STEPS: usize = 64;

/// Per-path cycle and depth guard.
#[derive(Debug, Default)]
struct WalkGuard {
    visited: Vec<Vec<u8>>,
}

impl WalkGuard {
    fn enter(&mut self, certificate_der: &[u8]) -> Result<(), MaterialError> {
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

/// Walk one path to one of its own anchors, backtracking across alternative
/// valid issuers (e.g. cross-signed intermediates) before failing, then
/// collecting revocation evidence for every link on the anchored path.
///
/// A revoked answer goes into `revoked` ([`keep_graver`]) and the walk
/// goes on; any other failure ends it.
fn walk<P: EvidenceProvider>(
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

fn verify_chain_with<P: EvidenceProvider>(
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
fn validate_direct_issuer_for_path(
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

fn validate_issuing_certificate(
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

fn validate_non_anchor_extensions(
    certificate: &Certificate<'_>,
) -> Result<PathExtensionProfile, MaterialError> {
    validate_path_extensions(certificate).map_err(MaterialError::Certificate)
}

/// Strictly parsed certificate-extension facts needed by path construction.
///
/// Ported from the sibling `unix` `x509` module
/// (Apache-2.0, same copyright holder), which the Windows port
/// of `refineid-lib-core` does not carry. This is intentionally
/// narrower than a general X.509 extension model. It exposes
/// only constraints that the path builder can either enforce or
/// reject explicitly; unknown non-critical extensions remain
/// ignorable as RFC 5280 permits.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "this strict parsed profile records independent presence and policy facts"
)]
struct PathExtensionProfile {
    /// Basic Constraints, or `present = false` when the extension is absent.
    basic_constraints: BasicConstraints,
    /// Key Usage with its critical flag, when present.
    key_usage: Option<KeyUsageMeta>,
    /// Whether an Extended Key Usage extension is present and well formed.
    extended_key_usage_present: bool,
    /// Whether the strict Extended Key Usage contains `id-kp-OCSPSigning`.
    ocsp_signing_extended_key_usage: bool,
    /// Whether the strict Extended Key Usage contains `id-kp-timeStamping`.
    time_stamping_extended_key_usage: bool,
    /// Whether an Extended Key Usage extension contains any purpose
    /// other than `id-kp-OCSPSigning` or `id-kp-timeStamping`.
    other_extended_key_usage_present: bool,
    /// Whether an exact, non-critical `id-pkix-ocsp-nocheck` is present.
    ocsp_no_check_present: bool,
    /// Whether Name Constraints is present. The path builder currently rejects
    /// this rather than silently ignoring constraints it cannot enforce.
    name_constraints_present: bool,
}

/// Failure while decoding the certificate extensions used for path policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathExtensionError {
    /// An Extension or a supported extension value is not strict DER.
    Malformed(&'static str),
    /// Two extensions carry the same OID.
    Duplicate,
    /// A critical extension is outside the small set the path builder handles.
    UnsupportedCritical,
    /// `id-pkix-ocsp-nocheck` was critical or did not contain exactly DER NULL.
    InvalidOcspNoCheck,
}

impl core::fmt::Display for PathExtensionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed(detail) => write!(f, "malformed certificate extension: {detail}"),
            Self::Duplicate => f.write_str("duplicate certificate extension"),
            Self::UnsupportedCritical => f.write_str("unsupported critical certificate extension"),
            Self::InvalidOcspNoCheck => f.write_str("malformed id-pkix-ocsp-nocheck extension"),
        }
    }
}

impl core::error::Error for PathExtensionError {}

/// DER tag for NULL.
const TAG_NULL: u16 = 0x05;

/// Strictly parse path-relevant certificate extensions.
///
/// Basic Constraints, Key Usage, and Extended Key Usage are decoded rather
/// than merely recognized. Name Constraints is reported to the path builder,
/// which must either enforce or reject it. Any other critical extension fails
/// closed; unknown non-critical extensions are retained as ignorable input.
///
/// # Errors
/// [`PathExtensionError`] for malformed, duplicate, or unsupported critical
/// extensions.
fn path_extension_profile(extensions: &[u8]) -> Result<PathExtensionProfile, PathExtensionError> {
    let absent_constraints = BasicConstraints {
        ca: false,
        path_len: None,
        critical: false,
        present: false,
    };
    let mut profile = PathExtensionProfile {
        basic_constraints: absent_constraints,
        key_usage: None,
        extended_key_usage_present: false,
        ocsp_signing_extended_key_usage: false,
        time_stamping_extended_key_usage: false,
        other_extended_key_usage_present: false,
        ocsp_no_check_present: false,
        name_constraints_present: false,
    };
    let mut seen = Vec::new();

    for extension in BerTlvIter::new(extensions) {
        let extension = extension
            .map_err(|_ignored| PathExtensionError::Malformed("Extension encoding"))?
            .expect::<Sequence>()
            .map_err(|_ignored| PathExtensionError::Malformed("Extension is not a SEQUENCE"))?;
        let mut fields = extension.iter_children();
        let oid = fields
            .next()
            .ok_or(PathExtensionError::Malformed("Extension has no OID"))?
            .map_err(|_ignored| PathExtensionError::Malformed("Extension OID encoding"))?
            .expect::<BerOid>()
            .map_err(|_ignored| PathExtensionError::Malformed("Extension OID tag"))?;
        let oid = Oid::new(oid.value())
            .map_err(|_ignored| PathExtensionError::Malformed("Extension OID value"))?;
        if seen.contains(&oid) {
            return if oid == oids::OCSP_NO_CHECK {
                Err(PathExtensionError::InvalidOcspNoCheck)
            } else {
                Err(PathExtensionError::Duplicate)
            };
        }
        seen.push(oid);

        let next = fields
            .next()
            .ok_or(PathExtensionError::Malformed("Extension has no value"))?
            .map_err(|_ignored| PathExtensionError::Malformed("Extension value encoding"))?;
        let (critical, value) = if next.tag() == <Boolean as BerTag>::TAG {
            if next.value() != [u8::MAX] {
                return Err(PathExtensionError::Malformed(
                    "critical BOOLEAN is not canonical TRUE",
                ));
            }
            let value = fields
                .next()
                .ok_or(PathExtensionError::Malformed("Extension has no value"))?
                .map_err(|_ignored| PathExtensionError::Malformed("Extension value encoding"))?
                .expect::<OctetString>()
                .map_err(|_ignored| PathExtensionError::Malformed("extnValue tag"))?;
            (true, value)
        } else {
            let value = next
                .expect::<OctetString>()
                .map_err(|_ignored| PathExtensionError::Malformed("extnValue tag"))?;
            (false, value)
        };
        if fields.next().is_some() {
            return Err(PathExtensionError::Malformed(
                "Extension has trailing fields",
            ));
        }

        if oid == oids::BASIC_CONSTRAINTS {
            profile.basic_constraints = parse_path_basic_constraints(value.value(), critical)?;
        } else if oid == oids::KEY_USAGE {
            profile.key_usage = Some(parse_path_key_usage(value.value(), critical)?);
        } else if oid == oids::EXT_KEY_USAGE {
            let (ocsp, ts, other) = parse_path_extended_key_usage(value.value())?;
            profile.ocsp_signing_extended_key_usage = ocsp;
            profile.time_stamping_extended_key_usage = ts;
            profile.other_extended_key_usage_present = other;
            profile.extended_key_usage_present = true;
        } else if oid == oids::NAME_CONSTRAINTS {
            profile.name_constraints_present = true;
        } else if oid == oids::OCSP_NO_CHECK {
            parse_path_ocsp_no_check(value.value(), critical)?;
            profile.ocsp_no_check_present = true;
        } else if critical {
            return Err(PathExtensionError::UnsupportedCritical);
        }
    }

    Ok(profile)
}

fn parse_path_basic_constraints(
    value: &[u8],
    critical: bool,
) -> Result<BasicConstraints, PathExtensionError> {
    let outer = exact_path_extension_tlv::<Sequence>(value, "Basic Constraints")?;
    let mut fields = outer.iter_children();
    let mut ca = false;
    let mut next = fields
        .next()
        .transpose()
        .map_err(|_ignored| PathExtensionError::Malformed("Basic Constraints child encoding"))?;
    if next.is_some_and(|field| field.tag() == <Boolean as BerTag>::TAG) {
        let flag = next.ok_or(PathExtensionError::Malformed(
            "Basic Constraints cA is absent",
        ))?;
        match flag.value() {
            [0] => {
                // DVV cardholder certificates explicitly encode the DEFAULT
                // FALSE value. DER would omit it, but accepting the exact
                // canonical FALSE value is safe: it cannot grant CA status.
            }
            [u8::MAX] => ca = true,
            _ => {
                return Err(PathExtensionError::Malformed(
                    "Basic Constraints cA is not a canonical DER BOOLEAN",
                ));
            }
        }
        next = fields.next().transpose().map_err(|_ignored| {
            PathExtensionError::Malformed("Basic Constraints pathLen encoding")
        })?;
    }
    let path_len = if let Some(path_len) = next {
        let path_len = path_len
            .expect::<Integer>()
            .map_err(|_ignored| PathExtensionError::Malformed("Basic Constraints pathLen tag"))?;
        if !ca {
            return Err(PathExtensionError::Malformed(
                "Basic Constraints pathLen without cA",
            ));
        }
        Some(parse_path_length(path_len.value())?)
    } else {
        None
    };
    if fields.next().is_some() {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints has trailing fields",
        ));
    }
    Ok(BasicConstraints {
        ca,
        path_len,
        critical,
        present: true,
    })
}

fn parse_path_length(value: &[u8]) -> Result<u32, PathExtensionError> {
    const INTEGER_SIGN_BIT: u8 = 1_u8 << 7_u32;
    /// Maximum number of value octets representable by the public `u32` field.
    const MAX_PATH_LENGTH_OCTETS: usize = 4;
    let Some((&first, rest)) = value.split_first() else {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints pathLen is empty",
        ));
    };
    if first & INTEGER_SIGN_BIT != 0 {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints pathLen is negative",
        ));
    }
    let magnitude = if first == 0 {
        let Some(&second) = rest.first() else {
            return Ok(0);
        };
        if second & INTEGER_SIGN_BIT == 0 {
            return Err(PathExtensionError::Malformed(
                "Basic Constraints pathLen is not DER-minimal",
            ));
        }
        rest
    } else {
        value
    };
    if magnitude.len() > MAX_PATH_LENGTH_OCTETS {
        return Err(PathExtensionError::Malformed(
            "Basic Constraints pathLen is too large",
        ));
    }
    Ok(magnitude
        .iter()
        .fold(0_u32, |length, byte| (length << 8_u32) | u32::from(*byte)))
}

fn parse_path_key_usage(value: &[u8], critical: bool) -> Result<KeyUsageMeta, PathExtensionError> {
    /// Maximum DER BIT STRING count of unused bits in its final octet.
    const MAX_UNUSED_BITS: u8 = 7;
    /// First Key Usage octet: digitalSignature.
    const DIGITAL_SIGNATURE: u8 = 1_u8 << 7_u32;
    /// First Key Usage octet: contentCommitment.
    const CONTENT_COMMITMENT: u8 = 1_u8 << 6_u32;
    /// First Key Usage octet: keyEncipherment.
    const KEY_ENCIPHERMENT: u8 = 1_u8 << 5_u32;
    /// First Key Usage octet: dataEncipherment.
    const DATA_ENCIPHERMENT: u8 = 1_u8 << 4_u32;
    /// First Key Usage octet: keyAgreement.
    const KEY_AGREEMENT: u8 = 1_u8 << 3_u32;
    /// First Key Usage octet: keyCertSign.
    const KEY_CERT_SIGN: u8 = 1_u8 << 2_u32;
    /// First Key Usage octet: cRLSign.
    const CRL_SIGN: u8 = 1_u8 << 1_u32;
    /// First Key Usage octet: encipherOnly.
    const ENCIPHER_ONLY: u8 = 1;
    /// Second Key Usage octet: decipherOnly.
    const DECIPHER_ONLY: u8 = 1_u8 << 7_u32;

    let bit_string = exact_path_extension_tlv::<BitString>(value, "Key Usage")?;
    let Some((&unused, bits)) = bit_string.value().split_first() else {
        return Err(PathExtensionError::Malformed("Key Usage is empty"));
    };
    if unused > MAX_UNUSED_BITS || bits.is_empty() || bits.len() > 2 {
        return Err(PathExtensionError::Malformed("Key Usage width"));
    }
    let last = bits
        .last()
        .copied()
        .ok_or(PathExtensionError::Malformed("Key Usage bits are empty"))?;
    let unused_mask = if unused == 0 {
        0
    } else {
        u8::MAX >> u32::from(8_u8.saturating_sub(unused))
    };
    if last & unused_mask != 0 || last == 0 || last.trailing_zeros() != u32::from(unused) {
        return Err(PathExtensionError::Malformed(
            "Key Usage is not a DER named bit list",
        ));
    }
    let first = bits.first().copied().unwrap_or(0);
    let second = bits.get(1).copied().unwrap_or(0);
    if second & !DECIPHER_ONLY != 0 {
        return Err(PathExtensionError::Malformed("Key Usage has unknown bits"));
    }
    Ok(KeyUsageMeta {
        key_usage: KeyUsage {
            digital_signature: first & DIGITAL_SIGNATURE != 0,
            non_repudiation: first & CONTENT_COMMITMENT != 0,
            key_encipherment: first & KEY_ENCIPHERMENT != 0,
            data_encipherment: first & DATA_ENCIPHERMENT != 0,
            key_agreement: first & KEY_AGREEMENT != 0,
            key_cert_sign: first & KEY_CERT_SIGN != 0,
            crl_sign: first & CRL_SIGN != 0,
            encipher_only: first & ENCIPHER_ONLY != 0,
            decipher_only: second & DECIPHER_ONLY != 0,
        },
        critical,
    })
}

fn parse_path_extended_key_usage(value: &[u8]) -> Result<(bool, bool, bool), PathExtensionError> {
    let outer = exact_path_extension_tlv::<Sequence>(value, "Extended Key Usage")?;
    let mut seen = Vec::new();
    let mut other = false;
    for purpose in outer.iter_children() {
        let purpose = purpose
            .map_err(|_ignored| PathExtensionError::Malformed("Extended Key Usage entry"))?
            .expect::<BerOid>()
            .map_err(|_ignored| PathExtensionError::Malformed("Extended Key Usage entry tag"))?;
        let purpose = Oid::new(purpose.value())
            .map_err(|_ignored| PathExtensionError::Malformed("Extended Key Usage OID"))?;
        if seen.contains(&purpose) {
            return Err(PathExtensionError::Malformed(
                "duplicate Extended Key Usage purpose",
            ));
        }
        if purpose != oids::KP_OCSP_SIGNING && purpose != oids::KP_TIME_STAMPING {
            other = true;
        }
        seen.push(purpose);
    }
    if seen.is_empty() {
        return Err(PathExtensionError::Malformed("Extended Key Usage is empty"));
    }
    Ok((
        seen.contains(&oids::KP_OCSP_SIGNING),
        seen.contains(&oids::KP_TIME_STAMPING),
        other,
    ))
}

fn parse_path_ocsp_no_check(value: &[u8], critical: bool) -> Result<(), PathExtensionError> {
    if critical {
        return Err(PathExtensionError::InvalidOcspNoCheck);
    }
    let null =
        BerTlvAny::parse(value).map_err(|_ignored| PathExtensionError::InvalidOcspNoCheck)?;
    if null.tag() != TAG_NULL || !null.value().is_empty() || null.size() != value.len() {
        return Err(PathExtensionError::InvalidOcspNoCheck);
    }
    Ok(())
}

fn exact_path_extension_tlv<'a, T: BerTag>(
    value: &'a [u8],
    label: &'static str,
) -> Result<BerTlv<'a, T>, PathExtensionError> {
    let parsed =
        BerTlv::<T>::parse(value).map_err(|_ignored| PathExtensionError::Malformed(label))?;
    if parsed.size() != value.len() {
        return Err(PathExtensionError::Malformed(
            "extension value has trailing bytes",
        ));
    }
    Ok(parsed)
}

fn validate_path_extensions(certificate: &Certificate<'_>) -> Result<PathExtensionProfile, String> {
    let profile = path_extension_profile(certificate.extensions.unwrap_or_default())
        .map_err(|error| error.to_string())?;
    enforce_non_anchor_extension_policy(profile)?;
    Ok(profile)
}

fn enforce_non_anchor_extension_policy(profile: PathExtensionProfile) -> Result<(), String> {
    if profile.name_constraints_present {
        return Err(
            "non-anchor certificate carries Name Constraints, which this path builder cannot enforce"
                .to_owned(),
        );
    }
    if profile.basic_constraints.ca
        && profile.extended_key_usage_present
        && (!profile.time_stamping_extended_key_usage || profile.other_extended_key_usage_present)
    {
        return Err(
            "non-anchor CA carries Extended Key Usage other than exclusive Time Stamping, whose purpose constraints this generic path builder cannot enforce"
                .to_owned(),
        );
    }
    Ok(())
}

fn enforce_path_length(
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

fn push_candidate(collection: &mut Collection, der: &[u8]) {
    if !collection
        .candidates
        .iter()
        .any(|candidate| candidate.as_slice() == der)
    {
        collection.candidates.push(der.to_vec());
    }
}

fn push_status(material: &mut ValidationMaterial, evidence: StatusEvidence) {
    let target = match evidence {
        StatusEvidence::Ocsp(der) => (&mut material.ocsp_responses, der),
        StatusEvidence::Crl(der) => (&mut material.crls, der),
    };
    if !target.0.iter().any(|held| held == &target.1) {
        target.0.push(target.1);
    }
}

/// Add `der` to the store unless it is already there.
///
/// Returns whether it was new. The store goes into a CMS
/// `CertificateSet` or a `PDF` `/DSS`, and a certificate repeated in
/// either is bytes a verifier reads twice to learn the same thing.
fn push_certificate(material: &mut ValidationMaterial, der: &[u8]) -> bool {
    if material.certificates.iter().any(|held| held == der) {
        return false;
    }
    material.certificates.push(der.to_vec());
    true
}

/// Obtain an authenticated, current status answer for `subject`.
///
/// Every bounded OCSP service and CRL distribution point is checked so
/// an authenticated revoked verdict from any source outweighs an earlier
/// good answer. Among good answers, OCSP is preferred over CRL for
/// embedding. Absence of all usable evidence is an error rather than
/// partial LT material.
fn collect_status(
    nonce_policy: NoncePolicy,
    subject: &Certificate<'_>,
    issuer: &Certificate<'_>,
    evidence_time: DateTime,
) -> Result<StatusEvidence, MaterialError> {
    if subject.extensions.is_none() {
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
fn check_crl_times(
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
fn check_ocsp_times(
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

/// Keep certificate-advertised endpoints distinct and bounded in their
/// original order.
fn bounded_certificate_addresses(addresses: Vec<Uri>) -> Vec<Uri> {
    let mut selected = Vec::new();
    for address in addresses {
        if selected.contains(&address) {
            continue;
        }
        selected.push(address);
        if selected.len() == MAX_CERTIFICATE_ADDRESSES {
            break;
        }
    }
    selected
}

#[cfg(test)]
mod tests;
