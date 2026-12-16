// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Trust anchors, the validation evidence a document carries, and the
//! offline judgement of a certificate against both.
//!
//! [`TrustAnchors`] holds the certificates a relying party trusts, each
//! for one [`AnchorRole`] during the [`GrantedPeriod`]s its status was
//! granted. [`MaterialPool`] holds the certificates, OCSP responses and
//! CRLs gathered from a document and the anchors, each parsed once.
//! [`judge`] builds a path upward from a certificate through the pool
//! to an anchor of the requested role granted at the validation time,
//! and reads the revocation status of every certificate on that path
//! below the anchor from the pool's verified answers.
//!
//! # Conformance
//!
//! - `ETSI EN 319 102-1` V1.3.1 clause 5.2.6: a certificate is validated
//!   by a path to a trust anchor at the validation time, with the
//!   revocation status of every certificate on it.
//! - RFC 5280 sec.6.1: each step's issuer name equals the subject name
//!   above it, the signature verifies under the issuer key, every
//!   certificate below the anchor is valid at the validation time, and
//!   each issuer below the anchor is a CA (basicConstraints `cA`,
//!   `keyCertSign` when Key Usage is present, `pathLenConstraint`
//!   honoured). Name Constraints are not enforced, so an issuer
//!   carrying them is not used. A trust anchor is the anchor's subject
//!   name and public key (sec.6.1.1 (d)); its own validity and
//!   extensions are not consulted, its granted periods are.
//! - `ETSI EN 319 102-1` V1.3.1 clauses 5.2.5 and 5.6.2: a good answer
//!   counts when its window contains the validation time, or when it
//!   was issued at or after that time while the certificate was still
//!   valid. A verified revoked answer counts whatever its window, and
//!   carries its revocation time so the caller can weigh it against
//!   the proof of existence.
//! - RFC 5280 sec.5.3.1 and `ETSI EN 319 102-1` clause 5.6.2: a
//!   revocation for key, CA or attribute authority compromise says the
//!   key is compromised, not one certificate carrying it. [`judge`]
//!   therefore revokes every anchored path through a certificate
//!   carrying the same subject public key, cross-certificates under
//!   other issuers included, before ranking the paths
//!   ([`CompromisedKey`]).
//! - RFC 6960 sec.4.2.2.2: an OCSP answer counts only when its signer
//!   is the issuer or a responder the issuer delegated
//!   ([`VerifiedOcspResponse::verify`]).
//! - RFC 5280 sec.5: a CRL counts only when the issuer signed it
//!   ([`VerifiedCrl::verify`]).

use crate::crl::{Crl, CrlReason, OwnedCrl, VerifiedCrl};
use crate::ocsp::{
    CertStatus, OcspResponseStatus, OwnedOcspResponse, ResponderId, ResponderKeyHash,
    VerifiedOcspResponse,
};
use crate::revocation::{RevocationStatus, check_against_crl};
use crate::validation::ValidationMaterial;
use crate::x509_ext::CertificateExt as _;
use refineid_cms::x509::{Certificate, DateTime, OwnedCert, path_extension_profile};
use refineid_digest::{SHA256_LEN, Sha256};
use std::collections::{HashMap, HashSet};

/// Most certificates searched above the signer before a path is
/// abandoned. RFC 5280 sets no bound; a FINEID path is signer,
/// intermediate, root.
const MAX_PATH_DEPTH: usize = 8;

/// What a trust anchor is trusted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorRole {
    /// Issuing the certificates signatures are made under.
    CertificateIssuing,
    /// Issuing, or being, the certificates of time-stamping
    /// authorities.
    TimeStamping,
}

/// Why an anchor or a granted period was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorError {
    /// A period ends before it starts.
    PeriodEndsBeforeStart,
    /// An anchor names no period at all, so it is never trusted.
    NoGrantedPeriod,
}

impl core::fmt::Display for AnchorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::PeriodEndsBeforeStart => "a granted period ends before it starts",
            Self::NoGrantedPeriod => "a trust anchor names no granted period",
        })
    }
}

impl core::error::Error for AnchorError {}

/// A period during which an anchor's status was granted, both ends
/// inclusive; open-ended when `to` is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantedPeriod {
    /// When the status was granted.
    from: DateTime,
    /// When it was withdrawn, if it was.
    to: Option<DateTime>,
}

impl GrantedPeriod {
    /// The period from `from` until `to`, or open-ended.
    ///
    /// # Errors
    /// [`AnchorError::PeriodEndsBeforeStart`] when `to` precedes `from`.
    pub fn new(from: DateTime, to: Option<DateTime>) -> Result<Self, AnchorError> {
        if to.is_some_and(|to| to < from) {
            return Err(AnchorError::PeriodEndsBeforeStart);
        }
        Ok(Self { from, to })
    }

    /// The period without bounds: from the earliest instant
    /// [`DateTime`] represents, open-ended.
    ///
    /// # Panics
    /// Never: the Unix epoch is the floor of [`DateTime`].
    #[must_use]
    pub fn unbounded() -> Self {
        #[expect(
            clippy::expect_used,
            reason = "Duration::ZERO is the Unix epoch floor of DateTime"
        )]
        let from = DateTime::from_unix_duration(core::time::Duration::ZERO)
            .expect("the Unix epoch is a DateTime");
        Self { from, to: None }
    }

    /// When the status was granted.
    #[must_use]
    pub const fn from(&self) -> DateTime {
        self.from
    }

    /// When the status was withdrawn; `None` while it holds.
    #[must_use]
    pub const fn to(&self) -> Option<DateTime> {
        self.to
    }

    /// Whether `at` lies inside the period.
    fn covers(&self, at: DateTime) -> bool {
        self.from <= at && self.to.is_none_or(|to| at <= to)
    }
}

/// One certificate the relying party trusts for one role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor {
    /// The anchor certificate; its subject and public key are the
    /// anchor.
    certificate: OwnedCert,
    /// What it is trusted for.
    role: AnchorRole,
    /// When it is trusted; never empty.
    granted: Vec<GrantedPeriod>,
}

impl TrustAnchor {
    /// Trust `certificate` for `role` during `granted`.
    ///
    /// # Errors
    /// [`AnchorError::NoGrantedPeriod`] when `granted` is empty.
    pub fn new(
        certificate: OwnedCert,
        role: AnchorRole,
        granted: Vec<GrantedPeriod>,
    ) -> Result<Self, AnchorError> {
        if granted.is_empty() {
            return Err(AnchorError::NoGrantedPeriod);
        }
        Ok(Self {
            certificate,
            role,
            granted,
        })
    }

    /// The anchor certificate.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        &self.certificate
    }

    /// What it is trusted for.
    #[must_use]
    pub const fn role(&self) -> AnchorRole {
        self.role
    }

    /// When it is trusted.
    #[must_use]
    pub fn granted(&self) -> &[GrantedPeriod] {
        &self.granted
    }

    /// Whether `certificate` carries this anchor's subject and key,
    /// and this anchor is trusted for `role` at `at`.
    fn anchors(&self, certificate: Certificate<'_>, role: AnchorRole, at: DateTime) -> bool {
        let anchor = self.certificate.view();
        self.role == role
            && self.granted.iter().any(|period| period.covers(at))
            && anchor.subject == certificate.subject
            && anchor.spki.as_der() == certificate.spki.as_der()
    }
}

/// The trust anchors a verdict is judged under, and when the lists
/// they came from were fetched.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustAnchors {
    /// Every anchor.
    anchors: Vec<TrustAnchor>,
    /// When the shell fetched the lists the anchors came from; `None`
    /// for anchors that come from no list.
    fetched_at: Option<DateTime>,
    /// The earliest next update the lists the anchors came from
    /// announce; the anchors come from a stale list after it. `None`
    /// for anchors from no list, or from closed lists.
    lists_valid_until: Option<DateTime>,
}

impl TrustAnchors {
    /// Exactly these anchors, from no fetched list.
    #[must_use]
    pub const fn new(anchors: Vec<TrustAnchor>) -> Self {
        Self {
            anchors,
            fetched_at: None,
            lists_valid_until: None,
        }
    }

    /// These anchors, taken from lists the shell fetched at
    /// `fetched_at`.
    #[must_use]
    pub const fn fetched(mut self, fetched_at: DateTime) -> Self {
        self.fetched_at = Some(fetched_at);
        self
    }

    /// These anchors, taken from lists whose earliest next update is
    /// `until`: from then on they come from a stale list.
    #[must_use]
    pub const fn valid_until(mut self, until: DateTime) -> Self {
        self.lists_valid_until = Some(until);
        self
    }

    /// Every anchor.
    #[must_use]
    pub fn anchors(&self) -> &[TrustAnchor] {
        &self.anchors
    }

    /// When the lists the anchors came from were fetched.
    #[must_use]
    pub const fn fetched_at(&self) -> Option<DateTime> {
        self.fetched_at
    }

    /// The earliest next update the lists the anchors came from
    /// announce; `None` for anchors from no list.
    #[must_use]
    pub const fn lists_valid_until(&self) -> Option<DateTime> {
        self.lists_valid_until
    }

    /// Whether `certificate` is an anchor for `role` at `at`.
    #[must_use]
    pub fn is_anchor(&self, certificate: Certificate<'_>, role: AnchorRole, at: DateTime) -> bool {
        self.anchors
            .iter()
            .any(|anchor| anchor.anchors(certificate, role, at))
    }
}

/// Certificates, OCSP responses and CRLs gathered from a document and
/// its anchors, each parsed once and held once.
///
/// Entries that do not parse are left out: the pool is evidence, and
/// an unreadable item proves nothing.
#[derive(Debug, Clone, Default)]
pub struct MaterialPool {
    /// Distinct certificates.
    certificates: Vec<OwnedCert>,
    /// Distinct `OCSPResponse` structures.
    ocsp_responses: Vec<OwnedOcspResponse>,
    /// Distinct CRLs.
    crls: Vec<OwnedCrl>,
    /// The SHA-256 of every item held, so each is held once.
    seen: HashSet<[u8; SHA256_LEN]>,
}

/// The certification path above a judged certificate, its issuer
/// first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificationPath {
    /// A path ends in an anchor of the requested role granted at the
    /// validation time, the judged certificate is valid then and fit
    /// for the role, and every certificate below the anchor is valid
    /// then: the best such path, the anchor last. Empty when the judged
    /// certificate is itself the anchor.
    Anchored(Vec<OwnedCert>),
    /// No such path: the certificates as far as verifiable issuers in
    /// the evidence reach, or, when the judged certificate itself is
    /// not valid or not fit, the path to the anchor it would have had.
    /// Empty when nothing in the evidence issued it.
    Partial(Vec<OwnedCert>),
}

impl CertificationPath {
    /// Whether the path is anchored.
    #[must_use]
    pub const fn is_anchored(&self) -> bool {
        matches!(self, Self::Anchored(_))
    }

    /// The certificates, the judged certificate's issuer first.
    #[must_use]
    pub fn certificates(&self) -> &[OwnedCert] {
        match self {
            Self::Anchored(certificates) | Self::Partial(certificates) => certificates,
        }
    }
}

/// What the pool says about one certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerdict {
    /// The path above the judged certificate, anchored or partial.
    pub path: CertificationPath,
    /// The revocation status of the anchored path, or of the judged
    /// certificate alone against its issuer when there is no path.
    pub revocation: Revocation,
    /// The compromise that decided `revocation`, naming the certificate
    /// it was found on: one of the reported path, or one carrying the
    /// same key on another anchored path. `None` when no compromise
    /// decided it.
    pub compromise: Option<CompromisedKey>,
    /// The search for anchored paths spent every one of its
    /// `MAX_PATH_SEARCH_VERIFICATIONS` signature verifications and
    /// may have stopped before a path it would otherwise have found:
    /// the evidence held far more verifiable issuers than any
    /// legitimate document carries. Never set by a search that ended
    /// on its own.
    pub search_exhausted: bool,
}

/// The revocation status the evidence establishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    /// A verified answer says good; `at` is the latest evidence time:
    /// the OCSP `producedAt` or the CRL `thisUpdate`.
    Good {
        /// The evidence time.
        at: DateTime,
    },
    /// A verified answer says revoked; `at` is the revocation time
    /// and `reason` the `CRLReason`, from the CRL entry or the OCSP
    /// `revokedInfo`. Of several revocations a compromise is reported
    /// first, then the earliest.
    Revoked {
        /// The revocation time.
        at: DateTime,
        /// The `CRLReason`, when the evidence gives one.
        reason: Option<CrlReason>,
    },
    /// No verified answer speaks for the validation time.
    Unavailable,
}

impl Revocation {
    /// Whether the revocation invalidates what was signed before
    /// `proof_of_existence`: a revocation at or before it, any
    /// revocation when there is no proof, and a key, CA or attribute
    /// authority compromise whatever its time, since a compromised key
    /// proves nothing about when it signed (`ETSI EN 319 102-1` clause
    /// 5.6.2, past certificate validation).
    #[must_use]
    pub fn revoked_before(self, proof_of_existence: Option<DateTime>) -> bool {
        match self {
            Self::Revoked { at, reason } => {
                reason.is_some_and(is_compromise)
                    || proof_of_existence.is_none_or(|proof| at <= proof)
            }
            Self::Good { .. } | Self::Unavailable => false,
        }
    }

    /// How a relying party ranks the status among the paths that reach
    /// an anchor and carry no compromised key: good first, then
    /// unavailable, then revoked, the latest revocation before the
    /// rest. A compromise never reaches the ranking: [`judge`] revokes
    /// every path carrying the compromised key before it ranks.
    fn preference(self) -> (u8, Option<DateTime>) {
        match self {
            Self::Good { at } => (PREFER_GOOD, Some(at)),
            Self::Unavailable => (PREFER_UNAVAILABLE, None),
            Self::Revoked { at, .. } => (PREFER_REVOKED, Some(at)),
        }
    }
}

/// A compromise revocation found on one certificate of an anchored
/// path. The revocation says the key is compromised (RFC 5280
/// sec.5.3.1), and a compromised key proves nothing about when it
/// signed (`ETSI EN 319 102-1` clause 5.6.2), so it revokes every
/// anchored path through a certificate carrying the same subject public
/// key, the cross-certificates that carry it under other issuers
/// included, whatever those paths' own answers say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompromisedKey {
    /// The certificate the compromise revocation was found on.
    certificate: OwnedCert,
    /// The revocation time.
    at: DateTime,
    /// The reason; always one [`is_compromise`] recognises.
    reason: CrlReason,
}

impl CompromisedKey {
    /// The compromise `revocation` reports about `certificate`, when
    /// it is one.
    fn found(certificate: &OwnedCert, revocation: Revocation) -> Option<Self> {
        match revocation {
            Revocation::Revoked {
                at,
                reason: Some(reason),
            } if is_compromise(reason) => Some(Self {
                certificate: certificate.clone(),
                at,
                reason,
            }),
            Revocation::Revoked { .. } | Revocation::Good { .. } | Revocation::Unavailable => None,
        }
    }

    /// The certificate the compromise revocation was found on.
    #[must_use]
    pub const fn certificate(&self) -> &OwnedCert {
        &self.certificate
    }

    /// The revocation time.
    #[must_use]
    pub const fn at(&self) -> DateTime {
        self.at
    }

    /// The compromise reason.
    #[must_use]
    pub const fn reason(&self) -> CrlReason {
        self.reason
    }

    /// The status it imposes on every path carrying its key.
    const fn revocation(&self) -> Revocation {
        Revocation::Revoked {
            at: self.at,
            reason: Some(self.reason),
        }
    }

    /// Whether a certificate of `path` carries the compromised key: the
    /// same `SubjectPublicKeyInfo`, byte for byte.
    fn shares_key_with(&self, path: &[OwnedCert]) -> bool {
        let key = self.certificate.view().spki.as_der();
        path.iter()
            .any(|certificate| certificate.view().spki.as_der() == key)
    }

    /// Of two compromises, the one to report: the earlier.
    fn graver(self, other: Self) -> Self {
        if other.at < self.at { other } else { self }
    }
}

/// One anchored path with the revocation status of each certificate
/// below its anchor.
struct JudgedPath<'a> {
    /// The path, the judged certificate first and the anchor last.
    path: &'a [OwnedCert],
    /// The status of each certificate below the anchor, the judged
    /// certificate's first, each against its issuer.
    steps: Vec<Revocation>,
}

impl JudgedPath<'_> {
    /// The status of the path as a whole ([`path_status`]).
    fn status(&self) -> Revocation {
        path_status(&self.steps)
    }

    /// Every compromise found on the path.
    fn compromises(&self) -> impl Iterator<Item = CompromisedKey> + '_ {
        self.path
            .iter()
            .zip(&self.steps)
            .filter_map(|(certificate, step)| CompromisedKey::found(certificate, *step))
    }

    /// Whether a certificate of the path carries `compromised`'s key.
    fn carries(&self, compromised: &CompromisedKey) -> bool {
        compromised.shares_key_with(self.path)
    }

    /// Whether `compromised` was found on this path's own certificate.
    fn holds(&self, compromised: &CompromisedKey) -> bool {
        self.path
            .iter()
            .any(|certificate| certificate.as_der() == compromised.certificate.as_der())
    }
}

/// Rank of a good status in [`Revocation::preference`].
const PREFER_GOOD: u8 = 2;
/// Rank of an unavailable status.
const PREFER_UNAVAILABLE: u8 = 1;
/// Rank of a revoked status.
const PREFER_REVOKED: u8 = 0;

/// Whether `reason` names a compromised key (RFC 5280 sec.5.3.1).
const fn is_compromise(reason: CrlReason) -> bool {
    matches!(
        reason,
        CrlReason::KeyCompromise | CrlReason::CaCompromise | CrlReason::AaCompromise
    )
}

/// Of two revocations, the one to report: a compromise before any
/// other, then the earlier.
pub(crate) fn graver(
    known: Option<(DateTime, Option<CrlReason>)>,
    at: DateTime,
    reason: Option<CrlReason>,
) -> (DateTime, Option<CrlReason>) {
    let Some((known_at, known_reason)) = known else {
        return (at, reason);
    };
    let compromise = reason.is_some_and(is_compromise);
    let known_compromise = known_reason.is_some_and(is_compromise);
    match (known_compromise, compromise) {
        (false, true) => (at, reason),
        (true, false) => (known_at, known_reason),
        _ if at < known_at => (at, reason),
        _ => (known_at, known_reason),
    }
}

/// A verified revocation answer that applies to one certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// Good, with the evidence time.
    Good(DateTime),
    /// Revoked, at this time, for this reason.
    Revoked(DateTime, Option<CrlReason>),
}

impl MaterialPool {
    /// An empty pool.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add the certificates, OCSP responses and CRLs of `material`.
    pub fn add_material(&mut self, material: &ValidationMaterial) {
        self.add_certificate_ders(&material.certificates);
        for der in &material.ocsp_responses {
            if !self.held(der)
                && let Ok(response) = OwnedOcspResponse::from_der(der)
            {
                self.hold(der);
                self.ocsp_responses.push(response);
            }
        }
        for der in &material.crls {
            if !self.held(der)
                && let Ok(crl) = OwnedCrl::from_der(der)
            {
                self.hold(der);
                self.crls.push(crl);
            }
        }
    }

    /// Add DER certificates.
    pub fn add_certificate_ders(&mut self, ders: &[Vec<u8>]) {
        for der in ders {
            if !self.held(der)
                && let Ok(certificate) = OwnedCert::from_der(der)
            {
                self.add_certificate(certificate);
            }
        }
    }

    /// Add one parsed certificate.
    pub fn add_certificate(&mut self, certificate: OwnedCert) {
        if !self.held(certificate.as_der()) {
            self.hold(certificate.as_der());
            self.certificates.push(certificate);
        }
    }

    /// Whether an item with the DER `der` is already held.
    fn held(&self, der: &[u8]) -> bool {
        self.seen.contains(Sha256::of(der).as_bytes())
    }

    /// Record that an item with the DER `der`, which parsed, is held.
    fn hold(&mut self, der: &[u8]) {
        self.seen.insert(*Sha256::of(der).as_bytes());
    }

    /// Add every anchor's certificate, so a document need not carry
    /// the anchor it chains to.
    pub fn add_anchors(&mut self, anchors: &TrustAnchors) {
        for anchor in anchors.anchors() {
            self.add_certificate(anchor.certificate.clone());
        }
    }

    /// The pool certificates that issued `child`: the name chains and
    /// the signature verifies, and the candidate is either an anchor
    /// for `role` at `at` or a CA valid at `at` allowed to issue with
    /// `intermediates_below` CA certificates between it and the end
    /// entity.
    ///
    /// Each signature verification is paid from `budget`; a candidate
    /// the budget cannot pay for is no issuer.
    fn issuers_of(
        &self,
        child: Certificate<'_>,
        step: &Step<'_>,
        budget: &mut SearchBudget,
    ) -> Vec<&OwnedCert> {
        self.certificates
            .iter()
            .filter(|candidate| {
                let view = candidate.view();
                view.raw_der != child.raw_der
                    && view.subject == child.issuer
                    && (step.anchors.is_anchor(view, step.role, step.at)
                        || (valid_at(view, step.at)
                            && may_issue(view, step.role, step.intermediates_below)))
                    && budget.spend()
                    && child.verify_signed_by(view).is_ok()
            })
            .collect()
    }

    /// The path above `certificate` as far as it goes without reaching
    /// an anchor: at each step the first pool certificate that
    /// verifiably issued the one below and is not yet on the path, up to
    /// [`MAX_PATH_DEPTH`] certificates and
    /// [`MAX_PATH_SEARCH_VERIFICATIONS`] signature verifications.
    fn partial_path(&self, certificate: &OwnedCert, step: &Step<'_>) -> Vec<OwnedCert> {
        let mut budget = SearchBudget::new();
        let mut path: Vec<OwnedCert> = Vec::new();
        let mut top = certificate.clone();
        while path.len() < MAX_PATH_DEPTH {
            let below = Step {
                intermediates_below: path.len(),
                ..*step
            };
            let Some(issuer) = self
                .issuers_of(top.view(), &below, &mut budget)
                .into_iter()
                .find(|issuer| {
                    issuer.as_der() != certificate.as_der()
                        && !path.iter().any(|seen| seen.as_der() == issuer.as_der())
                })
            else {
                break;
            };
            top = issuer.clone();
            path.push(top.clone());
        }
        path
    }

    /// Every path from the last certificate of `path` upward to an
    /// anchor, each running from the judged certificate to the anchor,
    /// appended to `found` until it holds [`MAX_ANCHORED_PATHS`].
    ///
    /// The search is depth first in pool order and pays every signature
    /// verification from `budget`. Once the budget is spent it expands
    /// no further, keeping the paths found so far: every one of them is
    /// verified whole, so a spent budget only leaves paths unfound, as
    /// if the evidence lacked them.
    fn anchored_paths(
        &self,
        anchors: &TrustAnchors,
        role: AnchorRole,
        at: DateTime,
        path: &mut Vec<OwnedCert>,
        found: &mut Vec<Vec<OwnedCert>>,
        budget: &mut SearchBudget,
    ) {
        if path.len() > MAX_PATH_DEPTH || found.len() >= MAX_ANCHORED_PATHS {
            return;
        }
        let Some(top) = path.last().cloned() else {
            return;
        };
        if path.len() > 1 && anchors.is_anchor(top.view(), role, at) {
            found.push(path.clone());
            return;
        }
        if budget.is_spent() {
            return;
        }
        let step = Step {
            anchors,
            role,
            at,
            intermediates_below: path.len().saturating_sub(1),
        };
        for issuer in self.issuers_of(top.view(), &step, budget) {
            if path.iter().any(|seen| seen.as_der() == issuer.as_der()) {
                continue;
            }
            path.push(issuer.clone());
            self.anchored_paths(anchors, role, at, path, found, budget);
            path.pop();
        }
    }

    /// The revocation status of `certificate` from every verified OCSP
    /// answer and every CRL `issuer` signed, weighed together: revoked
    /// when any says so, else good when any accepted answer says so.
    ///
    /// Every signature verification is paid from `budget`; past it the
    /// remaining answers are no answers. Pooled response signers come
    /// from `index`.
    fn revocation_of(
        &self,
        certificate: Certificate<'_>,
        issuer: Certificate<'_>,
        when: When,
        budget: &mut RevocationBudget,
        index: &ResponderIndex<'_>,
    ) -> Revocation {
        let mut answers = Vec::new();
        for response in &self.ocsp_responses {
            if budget.is_spent() {
                break;
            }
            if let Some(answer) =
                self.ocsp_answer(response, certificate, issuer, when, budget, index)
            {
                answers.push(answer);
            }
        }
        for crl in &self.crls {
            if budget.is_spent() {
                break;
            }
            if let Some(answer) = crl_answer(crl, certificate, issuer, when, budget) {
                answers.push(answer);
            }
        }
        strongest(answers.into_iter())
    }

    /// The anchored `path`, judged certificate first and anchor last,
    /// with every certificate below the anchor checked against its
    /// issuer (RFC 5280 sec.6.1.3 (a)(3)).
    ///
    /// Every revocation verification is paid from `budget`, and pooled
    /// response signers come from `index`.
    fn judge_path<'a>(
        &self,
        path: &'a [OwnedCert],
        when: When,
        budget: &mut RevocationBudget,
        index: &ResponderIndex<'_>,
    ) -> JudgedPath<'a> {
        let steps = path
            .windows(2)
            .filter_map(|step| {
                let [certificate, issuer] = step else {
                    return None;
                };
                Some(self.revocation_of(certificate.view(), issuer.view(), when, budget, index))
            })
            .collect();
        JudgedPath { path, steps }
    }

    /// What one OCSP response says about `certificate`, when its signer
    /// is `issuer` or a responder `issuer` delegated, and a good answer
    /// was current at `at`.
    ///
    /// Responses that carry no entry for `certificate` under `issuer`
    /// cost no verification; each signer tried for the rest is paid
    /// from `budget`, and past it the response is no answer. The
    /// issuer and the embedded certificates are matched by
    /// `ResponderID` directly, the pooled signers through `index`,
    /// which holds the same matches in pool order. The entries name
    /// certificates under `issuer`, not under the signer, so the first
    /// signer that verifies decides.
    fn ocsp_answer(
        &self,
        response: &OwnedOcspResponse,
        certificate: Certificate<'_>,
        issuer: Certificate<'_>,
        when: When,
        budget: &mut RevocationBudget,
        index: &ResponderIndex<'_>,
    ) -> Option<Answer> {
        let view = response.view();
        if view.status != OcspResponseStatus::Successful {
            return None;
        }
        let basic = view.basic.as_ref()?;
        if !basic.carries_status_for(certificate, issuer) {
            return None;
        }
        let embedded = basic
            .embedded_cert_ders
            .iter()
            .filter_map(|der| Certificate::from_der(der).ok());
        let direct = core::iter::once(issuer)
            .chain(embedded)
            .filter(|candidate| basic.responder_id.matches_certificate(*candidate));
        let pooled = index.matching(basic.responder_id).iter().copied();
        for candidate in direct.chain(pooled) {
            if !budget.spend() {
                break;
            }
            let Ok(verified) = VerifiedOcspResponse::verify(basic, candidate, issuer) else {
                continue;
            };
            let single = verified.response_for(certificate)?;
            if is_post_dated(single.this_update, when.now) {
                return None;
            }
            return match single.status {
                CertStatus::Revoked { revoked_at, reason } => {
                    Some(Answer::Revoked(revoked_at, reason))
                }
                CertStatus::Good => {
                    accepted_window(certificate, single.this_update, single.next_update, when)
                        .then_some(Answer::Good(basic.produced_at))
                }
                CertStatus::Unknown => None,
            };
        }
        None
    }
}

/// What one path-building step consults.
struct Step<'a> {
    /// The anchors.
    anchors: &'a TrustAnchors,
    /// The role the path must end in.
    role: AnchorRole,
    /// The validation time.
    at: DateTime,
    /// CA certificates between the next issuer and the end entity.
    intermediates_below: usize,
}

/// The signature verifications a path search may still spend, from
/// [`MAX_PATH_SEARCH_VERIFICATIONS`].
#[derive(Debug)]
struct SearchBudget {
    /// Verifications left.
    remaining: usize,
}

impl SearchBudget {
    /// A full budget.
    const fn new() -> Self {
        Self {
            remaining: MAX_PATH_SEARCH_VERIFICATIONS,
        }
    }

    /// Pay for one verification; `false`, paying nothing, when the
    /// budget is spent.
    const fn spend(&mut self) -> bool {
        let Some(remaining) = self.remaining.checked_sub(1) else {
            return false;
        };
        self.remaining = remaining;
        true
    }

    /// Whether no verification is left.
    const fn is_spent(&self) -> bool {
        self.remaining == 0
    }

    /// The verifications paid so far.
    #[cfg(test)]
    const fn spent(&self) -> usize {
        MAX_PATH_SEARCH_VERIFICATIONS - self.remaining
    }
}

/// The answer checks a judgement may still spend, from
/// [`MAX_REVOCATION_VERIFICATIONS`].
#[derive(Debug)]
struct RevocationBudget {
    /// Checks left.
    remaining: usize,
}

impl RevocationBudget {
    /// A full budget.
    const fn new() -> Self {
        Self {
            remaining: MAX_REVOCATION_VERIFICATIONS,
        }
    }

    /// Pay for one answer's check; `false`, paying nothing, when the
    /// budget is spent.
    const fn spend(&mut self) -> bool {
        let Some(remaining) = self.remaining.checked_sub(1) else {
            return false;
        };
        self.remaining = remaining;
        true
    }

    /// Whether no check is left.
    const fn is_spent(&self) -> bool {
        self.remaining == 0
    }

    /// The checks paid so far.
    #[cfg(test)]
    const fn spent(&self) -> usize {
        MAX_REVOCATION_VERIFICATIONS - self.remaining
    }
}

/// The pool certificates indexed by the `ResponderID`s that select
/// them, built once per judgement: finding a response's pooled signers
/// is a lookup, not a scan that re-parses every pooled certificate —
/// and hashes every key for `byKey` — per response per step.
struct ResponderIndex<'a> {
    /// Pooled certificates by encoded subject name, in pool order.
    by_name: HashMap<&'a [u8], Vec<Certificate<'a>>>,
    /// Pooled certificates by responder key hash, in pool order.
    by_key: HashMap<ResponderKeyHash, Vec<Certificate<'a>>>,
}

impl<'a> ResponderIndex<'a> {
    /// Every pool certificate under both its identities.
    fn of_pool(pool: &'a MaterialPool) -> Self {
        let mut by_name: HashMap<&'a [u8], Vec<Certificate<'a>>> = HashMap::new();
        let mut by_key: HashMap<ResponderKeyHash, Vec<Certificate<'a>>> = HashMap::new();
        for certificate in &pool.certificates {
            let view = certificate.view();
            by_name.entry(view.subject.as_der()).or_default().push(view);
            by_key
                .entry(ResponderKeyHash::from_subject_public_key(&view.spki))
                .or_default()
                .push(view);
        }
        Self { by_name, by_key }
    }

    /// The pooled certificates `id` selects, in pool order: the same
    /// matches a scan with [`ResponderId::matches_certificate`] finds.
    fn matching(&self, id: ResponderId<'_>) -> &[Certificate<'a>] {
        match id {
            ResponderId::ByName(name) => self.by_name.get(name.as_der()).map_or(&[], Vec::as_slice),
            ResponderId::ByKey(hash) => self.by_key.get(&hash).map_or(&[], Vec::as_slice),
        }
    }
}

/// The two instants a judgement consults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct When {
    /// The validation time: what the chain and the revocation are
    /// judged at.
    pub at: DateTime,
    /// The verifier's clock: no evidence dated later than this, beyond
    /// five minutes of clock skew, is accepted.
    pub now: DateTime,
}

/// How far an answer may be dated ahead of the verifier's clock before
/// it is treated as post-dated rather than merely skewed: the
/// allowance validators conventionally give between two machines.
pub(crate) const MAX_CLOCK_SKEW: core::time::Duration = core::time::Duration::from_mins(5);

/// Most anchored paths judged for one certificate; RFC 5280 sec.6
/// accepts any valid path, and a real one has a handful at most.
const MAX_ANCHORED_PATHS: usize = 16;

/// Most signature verifications one path search spends: the search
/// for anchored paths, and apart from it the partial path. The pool is
/// filled from the document, so its issuer graph is the document's to
/// choose: certificates that share a name and a key all issue one
/// another, and the paths through them grow factorially with their
/// number. Each certificate a path climbs to costs one verification
/// that succeeds, so the budget pays for [`MAX_ANCHORED_PATHS`] paths
/// of [`MAX_PATH_DEPTH`] certificates each, sharing nothing; a FINEID
/// path, signer, intermediate, root, costs two.
const MAX_PATH_SEARCH_VERIFICATIONS: usize = MAX_ANCHORED_PATHS * MAX_PATH_DEPTH;

/// Most revocation answers one judgement checks signatures for. The
/// pool is filled from the document, so the answers are the document's
/// to choose: responses that name the judged certificate but are
/// signed by another key are each tried against every certificate the
/// `ResponderID` selects, multiplying responses by signers at every
/// step. One unit of budget pays for one answer — an OCSP response
/// signature with its delegation check, or one CRL signature — and the
/// budget pays for [`MAX_ANCHORED_PATHS`] paths of [`MAX_PATH_DEPTH`]
/// certificates each, every step checking one OCSP answer and one CRL
/// and sharing nothing; a FINEID judgement, signer and intermediate,
/// costs a few units. Answers past the budget are no answers, as if
/// the evidence lacked them.
const MAX_REVOCATION_VERIFICATIONS: usize = MAX_ANCHORED_PATHS * MAX_PATH_DEPTH * 2;

/// Judge `certificate` against `pool` and `anchors` for `role` at the
/// validation time `when.at`.
///
/// `path` is reported whenever a pool certificate verifiably issued the
/// certificate, anchored or not; `anchored` additionally needs the
/// certificate valid at `at`, fit for the role, and a path ending in an
/// anchor for `role` granted at `at`. Every anchored path is judged. A
/// compromise revocation found on any certificate of any of them is
/// decisive across paths: every path through a certificate carrying the
/// same subject public key is revoked by it, whatever its own answers
/// said, and the verdict names the certificate it was found on
/// ([`ChainVerdict::compromise`]); when every path is, the one the
/// compromise was found on is reported. Of the paths that remain the
/// best revocation status is kept (RFC 5280 sec.6 accepts any valid
/// path): good, then unavailable, then revoked. A revocation of a
/// certificate on no path found is not consulted. The search keeps at
/// most `MAX_ANCHORED_PATHS` paths and spends at most
/// `MAX_PATH_SEARCH_VERIFICATIONS` signature verifications, and the
/// partial path as many again; a spent budget leaves paths unfound and
/// never anchors one the evidence does not verify. Revocation answers
/// are screened for relevance before any signature is verified, and
/// checking them spends at most `MAX_REVOCATION_VERIFICATIONS` units
/// of budget per judgement; past that the remaining answers are no
/// answers, as if the evidence lacked them. A certificate that
/// is itself such an anchor is anchored by its granted period alone, with
/// nothing below it to check for revocation. Without an anchored path
/// only the certificate is checked, against the first issuer of the
/// partial path. The status is [`Revocation::Unavailable`] without an
/// issuer: no unverified answer is ever reported.
///
/// A document signer, judged for [`AnchorRole::CertificateIssuing`],
/// is fit when it is no CA, its Key Usage, when present, asserts
/// `digitalSignature` or `nonRepudiation`, and it carries no critical
/// extension this verifier does not process (RFC 5280 sec.4.2.1.3,
/// sec.4.2.1.9, sec.6.1.4 (m)). A time-stamping signer's profile is
/// checked where its token is ([`crate::timestamp`]).
#[must_use]
pub fn judge(
    certificate: &OwnedCert,
    pool: &MaterialPool,
    anchors: &TrustAnchors,
    role: AnchorRole,
    when: When,
) -> ChainVerdict {
    let view = certificate.view();
    let at = when.at;
    if anchors.is_anchor(view, role, at) {
        let path = if valid_at(view, at) {
            CertificationPath::Anchored(Vec::new())
        } else {
            CertificationPath::Partial(Vec::new())
        };
        return ChainVerdict {
            path,
            revocation: Revocation::Unavailable,
            compromise: None,
            search_exhausted: false,
        };
    }
    let fit = match role {
        AnchorRole::CertificateIssuing => fit_to_sign(view),
        AnchorRole::TimeStamping => true,
    };
    let step = Step {
        anchors,
        role,
        at,
        intermediates_below: 0,
    };
    let mut paths = Vec::new();
    let mut path = vec![certificate.clone()];
    let mut budget = SearchBudget::new();
    pool.anchored_paths(anchors, role, at, &mut path, &mut paths, &mut budget);
    let search_exhausted = budget.is_spent();
    let mut revocation_budget = RevocationBudget::new();
    let responders = ResponderIndex::of_pool(pool);
    let judged: Vec<JudgedPath<'_>> = paths
        .iter()
        .map(|path| pool.judge_path(path, when, &mut revocation_budget, &responders))
        .collect();
    let compromised: Vec<CompromisedKey> =
        judged.iter().flat_map(JudgedPath::compromises).collect();
    let best = judged
        .iter()
        .filter(|path| !compromised.iter().any(|key| path.carries(key)))
        .map(|path| (path.path, path.status(), None))
        .max_by_key(|(_, revocation, _)| revocation.preference())
        .or_else(|| {
            // Every path carries a compromised key: the gravest
            // compromise, on the path it was found on.
            let compromise = compromised.into_iter().reduce(CompromisedKey::graver)?;
            let path = judged.iter().find(|path| path.holds(&compromise))?;
            Some((path.path, compromise.revocation(), Some(compromise)))
        });
    let found = best.is_some();
    let (path, revocation, compromise) = match best {
        Some((path, revocation, compromise)) => (
            path.get(1..).unwrap_or_default().to_vec(),
            revocation,
            compromise,
        ),
        None => {
            let path = pool.partial_path(certificate, &step);
            let revocation = path.first().map_or(Revocation::Unavailable, |issuer| {
                pool.revocation_of(
                    view,
                    issuer.view(),
                    when,
                    &mut revocation_budget,
                    &responders,
                )
            });
            (path, revocation, None)
        }
    };
    let anchored = valid_at(view, at) && fit && found;
    ChainVerdict {
        path: if anchored {
            CertificationPath::Anchored(path)
        } else {
            CertificationPath::Partial(path)
        },
        revocation,
        compromise,
        search_exhausted,
    }
}

/// Whether `certificate` may sign documents: no CA, a Key Usage that
/// asserts `digitalSignature` or `nonRepudiation` (RFC 5280 §4.2.1.3;
/// EN 319 412-2 §4.3.2), an Extended Key Usage that permits document
/// signing when present (RFC 5280 §4.2.1.12), and only critical extensions
/// this verifier processes.
fn fit_to_sign(certificate: Certificate<'_>) -> bool {
    certificate.extensions.is_some_and(|extensions| {
        path_extension_profile(extensions).is_ok_and(|profile| {
            !profile.basic_constraints.ca
                && profile.key_usage.is_some_and(|usage| {
                    usage.key_usage.digital_signature || usage.key_usage.non_repudiation
                })
                && profile
                    .extended_key_usage
                    .is_none_or(|eku| eku.fit_for_document_signing())
        })
    })
}

/// What one CRL says about `certificate`, when `issuer` signed it and a
/// good answer was current at `at`.
///
/// Lists that cannot speak for `certificate` cost no verification;
/// the signature check for the rest is paid from `budget`, and past it
/// the list is no answer.
fn crl_answer(
    crl: &OwnedCrl,
    certificate: Certificate<'_>,
    issuer: Certificate<'_>,
    when: When,
    budget: &mut RevocationBudget,
) -> Option<Answer> {
    let view = crl.view();
    if view.issuer != issuer.subject {
        return None;
    }
    if !crl_speaks_for(&view, certificate, when) {
        return None;
    }
    if !budget.spend() {
        return None;
    }
    if is_post_dated(view.this_update, when.now) {
        return None;
    }
    let verified = VerifiedCrl::verify(&view, issuer).ok()?;
    // Read at the CRL's own `thisUpdate`, where it is never stale; the
    // acceptance window is applied below.
    match check_against_crl(certificate, &verified, view.this_update) {
        RevocationStatus::Good => {
            accepted_window(certificate, view.this_update, view.next_update, when)
                .then_some(Answer::Good(view.this_update))
        }
        RevocationStatus::Revoked {
            at: revoked,
            reason,
        } => Some(Answer::Revoked(revoked, reason)),
        RevocationStatus::Inapplicable(_)
        | RevocationStatus::Stale
        | RevocationStatus::NotYetValid
        | RevocationStatus::Unknown => None,
    }
}

/// Whether `crl` can speak for `certificate`: it names the
/// certificate's issuer, is not post-dated past the verifier's clock,
/// is not stale at its own `thisUpdate`, and either lists the serial,
/// so a revocation counts whatever the window, or a good answer from
/// it would be current at `at`. The cheap, unverified relevance
/// screening [`crl_answer`] applies before it spends a signature
/// verification; it decides where verification effort goes, so the
/// budget is spent on answers that could count.
fn crl_speaks_for(crl: &Crl<'_>, certificate: Certificate<'_>, when: When) -> bool {
    crl.issuer == certificate.issuer
        && !is_post_dated(crl.this_update, when.now)
        && crl.next_update.is_none_or(|next| crl.this_update <= next)
        && (crl.find_serial(&certificate.serial()).is_some()
            || accepted_window(certificate, crl.this_update, crl.next_update, when))
}

/// Whether revocation evidence with `this_update` is dated later than
/// the verifier's clock beyond [`MAX_CLOCK_SKEW`].
fn is_post_dated(this_update: DateTime, now: DateTime) -> bool {
    this_update.unix_duration() > now.unix_duration().saturating_add(MAX_CLOCK_SKEW)
}

/// Whether a good answer with this window speaks for `certificate` at
/// `at`: its window `thisUpdate..=nextUpdate` contains `at` (with
/// `nextUpdate` absent the window is `thisUpdate` alone), or it was
/// issued at or after `at` while the certificate was still valid
/// (`thisUpdate <= notAfter`). The second case is evidence gathered
/// after signing, which a level-LT document embeds; it shows the
/// certificate was not revoked when the signature already existed
/// (`ETSI EN 319 102-1` clauses 5.2.5 and 5.6.2). An answer dated
/// later than the verifier's clock, beyond [`MAX_CLOCK_SKEW`], speaks
/// for nothing.
fn accepted_window(
    certificate: Certificate<'_>,
    this_update: DateTime,
    next_update: Option<DateTime>,
    when: When,
) -> bool {
    let at = when.at;
    let post_dated = is_post_dated(this_update, when.now);
    let contains_at = this_update <= at && at <= next_update.unwrap_or(this_update);
    let issued_after_at = at <= this_update && this_update <= certificate.not_after;
    !post_dated && (contains_at || issued_after_at)
}

/// The status of a path from the statuses of its certificates below
/// the anchor, the judged certificate's first: revoked when any is, a
/// compromise or else the earliest revocation reported; else
/// unavailable when any is unanswered; else the judged certificate's
/// good answer.
fn path_status(steps: &[Revocation]) -> Revocation {
    let mut revoked: Option<(DateTime, Option<CrlReason>)> = None;
    let mut unanswered = false;
    for step in steps {
        match *step {
            Revocation::Revoked { at, reason } => revoked = Some(graver(revoked, at, reason)),
            Revocation::Unavailable => unanswered = true,
            Revocation::Good { .. } => {}
        }
    }
    match (revoked, unanswered) {
        (Some((at, reason)), _) => Revocation::Revoked { at, reason },
        (None, true) => Revocation::Unavailable,
        (None, false) => steps.first().copied().unwrap_or(Revocation::Unavailable),
    }
}

/// A revoked answer outweighs any good one, a compromise or else the
/// earliest revocation reported; among good answers the latest evidence
/// time is.
fn strongest(answers: impl Iterator<Item = Answer>) -> Revocation {
    let mut good: Option<DateTime> = None;
    let mut revoked: Option<(DateTime, Option<CrlReason>)> = None;
    for answer in answers {
        match answer {
            Answer::Revoked(at, reason) => revoked = Some(graver(revoked, at, reason)),
            Answer::Good(at) => good = Some(good.map_or(at, |known| known.max(at))),
        }
    }
    match (revoked, good) {
        (Some((at, reason)), _) => Revocation::Revoked { at, reason },
        (None, Some(at)) => Revocation::Good { at },
        (None, None) => Revocation::Unavailable,
    }
}

/// Whether `at` lies inside the certificate's validity window (RFC 5280
/// sec.4.1.2.5, both ends inclusive).
fn valid_at(certificate: Certificate<'_>, at: DateTime) -> bool {
    certificate.not_before <= at && at <= certificate.not_after
}

/// Whether the certificate may issue a certificate with
/// `intermediates_below` CA certificates between it and the end entity
/// (RFC 5280 sec.6.1.4 (k), (l), (n)).
fn may_issue(certificate: Certificate<'_>, role: AnchorRole, intermediates_below: usize) -> bool {
    let Some(extensions) = certificate.extensions else {
        return false;
    };
    let Ok(profile) = path_extension_profile(extensions) else {
        return false;
    };
    let constraints = profile.basic_constraints;
    let eku_permitted = match role {
        AnchorRole::CertificateIssuing => profile
            .extended_key_usage
            .is_none_or(|eku| eku.fit_for_document_signing()),
        AnchorRole::TimeStamping => profile
            .extended_key_usage
            .is_none_or(|eku| eku.permits_time_stamping()),
    };
    constraints.present
        && constraints.ca
        && !profile.name_constraints_present
        && profile
            .key_usage
            .is_none_or(|usage| usage.key_usage.key_cert_sign)
        && eku_permitted
        && constraints.path_len.is_none_or(|limit| {
            usize::try_from(limit).is_ok_and(|limit| intermediates_below <= limit)
        })
}

#[cfg(test)]
mod tests;
