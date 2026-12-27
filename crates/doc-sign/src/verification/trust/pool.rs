// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Validation material pool, OCSP responder index and certificate judgement.

use super::anchors::{AnchorRole, TrustAnchors};
use super::path::{SearchBudget, Step, fit_to_sign, valid_at};
use super::revocation::RevocationBudget;
use super::verdict::{
    CertificationPath, ChainVerdict, CompromisedKey, JudgedPath, Revocation, When,
};
use crate::crl::OwnedCrl;
use crate::ocsp::{OwnedOcspResponse, ResponderId, ResponderKeyHash};
use crate::validation::ValidationMaterial;
use refineid_cms::x509::{Certificate, OwnedCert};
use refineid_digest::{SHA256_LEN, Sha256};
use std::collections::{HashMap, HashSet};

/// Certificates, OCSP responses and CRLs gathered from a document and
/// its anchors, each parsed once and held once.
///
/// Entries that do not parse are left out: the pool is evidence, and
/// an unreadable item proves nothing.
#[derive(Debug, Clone, Default)]
pub struct MaterialPool {
    /// Distinct certificates.
    pub(super) certificates: Vec<OwnedCert>,
    /// Distinct `OCSPResponse` structures.
    pub(super) ocsp_responses: Vec<OwnedOcspResponse>,
    /// Distinct CRLs.
    pub(super) crls: Vec<OwnedCrl>,
    /// The SHA-256 of every item held, so each is held once.
    seen: HashSet<[u8; SHA256_LEN]>,
}

impl MaterialPool {
    /// An empty pool.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Merge parsed evidence without decoding a second time.
    pub(in crate::verification) fn include(&mut self, other: &Self) {
        for certificate in &other.certificates {
            self.add_certificate(certificate.clone());
        }
        for response in &other.ocsp_responses {
            if !self.held(response.as_der()) {
                self.hold(response.as_der());
                self.ocsp_responses.push(response.clone());
            }
        }
        for crl in &other.crls {
            if !self.held(crl.as_der()) {
                self.hold(crl.as_der());
                self.crls.push(crl.clone());
            }
        }
    }

    /// Check only this store's status values against the already selected path.
    /// Additional certificates are usable only when the signature itself
    /// contains them. No second path search or network fallback is permitted.
    pub(in crate::verification) fn answers(
        &self,
        signer: &OwnedCert,
        chain: &CertificationPath,
        embedded: Option<&Self>,
        when: When,
    ) -> Revocation {
        let CertificationPath::Anchored(issuers) = chain else {
            return Revocation::Unavailable;
        };
        let Some((_, intermediates)) = issuers.split_last() else {
            return Revocation::Unavailable;
        };
        if self.ocsp_responses.is_empty() && self.crls.is_empty() {
            return Revocation::Unavailable;
        }
        let complete = intermediates.iter().all(|issuer| {
            self.certificates.contains(issuer)
                || embedded.is_some_and(|cms| cms.certificates.contains(issuer))
        });
        let path: Vec<_> = core::iter::once(signer).chain(issuers).cloned().collect();
        let mut answers = self.clone();
        if let Some(extra) = embedded {
            for certificate in &extra.certificates {
                answers.add_certificate(certificate.clone());
            }
        }
        for certificate in &path {
            answers.add_certificate(certificate.clone());
        }
        let responders = ResponderIndex::of_pool(&answers);
        let mut budget = RevocationBudget::new();
        // A missing retained intermediate rules out positive evidence,
        // but must not hide a verified revocation on the selected path.
        match answers
            .judge_path(&path, when, &mut budget, &responders)
            .status()
        {
            Revocation::Good { .. } if !complete => Revocation::Unavailable,
            status => status,
        }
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
        let der = certificate.to_der();
        if !self.held(&der) {
            self.hold(&der);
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
            self.add_certificate(anchor.certificate().clone());
        }
    }
}

/// The pool certificates indexed by the `ResponderID`s that select
/// them, built once per judgement: finding a response's pooled signers
/// is a lookup, not a scan that re-parses every pooled certificate —
/// and hashes every key for `byKey` — per response per step.
pub(super) struct ResponderIndex<'a> {
    /// Pooled certificates by encoded subject name, in pool order.
    by_name: HashMap<std::borrow::Cow<'a, [u8]>, Vec<Certificate<'a>>>,
    /// Pooled certificates by responder key hash, in pool order.
    by_key: HashMap<ResponderKeyHash, Vec<Certificate<'a>>>,
}

impl<'a> ResponderIndex<'a> {
    /// Every pool certificate under both its identities.
    pub(super) fn of_pool(pool: &'a MaterialPool) -> Self {
        let mut by_name: HashMap<std::borrow::Cow<'a, [u8]>, Vec<Certificate<'a>>> = HashMap::new();
        let mut by_key: HashMap<ResponderKeyHash, Vec<Certificate<'a>>> = HashMap::new();
        for certificate in &pool.certificates {
            let view = certificate.view();
            by_name.entry(view.subject.to_der()).or_default().push(view);
            by_key
                .entry(ResponderKeyHash::from_subject_public_key(&view.spki))
                .or_default()
                .push(view);
        }
        Self { by_name, by_key }
    }

    /// The pooled certificates `id` selects, in pool order: the same
    /// matches a scan with [`ResponderId::matches_certificate`] finds.
    pub(super) fn matching(&self, id: ResponderId<'_>) -> &[Certificate<'a>] {
        match id {
            ResponderId::ByName(name) => self
                .by_name
                .get(name.to_der().as_ref())
                .map_or(&[], Vec::as_slice),
            ResponderId::ByKey(hash) => self.by_key.get(&hash).map_or(&[], Vec::as_slice),
        }
    }
}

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
