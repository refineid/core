// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Certification path search, CA constraints and signer fitness.

use super::anchors::{AnchorRole, TrustAnchors};
use super::pool::MaterialPool;
use refineid_cms::x509::{Certificate, DateTime, OwnedCert, path_extension_profile};

/// Most certificates searched above the signer before a path is
/// abandoned. RFC 5280 sets no bound; a FINEID path is signer,
/// intermediate, root.
pub(super) const MAX_PATH_DEPTH: usize = 8;

/// Most anchored paths judged for one certificate; RFC 5280 sec.6
/// accepts any valid path, and a real one has a handful at most.
pub(super) const MAX_ANCHORED_PATHS: usize = 16;

/// Most signature verifications one path search spends: the search
/// for anchored paths, and apart from it the partial path. The pool is
/// filled from the document, so its issuer graph is the document's to
/// choose: certificates that share a name and a key all issue one
/// another, and the paths through them grow factorially with their
/// number. Each certificate a path climbs to costs one verification
/// that succeeds, so the budget pays for [`MAX_ANCHORED_PATHS`] paths
/// of [`MAX_PATH_DEPTH`] certificates each, sharing nothing; a FINEID
/// path, signer, intermediate, root, costs two.
pub(super) const MAX_PATH_SEARCH_VERIFICATIONS: usize = MAX_ANCHORED_PATHS * MAX_PATH_DEPTH;

/// What one path-building step consults.
pub(super) struct Step<'a> {
    /// The anchors.
    pub(super) anchors: &'a TrustAnchors,
    /// The role the path must end in.
    pub(super) role: AnchorRole,
    /// The validation time.
    pub(super) at: DateTime,
    /// CA certificates between the next issuer and the end entity.
    pub(super) intermediates_below: usize,
}

/// The signature verifications a path search may still spend, from
/// [`MAX_PATH_SEARCH_VERIFICATIONS`].
#[derive(Debug)]
pub(super) struct SearchBudget {
    /// Verifications left.
    remaining: usize,
}

impl SearchBudget {
    /// A full budget.
    pub(super) const fn new() -> Self {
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
    pub(super) const fn is_spent(&self) -> bool {
        self.remaining == 0
    }

    /// The verifications paid so far.
    #[cfg(test)]
    pub(super) const fn spent(&self) -> usize {
        MAX_PATH_SEARCH_VERIFICATIONS - self.remaining
    }
}

impl MaterialPool {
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
        child: &OwnedCert,
        step: &Step<'_>,
        budget: &mut SearchBudget,
    ) -> Vec<&OwnedCert> {
        self.certificates
            .iter()
            .filter(|candidate| {
                let view = candidate.view();
                let child_view = child.view();
                *candidate != child
                    && view.subject == child_view.issuer
                    && (step.anchors.is_anchor(view, step.role, step.at)
                        || (valid_at(view, step.at)
                            && may_issue(view, step.role, step.intermediates_below)))
                    && budget.spend()
                    && child_view.verify_signed_by(view).is_ok()
            })
            .collect()
    }

    /// The path above `certificate` as far as it goes without reaching
    /// an anchor: at each step the first pool certificate that
    /// verifiably issued the one below and is not yet on the path, up to
    /// [`MAX_PATH_DEPTH`] certificates and
    /// [`MAX_PATH_SEARCH_VERIFICATIONS`] signature verifications.
    pub(super) fn partial_path(&self, certificate: &OwnedCert, step: &Step<'_>) -> Vec<OwnedCert> {
        let mut budget = SearchBudget::new();
        let mut path: Vec<OwnedCert> = Vec::new();
        let mut top = certificate.clone();
        while path.len() < MAX_PATH_DEPTH {
            let below = Step {
                intermediates_below: path.len(),
                ..*step
            };
            let Some(issuer) = self
                .issuers_of(&top, &below, &mut budget)
                .into_iter()
                .find(|issuer| *issuer != certificate && !path.contains(issuer))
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
    pub(super) fn anchored_paths(
        &self,
        anchors: &TrustAnchors,
        role: AnchorRole,
        at: DateTime,
        path: &mut Vec<OwnedCert>,
        found: &mut Vec<Vec<OwnedCert>>,
        budget: &mut SearchBudget,
    ) {
        if path.len() > MAX_PATH_DEPTH.saturating_add(1) || found.len() >= MAX_ANCHORED_PATHS {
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
        for issuer in self.issuers_of(&top, &step, budget) {
            if path.contains(issuer) {
                continue;
            }
            path.push(issuer.clone());
            self.anchored_paths(anchors, role, at, path, found, budget);
            path.pop();
        }
    }
}

/// Whether `certificate` may sign documents: no CA, a Key Usage that
/// asserts `digitalSignature` or `nonRepudiation` (RFC 5280 §4.2.1.3;
/// EN 319 412-2 §4.3.2), an Extended Key Usage that permits document
/// signing when present (RFC 5280 §4.2.1.12), and only critical extensions
/// this verifier processes.
pub(super) fn fit_to_sign(certificate: Certificate<'_>) -> bool {
    certificate
        .extensions_der()
        .as_deref()
        .is_some_and(|extensions| {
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

/// Whether `at` lies inside the certificate's validity window (RFC 5280
/// sec.4.1.2.5, both ends inclusive).
pub(super) fn valid_at(certificate: Certificate<'_>, at: DateTime) -> bool {
    certificate.not_before <= at && at <= certificate.not_after
}

/// Whether the certificate may issue a certificate with
/// `intermediates_below` CA certificates between it and the end entity
/// (RFC 5280 sec.6.1.4 (k), (l), (n)).
fn may_issue(certificate: Certificate<'_>, role: AnchorRole, intermediates_below: usize) -> bool {
    let encoded = certificate.extensions_der();
    let Some(extensions) = encoded.as_deref() else {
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
