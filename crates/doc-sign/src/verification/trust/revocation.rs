// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! OCSP and CRL revocation evidence evaluation and verification budgets.

use super::path::{MAX_ANCHORED_PATHS, MAX_PATH_DEPTH};
use super::pool::{MaterialPool, ResponderIndex};
use super::verdict::{JudgedPath, Revocation, When, graver};
use crate::crl::{Crl, CrlReason, OwnedCrl, VerifiedCrl};
use crate::ocsp::{CertStatus, OcspResponseStatus, OwnedOcspResponse, VerifiedOcspResponse};
use crate::revocation::{RevocationStatus, check_against_crl};
use crate::x509_ext::CertificateExt as _;
use refineid_cms::x509::{Certificate, DateTime, OwnedCert};

/// How far an answer may be dated ahead of the verifier's clock before
/// it is treated as post-dated rather than merely skewed: the
/// allowance validators conventionally give between two machines.
pub(crate) const MAX_CLOCK_SKEW: core::time::Duration = core::time::Duration::from_mins(5);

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
pub(super) const MAX_REVOCATION_VERIFICATIONS: usize = MAX_ANCHORED_PATHS * MAX_PATH_DEPTH * 2;

/// A verified revocation answer that applies to one certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// Good, with the evidence time.
    Good(DateTime),
    /// Revoked, at this time, for this reason.
    Revoked(DateTime, Option<CrlReason>),
}

/// The answer checks a judgement may still spend, from
/// [`MAX_REVOCATION_VERIFICATIONS`].
#[derive(Debug)]
pub(super) struct RevocationBudget {
    /// Checks left.
    remaining: usize,
}

impl RevocationBudget {
    /// A full budget.
    pub(super) const fn new() -> Self {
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
    pub(super) const fn spent(&self) -> usize {
        MAX_REVOCATION_VERIFICATIONS - self.remaining
    }
}

impl MaterialPool {
    /// The revocation status of `certificate` from every verified OCSP
    /// answer and every CRL `issuer` signed, weighed together: revoked
    /// when any says so, else good when any accepted answer says so.
    ///
    /// Every signature verification is paid from `budget`; past it the
    /// remaining answers are no answers. Pooled response signers come
    /// from `index`.
    pub(super) fn revocation_of(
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
    pub(super) fn judge_path<'a>(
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
            if is_post_dated(single.this_update, when.now)
                || is_post_dated(basic.produced_at, when.now)
            {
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
