// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Judgement verdict, path, revocation and key-compromise types.

use crate::crl::CrlReason;
use refineid_cms::x509::{DateTime, OwnedCert};

#[cfg(doc)]
use super::judge;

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
    pub(super) fn preference(self) -> (u8, Option<DateTime>) {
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
    pub(super) const fn revocation(&self) -> Revocation {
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
    pub(super) fn graver(self, other: Self) -> Self {
        if other.at < self.at { other } else { self }
    }
}

/// One anchored path with the revocation status of each certificate
/// below its anchor.
pub(super) struct JudgedPath<'a> {
    /// The path, the judged certificate first and the anchor last.
    pub(super) path: &'a [OwnedCert],
    /// The status of each certificate below the anchor, the judged
    /// certificate's first, each against its issuer.
    pub(super) steps: Vec<Revocation>,
}

impl JudgedPath<'_> {
    /// The status of the path as a whole ([`path_status`]).
    pub(super) fn status(&self) -> Revocation {
        path_status(&self.steps)
    }

    /// Every compromise found on the path.
    pub(super) fn compromises(&self) -> impl Iterator<Item = CompromisedKey> + '_ {
        self.path
            .iter()
            .zip(&self.steps)
            .filter_map(|(certificate, step)| CompromisedKey::found(certificate, *step))
    }

    /// Whether a certificate of the path carries `compromised`'s key.
    pub(super) fn carries(&self, compromised: &CompromisedKey) -> bool {
        compromised.shares_key_with(self.path)
    }

    /// Whether `compromised` was found on this path's own certificate.
    pub(super) fn holds(&self, compromised: &CompromisedKey) -> bool {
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
