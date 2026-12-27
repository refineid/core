// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Per-signature evidence levels, separate from the current trust verdict.
//! ETSI EN 319 142-1, EN 319 132-1 and EN 319 122-1, clause 6.
//! Like the Swift verifier these are observed tiers, not a complete
//! conformance audit of every attribute in a baseline profile.

use std::sync::Arc;

use super::timestamps::{DocumentTimestampReport, TimestampReport};
use super::trust::{ChainVerdict, MaterialPool, Revocation, When};
use refineid_cms::x509::{DateTime, OwnedCert, PublicKeyAlgorithm};

/// The highest tier demonstrated by evidence inside the file alone.
/// A verified signature value does not imply a trusted identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureLevel {
    /// The content or signature value did not verify.
    Unverified,
    /// B-B. Intact signed data and a matching signature value.
    Basic,
    /// B-T. A trusted proof of existence is present.
    Timestamped,
    /// B-LT. The retained values answer the signer's selected path.
    LongTerm,
    /// B-LTA. An anchored archive stamp covers those values.
    Archival(ArchiveValidity),
}

impl SignatureLevel {
    /// Renewal information exists only for a proven archival signature.
    #[must_use]
    pub const fn archive_validity(self) -> Option<ArchiveValidity> {
        match self {
            Self::Archival(value) => Some(value),
            Self::Unverified | Self::Basic | Self::Timestamped | Self::LongTerm => None,
        }
    }
}

/// Renewal boundary of the last qualifying archive in document order.
/// Expiry is independent of historical signature validity.
///
/// ```compile_fail
/// use refineid_doc_sign::verification::ArchiveValidity;
/// fn forge(value: ArchiveValidity) -> ArchiveValidity {
///     ArchiveValidity { until: value.until(), expired: false }
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveValidity {
    until: DateTime,
    expired: bool,
}

impl ArchiveValidity {
    /// Renew before this instant (UTC).
    #[must_use]
    pub const fn until(self) -> DateTime {
        self.until
    }

    /// Whether the verifier's clock reached the renewal boundary.
    #[must_use]
    pub const fn expired(self) -> bool {
        self.expired
    }

    fn from_stamp(stamp: &TimestampReport, now: DateTime) -> Option<Self> {
        let TimestampReport::Anchored { time, authority } = stamp else {
            return None;
        };
        let signer = authority.signer().view();
        let until = authority.chain().certificates().iter().try_fold(
            renewal_limit(signer.spki.algorithm(), signer.not_after)?,
            |end, issuer| {
                let issuer = issuer.view();
                renewal_limit(issuer.spki.algorithm(), end.min(issuer.not_after))
            },
        )?;
        // A stamp made under an already unsuitable key cannot renew anything.
        (until > *time).then_some(Self {
            until,
            expired: now >= until,
        })
    }
}

/// DSS 6.5.1 policy/constraint.xml, Cryptographic/AlgoExpirationDate
/// (tools/dss-gate/dss.lock). SHA-256, SHA-384, SHA-512 and all EC curves
/// accepted by the timestamp verifier have no earlier cut-off in this policy.
fn renewal_limit(key: PublicKeyAlgorithm, end: DateTime) -> Option<DateTime> {
    use refineid_cms::x509::EcCurve;
    // DSS 6.5.1, policy/constraint.xml, AlgoExpirationDate. Each RSA
    // Size is a minimum in bits. Select the latest applicable UTC date.
    const RSA_EXPIRATIONS: &[(usize, &str)] = &[
        (786, "2010-08-01T00:00:00Z"),
        (1024, "2019-10-01T00:00:00Z"),
        (1536, "2019-10-01T00:00:00Z"),
        (1900, "2027-01-01T00:00:00Z"),
        (3000, "2035-01-01T00:00:00Z"),
    ];
    match key {
        PublicKeyAlgorithm::Ec(EcCurve::Other) | PublicKeyAlgorithm::Other => None,
        PublicKeyAlgorithm::Ec(_) => Some(end),
        PublicKeyAlgorithm::Rsa { modulus_bits } => {
            let (_, cutoff) = RSA_EXPIRATIONS
                .iter()
                .rfind(|(size, _)| modulus_bits >= *size)?;
            Some(end.min(cutoff.parse().ok()?))
        }
    }
}

/// The DSS at the end of one PDF revision and its timestamp.
/// Shared across all earlier signatures, never read from a later revision.
#[derive(Clone)]
pub(super) struct PdfStamp {
    pub(super) report: DocumentTimestampReport,
    pub(super) covered: Option<Arc<MaterialPool>>,
}

/// PDF revocation evidence must come from the DSS, not the inner CMS.
pub(super) struct PdfEvidence {
    pub(super) store: Arc<MaterialPool>,
    pub(super) covering: Vec<PdfStamp>,
}

/// Evidence selected for a single signer, before any live responses.
pub(super) struct Preservation<'a> {
    pub(super) signer: &'a OwnedCert,
    pub(super) chain: &'a ChainVerdict,
    pub(super) embedded: &'a MaterialPool,
    pub(super) pdf: Option<&'a PdfEvidence>,
    pub(super) when: When,
}

impl Preservation<'_> {
    /// Call only after both integrity checks and proof of existence.
    pub(super) fn timestamped<'a>(
        &self,
        mut preceding: Option<DateTime>,
        archives: impl Iterator<Item = (&'a TimestampReport, &'a MaterialPool)>,
    ) -> SignatureLevel {
        let answers = |store: &MaterialPool| {
            store.answers(
                self.signer,
                &self.chain.path,
                self.pdf.map(|_| self.embedded),
                self.when,
            )
        };
        // An unavailable status in the verdict pool says nothing about a
        // different sealed revision. A known revocation still vetoes promotion.
        if self.chain.search_exhausted
            || self.chain.compromise.is_some()
            || self.chain.revocation.revoked_before(Some(self.when.at))
            || (self.pdf.is_some() && answers(self.embedded).revoked_before(Some(self.when.at)))
        {
            return SignatureLevel::Timestamped;
        }
        let retained = self.pdf.map_or(self.embedded, |pdf| pdf.store.as_ref());
        let status = answers(retained);
        if status.revoked_before(Some(self.when.at)) {
            return SignatureLevel::Timestamped;
        }
        // The inner CMS sets a chronology floor for a PDF, but only
        // the DSS of an individual revision can supply its answers.
        let inner = archives.map(|(stamp, store)| (stamp, self.pdf.is_none().then_some(store)));
        let document = self
            .pdf
            .into_iter()
            .flat_map(|pdf| &pdf.covering)
            .map(|stamp| (stamp.report.timestamp(), stamp.covered.as_deref()));
        let mut last = None;
        for (stamp, store) in inner.chain(document) {
            let Some(time) = stamp.proven_time() else {
                continue;
            };
            if preceding.is_some_and(|prior| time < prior) {
                continue;
            }
            preceding = Some(time);
            let Some(store) = store else { continue };
            let sealed = if std::ptr::eq(store, retained) {
                status
            } else {
                answers(store)
            };
            match sealed {
                Revocation::Revoked { .. } if sealed.revoked_before(Some(self.when.at)) => {
                    return SignatureLevel::Timestamped;
                }
                Revocation::Unavailable | Revocation::Revoked { .. } => continue,
                Revocation::Good { .. } => {
                    if let Some(validity) = ArchiveValidity::from_stamp(stamp, self.when.now) {
                        last = Some(validity);
                    }
                }
            }
        }
        if let Some(validity) = last {
            SignatureLevel::Archival(validity)
        } else if matches!(status, Revocation::Good { .. }) {
            SignatureLevel::LongTerm
        } else {
            SignatureLevel::Timestamped
        }
    }
}

#[cfg(test)]
mod tests;
