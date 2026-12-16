// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Timestamp report types for signature, archive, and PDF document
//! timestamps.

use refineid_cms::x509::{DateTime, OwnedCert};

use crate::timestamp::TimestampError;

use super::trust::CertificationPath;

/// The authority behind a timestamp token that verifies: the token's
/// signer and the certification path judged above it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampAuthority {
    /// The certificate that signed the token.
    pub(super) signer: OwnedCert,
    /// The path above it to a time-stamping anchor, or as far as the
    /// evidence reaches.
    pub(super) chain: CertificationPath,
}

impl TimestampAuthority {
    /// The certificate that signed the token.
    #[must_use]
    pub const fn signer(&self) -> &OwnedCert {
        &self.signer
    }

    /// The certification path above the token's signer, judged at the
    /// token's time: anchored, its issuer first and the time-stamping
    /// anchor last, or partial.
    #[must_use]
    pub const fn chain(&self) -> &CertificationPath {
        &self.chain
    }
}

/// What one RFC 3161 timestamp token was found to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimestampReport {
    /// The token verifies, imprints what it should, and its authority
    /// chains to a time-stamping anchor granted at `time`: it proves
    /// the signed data existed then.
    Anchored {
        /// `genTime`.
        time: DateTime,
        /// The token's signer and its path to the anchor.
        authority: TimestampAuthority,
    },
    /// The token verifies and imprints what it should, but its
    /// authority is not anchored: `time` is what the token claims and
    /// proves nothing.
    Claimed {
        /// `genTime`.
        time: DateTime,
        /// The token's signer and its path as far as it was built.
        authority: TimestampAuthority,
    },
    /// The token does not verify, or imprints other data.
    Invalid {
        /// Why.
        error: TimestampError,
        /// The `genTime` the token claims, when it parses that far;
        /// proving nothing.
        claimed_time: Option<DateTime>,
    },
    /// The token is not judged: an `XAdES` timestamp under a
    /// canonicalisation this verifier does not compute, an archive
    /// timestamp of a form this verifier does not judge, or a PDF
    /// document timestamp whose range does not end a revision.
    Unsupported {
        /// The `genTime` the token claims, when there is a token and it
        /// parses that far; proving nothing.
        claimed_time: Option<DateTime>,
    },
}

impl TimestampReport {
    /// The time the token proves: its `genTime` when it verifies and is
    /// anchored.
    #[must_use]
    pub const fn proven_time(&self) -> Option<DateTime> {
        match self {
            Self::Anchored { time, .. } => Some(*time),
            Self::Claimed { .. } | Self::Invalid { .. } | Self::Unsupported { .. } => None,
        }
    }

    /// The `genTime` the token states, whatever it proves: the proven
    /// time of an anchored token, the claim of every other token that
    /// parses as far as its `TSTInfo`.
    #[must_use]
    pub const fn claimed_time(&self) -> Option<DateTime> {
        match self {
            Self::Anchored { time, .. } | Self::Claimed { time, .. } => Some(*time),
            Self::Invalid { claimed_time, .. } | Self::Unsupported { claimed_time } => {
                *claimed_time
            }
        }
    }

    /// Whether the token both verifies cryptographically and chains to
    /// an approved timestamping anchor.
    #[must_use]
    pub const fn is_anchored(&self) -> bool {
        matches!(self, Self::Anchored { .. })
    }

    /// Whether the token's CMS signature verifies cryptographically
    /// under its embedded signer certificate, whether or not that signer
    /// is anchored.
    ///
    /// Does not establish trust: use [`Self::is_anchored`] or
    /// [`Self::proven_time`] to judge whether the timestamp proves
    /// existence.
    #[must_use]
    pub const fn is_cryptographically_verified(&self) -> bool {
        matches!(self, Self::Anchored { .. } | Self::Claimed { .. })
    }

    /// The token's signer and path, when the token verifies.
    #[must_use]
    pub const fn authority(&self) -> Option<&TimestampAuthority> {
        match self {
            Self::Anchored { authority, .. } | Self::Claimed { authority, .. } => Some(authority),
            Self::Invalid { .. } | Self::Unsupported { .. } => None,
        }
    }
}

/// The form an archive timestamp takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveForm {
    /// A `CAdES` `archive-time-stamp-v3` (`ETSI EN 319 122-1` clause
    /// 5.5.3), judged.
    CadesV3,
    /// A `CAdES` `archive-time-stamp` (RFC 5126 sec.6.4.1), counted and
    /// reported [`TimestampReport::Unsupported`].
    CadesV2,
    /// An `XAdES` `ArchiveTimeStamp` (`ETSI EN 319 132-1` clause 5.5.2),
    /// judged when it is in the 1.4.1 namespace and its time-stamped
    /// properties share its parent; reported
    /// [`TimestampReport::Unsupported`] otherwise.
    Xades,
    /// An `ASiCArchiveManifest` of an `ASiC-E` container with `CAdES`
    /// and the token over it (`ETSI EN 319 162-1` V1.1.1 clause 4.4.5
    /// item 2 a) and annex A.7), judged; a manifest whose references
    /// do not hold, or whose token is missing, is
    /// [`TimestampReport::Invalid`].
    AsicArchiveManifest,
}

/// One archive timestamp of a signature: a timestamp over the
/// signature and its validation material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTimestampReport {
    /// The form it takes.
    pub(super) form: ArchiveForm,
    /// What the token was found to be.
    pub(super) timestamp: TimestampReport,
}

impl ArchiveTimestampReport {
    /// The form it takes.
    #[must_use]
    pub const fn form(&self) -> ArchiveForm {
        self.form
    }

    /// What the token was found to be.
    #[must_use]
    pub const fn timestamp(&self) -> &TimestampReport {
        &self.timestamp
    }
}

/// One PDF document timestamp (`ETSI EN 319 142-1` clause 5.4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentTimestampReport {
    /// What the token was found to be.
    pub(super) timestamp: TimestampReport,
    /// One past the last byte its range covers.
    pub(super) covers: usize,
}

impl DocumentTimestampReport {
    /// What the token was found to be.
    #[must_use]
    pub const fn timestamp(&self) -> &TimestampReport {
        &self.timestamp
    }

    /// One past the last byte its range covers: the revisions it
    /// timestamps end at or before this offset.
    #[must_use]
    pub const fn covers(&self) -> usize {
        self.covers
    }
}
