// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Types, policy constants, and anchor-selection helpers for the
//! trusted-list cache.

use core::time::Duration;

use super::super::super::{AnchorRole, DocumentReport, TrustAnchors};
use super::super::{ListFailure, TrustedListError, TrustedLists};
use refineid_cms::x509::DateTime;

/// Seconds in a day.
const SECONDS_PER_DAY: u64 = 86_400;
/// Days a cache is used before it is fetched again although no list
/// is past its `NextUpdate`.
const REFRESH_AFTER_DAYS: u64 = 30;
/// How old the cache may grow before a run fetches the lists again
/// although no list is past its `NextUpdate`. `ETSI TS 119 612` clause
/// 5.3.15 lets an operator set the next update up to six months ahead,
/// and operators reissue a list whenever a service's status changes,
/// often monthly; a month-old cache therefore misses a withdrawal the
/// list's own schedule would announce only later.
pub const REFRESH_AFTER: Duration = Duration::from_secs(REFRESH_AFTER_DAYS * SECONDS_PER_DAY);
/// Seconds in an hour.
const SECONDS_PER_HOUR: u64 = 3_600;
/// How long after a fetch a run that finds the lists still due uses
/// them as they are instead of fetching again. A fetch can leave them
/// due through no fault of this computer: an operator late with its
/// next list keeps a list past its `NextUpdate`, and a list that does
/// not arrive keeps its old copy. Without this pause every run would
/// download every list again, some 30 MB, until the operator or the
/// network recovered; an hour bounds that to one download an hour,
/// far inside the [`REFRESH_AFTER`] a fresh cache is trusted for.
pub const RETRY_AFTER: Duration = Duration::from_secs(SECONDS_PER_HOUR);
/// How many lists of the lists one set holds.
pub(super) const LISTS_OF_THE_LISTS: usize = 1;

/// The `SchemeTerritory` of Finland's national list: the ISO 3166-1
/// alpha-2 code `ETSI TS 119 612` clause 5.3.10 names a member
/// state's list by. FINEID cards chain to the services it lists.
pub const FINNISH_TERRITORY: &str = "FI";

/// Why the Finnish national list gave no anchors while other lists
/// did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinnishListGap {
    /// The list of the lists points at no Finnish list.
    NotPointedAt,
    /// The list it points at did not arrive or read.
    Failed(ListFailure),
}

impl core::fmt::Display for FinnishListGap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotPointedAt => f.write_str("the list of the lists points at none"),
            Self::Failed(failure) => write!(f, "{failure}"),
        }
    }
}

/// Why the Finnish list in `lists` gave no fresh anchors at `now`, or
/// `None` when it read and is not past its `NextUpdate`.
pub(super) fn finnish_gap(lists: &TrustedLists, now: DateTime) -> Option<FinnishListGap> {
    let mut gap = Some(FinnishListGap::NotPointedAt);
    for list in lists
        .national()
        .iter()
        .filter(|list| list.territory() == FINNISH_TERRITORY)
    {
        match list.outcome() {
            Ok(trusted) if !trusted.is_stale(now) => return None,
            Ok(_) => {
                if gap == Some(FinnishListGap::NotPointedAt) {
                    gap = Some(FinnishListGap::Failed(ListFailure::Unreadable(
                        TrustedListError::Expired,
                    )));
                }
            }
            Err(failure) => {
                if gap == Some(FinnishListGap::NotPointedAt) {
                    gap = Some(FinnishListGap::Failed(failure));
                }
            }
        }
    }
    gap
}

/// When a run fetches the lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresh {
    /// When the cache is missing, unreadable, past a list's
    /// `NextUpdate` or older than [`REFRESH_AFTER`].
    WhenDue,
    /// Recheck the retry interval under the cache lock after a missing
    /// primary chain. Only the verifier that claims the interval fetches.
    MissingChain,
    /// Before judging anything, whatever the cache holds.
    Now,
    /// Never: the cached lists as they are, stale or not, and no
    /// anchor when there are none. `--offline`.
    CacheOnly,
}

/// Where the anchors of one run came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorSource {
    /// The trusted lists fetched at `fetched_at`.
    Lists {
        /// When the lists were fetched; the oldest list's time when
        /// a refresh kept a cached national list.
        fetched_at: DateTime,
        /// Whether a list is past its `NextUpdate`.
        stale: bool,
    },
    /// No list is at hand: none was ever fetched, or the cache no
    /// longer reads and the fetch failed as the error says. Nothing
    /// anchors anything.
    Unavailable(TrustedListError),
}

impl core::fmt::Display for AnchorSource {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Lists { fetched_at, stale } => {
                write!(f, "trusted lists fetched {fetched_at}")?;
                if *stale {
                    f.write_str(", past their next update")?;
                }
                Ok(())
            }
            Self::Unavailable(error) => {
                write!(
                    f,
                    "trusted lists not fetched yet, nothing can be anchored: {error}"
                )
            }
        }
    }
}

/// The anchors of one run and where they came from.
#[derive(Debug)]
pub struct RunAnchors {
    /// The anchors.
    pub anchors: TrustAnchors,
    /// Where they came from.
    pub source: AnchorSource,
    /// Why the Finnish list gave no anchors when other lists are at
    /// hand; `None` when it read or when no list is at hand at all.
    pub finnish_gap: Option<FinnishListGap>,
    // Only an online, cache-hit run outside the retry window can ask again.
    pub(super) on_missing_chain: Option<Refresh>,
}

impl RunAnchors {
    /// A newly listed issuer can be absent from an otherwise current snapshot.
    /// Retry this same document once before live revocation queries. A forced
    /// fetch, offline run or recent attempt never requests another download.
    #[must_use]
    pub fn refresh_for(&mut self, report: &DocumentReport) -> Option<Refresh> {
        if report.missing_trust_anchor() {
            self.on_missing_chain.take()
        } else {
            None
        }
    }
}

/// What happened fetching or caching the lists, for the shell's log.
/// The run carries on; these name what it carried on past.
#[derive(Debug, Clone, Copy)]
pub enum CacheEvent {
    /// The cached records did not read; a fetch was tried instead.
    CachedListsUnreadable {
        /// Why.
        error: TrustedListError,
    },
    /// Freshly fetched lists could not be stored; they anchor this
    /// run and the cache keeps its old records.
    ListsNotCached {
        /// The I/O failure's kind.
        error: std::io::ErrorKind,
    },
    /// The fetch failed; the cached lists, if any, are in use.
    ListsNotFetched {
        /// Why.
        error: TrustedListError,
    },
    /// The fetch time could not be recorded; the next run tries again
    /// at once.
    AttemptNotRecorded {
        /// The I/O failure's kind.
        error: std::io::ErrorKind,
    },
}

/// The anchors a run has with no list at hand: none. The software
/// ships no root a chain could end at.
pub(super) fn without_lists() -> TrustAnchors {
    TrustAnchors::default()
}

/// The DER of every anchor in `anchors` trusted for
/// [`AnchorRole::CertificateIssuing`] at `now`: what a signing
/// request's `signer_anchors` takes from the lists.
#[must_use]
pub fn certificate_issuing_ders(anchors: &TrustAnchors, now: DateTime) -> Vec<Vec<u8>> {
    anchors
        .certificate_issuers(now)
        .map(|cert| cert.to_der())
        .collect()
}

/// The DER of every anchor in `anchors` trusted for
/// [`AnchorRole::TimeStamping`] at `now`: what a signing request's
/// `timestamp_anchors` takes from the lists.
#[must_use]
pub fn timestamping_ders(anchors: &TrustAnchors, now: DateTime) -> Vec<Vec<u8>> {
    anchors
        .anchors()
        .iter()
        .filter(|anchor| anchor.role() == AnchorRole::TimeStamping)
        .filter(|anchor| anchors.is_anchor(anchor.certificate().view(), anchor.role(), now))
        .map(|anchor| anchor.certificate().to_der())
        .collect()
}

/// How long ago `then` was at `now`; nothing when `then` is later.
pub(super) fn age(then: DateTime, now: DateTime) -> Duration {
    now.unix_duration().saturating_sub(then.unix_duration())
}

/// How many of `lists` read: the list of the lists and every national
/// list that did. Only lists that read are stored, so a cache that
/// yields fewer than it holds has a list that no longer reads.
pub(super) fn read_count(lists: &TrustedLists) -> usize {
    LISTS_OF_THE_LISTS
        + lists.pivot_locations().len()
        + lists
            .national()
            .iter()
            .filter(|list| list.outcome().is_ok())
            .count()
}
