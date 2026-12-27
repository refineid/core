// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The EU trusted lists the trust anchors come from, fetched and kept in
//! a cache directory the shell names.
//!
//! [`super`] reads and verifies the lists and writes no file; this module
//! fetches them, stores them as content-addressed `.list` entries under an
//! atomic generation `manifest` with an authenticated LOTL sequence
//! high-water mark, and serializes commits with a cross-process file lock.
//! On Unix, directory and file access is descriptor-relative with
//! `O_NOFOLLOW | O_NONBLOCK`, owner UID checks, and owner-only modes
//! (`0700` / `0600`). Elsewhere, reparse-point flags protect final opens
//! and inherited ACLs apply.

mod codec;
mod fetch;
mod fs_io;
mod issuers;
mod storage;
mod types;

#[cfg(test)]
use core::time::Duration;
#[cfg(test)]
use std::sync::{Mutex, PoisonError};

use super::super::TrustAnchors;
use super::{CachedList, TrustedListError, TrustedLists};
#[cfg(test)]
use super::{LOTL_LOCATION, ListFailure, TrustedList};
use crate::uri::Uri;
use refineid_cms::x509::{DateTime, OwnedCert};

pub use issuers::IssuerRegistry;
pub use storage::ListCache;
pub use types::{
    AnchorSource, CacheEvent, FINNISH_TERRITORY, FinnishListGap, REFRESH_AFTER, RETRY_AFTER,
    Refresh, RunAnchors, certificate_issuing_ders, timestamping_ders,
};

#[cfg(test)]
use codec::{KEY_LOCATION, KEY_SEPARATOR};
#[cfg(test)]
use fetch::{PARALLEL_FETCHES, national_locations, prefetch};
#[cfg(all(test, unix))]
use fs_io::{ACCESS_BITS, DIR_MODE_FLAGS, FILE_MODE_FLAGS};
#[cfg(test)]
use fs_io::{MAX_TEMP_ATTEMPTS, temporary_path};
#[cfg(test)]
use storage::{LIST_EXTENSION, write_atomically_with_suffix};
#[cfg(test)]
use types::{LISTS_OF_THE_LISTS, without_lists};

use fetch::{FetchContext, fetch_and_mark, fetch_with_prefetch_and_mark};
use storage::{CacheLoad, CommitOutcome};
use types::{age, finnish_gap, read_count, without_lists as empty_anchors};

/// Authenticate a disk snapshot under the configured signers and its
/// persisted sequence floor, for both refresh and offline discovery.
fn authenticated_snapshot(
    records: &[CachedList],
    signers: &[OwnedCert],
    floor: Option<u64>,
) -> Result<TrustedLists, TrustedListError> {
    let lists = TrustedLists::from_cache(records, signers)?;
    if floor.is_some_and(|minimum| lists.list_of_the_lists().sequence_number() < minimum) {
        return Err(TrustedListError::Rollback);
    }
    Ok(lists)
}

/// The anchors of a run at `now`.
pub fn run_anchors(
    cache: Option<&ListCache>,
    now: DateTime,
    refresh: Refresh,
    signers: &[OwnedCert],
    get: impl FnMut(&Uri) -> Option<Vec<u8>>,
    report: &mut dyn FnMut(CacheEvent),
) -> RunAnchors {
    run_anchors_inner(
        cache,
        now,
        refresh,
        signers,
        |ctx, report| fetch_and_mark(ctx, get, report),
        report,
    )
}

/// [`run_anchors`] with parallel national-list prefetching performed strictly
/// after the LOTL passes verification, freshness, and rollback admission.
pub fn run_anchors_with_prefetch(
    cache: Option<&ListCache>,
    now: DateTime,
    refresh: Refresh,
    signers: &[OwnedCert],
    get: &(impl Fn(&Uri) -> Option<Vec<u8>> + Sync),
    progress: &(dyn Fn(usize, usize) + Sync),
    report: &mut dyn FnMut(CacheEvent),
) -> RunAnchors {
    run_anchors_inner(
        cache,
        now,
        refresh,
        signers,
        |ctx, report| fetch_with_prefetch_and_mark(ctx, get, progress, report),
        report,
    )
}

fn run_anchors_inner(
    cache: Option<&ListCache>,
    now: DateTime,
    refresh: Refresh,
    signers: &[OwnedCert],
    do_fetch: impl FnOnce(
        &FetchContext<'_>,
        &mut dyn FnMut(CacheEvent),
    ) -> Result<(TrustedLists, Vec<CachedList>), TrustedListError>,
    report: &mut dyn FnMut(CacheEvent),
) -> RunAnchors {
    let loaded = cache.map_or(CacheLoad::Empty, ListCache::load_state);
    let persisted_lotl_sequence = loaded.lotl_sequence();
    let records = match loaded {
        CacheLoad::Empty => Vec::new(),
        CacheLoad::Ready { records, .. } => records,
        CacheLoad::Damaged { .. } => {
            report(CacheEvent::CachedListsUnreadable {
                error: TrustedListError::NotFetched,
            });
            Vec::new()
        }
    };
    let cached = (!records.is_empty())
        .then(
            || match authenticated_snapshot(&records, signers, persisted_lotl_sequence) {
                Ok(lists) => Some(lists),
                Err(error) => {
                    report(CacheEvent::CachedListsUnreadable { error });
                    None
                }
            },
        )
        .flatten();
    let recently_tried = refresh == Refresh::WhenDue
        && cache
            .and_then(ListCache::attempted_at)
            .is_some_and(|at| at <= now && age(at, now) < RETRY_AFTER);
    let mut on_missing_chain = None;
    let mut due = |lists: &TrustedLists| match refresh {
        Refresh::Now => true,
        Refresh::MissingChain => cache.is_some_and(|store| match store.claim_chain_refresh(now) {
            Ok(claimed) => claimed,
            Err(error) => {
                report(CacheEvent::AttemptNotRecorded {
                    error: error.kind(),
                });
                false
            }
        }),
        Refresh::CacheOnly => false,
        Refresh::WhenDue => {
            !recently_tried
                && (lists.is_stale(now)
                    || records.iter().any(|record| record.fetched_at() > now)
                    || age(lists.fetched_at(), now) > REFRESH_AFTER
                    || read_count(lists) != records.len()
                    || finnish_gap(lists, now).is_some())
        }
    };
    let lists = match cached {
        Some(lists) if !due(&lists) => {
            if refresh == Refresh::WhenDue
                && !recently_tried
                && age(lists.fetched_at(), now) >= RETRY_AFTER
            {
                on_missing_chain = Some(Refresh::MissingChain);
            }
            Ok(lists)
        }
        None if matches!(refresh, Refresh::CacheOnly | Refresh::MissingChain) => {
            Err(TrustedListError::NotFetched)
        }
        cached => {
            let ctx = FetchContext {
                cache,
                now,
                signers,
                previous: &records,
                persisted_lotl_sequence,
            };
            match do_fetch(&ctx, report) {
                Ok((lists, fetched)) => {
                    if let Some(cache) = cache {
                        match cache.commit_authenticated(&lists, fetched, signers) {
                            Ok(CommitOutcome::Committed {
                                lists: rebuilt,
                                write_error,
                            }) => {
                                if let Some(error) = write_error {
                                    report(CacheEvent::ListsNotCached { error });
                                }
                                Ok(rebuilt.map_or(lists, |boxed| *boxed))
                            }
                            Ok(CommitOutcome::RejectedRollback {
                                committed,
                                floor_sequence,
                            }) => {
                                report(CacheEvent::ListsNotFetched {
                                    error: TrustedListError::Rollback,
                                });
                                let admissible_cached = cached.filter(|prev| {
                                    prev.list_of_the_lists().sequence_number() >= floor_sequence
                                });
                                committed
                                    .map(|boxed| *boxed)
                                    .or(admissible_cached)
                                    .ok_or(TrustedListError::Rollback)
                            }
                            Err(error) => {
                                report(CacheEvent::ListsNotCached {
                                    error: error.kind(),
                                });
                                Ok(lists)
                            }
                        }
                    } else {
                        Ok(lists)
                    }
                }
                Err(error) => {
                    report(CacheEvent::ListsNotFetched { error });
                    cached.ok_or(error)
                }
            }
        }
    };
    match lists {
        Ok(lists) => RunAnchors {
            on_missing_chain,
            anchors: TrustAnchors::from_trusted_lists_at(&lists, now),
            source: AnchorSource::Lists {
                fetched_at: lists.fetched_at(),
                stale: lists.is_stale(now),
            },
            finnish_gap: finnish_gap(&lists, now),
        },
        Err(error) => RunAnchors {
            on_missing_chain: None,
            anchors: empty_anchors(),
            source: AnchorSource::Unavailable(error),
            finnish_gap: None,
        },
    }
}

#[cfg(test)]
mod tests;
