// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Fetching, rollback/staleness filtering, and parallel prefetching of
//! EU trusted lists.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use super::super::{
    CachedList, LOTL_LOCATION, ListFailure, ListPointer, NationalList, TrustedList,
    TrustedListError, TrustedLists, read_lotl_with_pivots,
};
use super::storage::ListCache;
use super::types::CacheEvent;
use crate::uri::Uri;
use refineid_cms::x509::{DateTime, OwnedCert};

/// How many national lists are downloaded at once. One after another
/// the thirty-odd EU lists, some 30 MB, take as long as their sum,
/// tens of seconds; eight at a time bring that near the slowest
/// server's time without opening a connection to every operator at
/// once.
pub(super) const PARALLEL_FETCHES: usize = 8;

/// [`fetch`], then record in `cache` that a fetch was tried at `now`,
/// whatever came of it, when the cache holds lists to fall back on:
/// with none, every run tries again.
pub(super) fn fetch_and_mark(
    cache: Option<&ListCache>,
    get: impl FnMut(&Uri) -> Option<Vec<u8>>,
    now: DateTime,
    signers: &[OwnedCert],
    previous: &[CachedList],
    report: &mut dyn FnMut(CacheEvent),
) -> Result<(TrustedLists, Vec<CachedList>), TrustedListError> {
    let fetched = fetch(get, now, signers, previous);
    if let Some(cache) = cache
        && (fetched.is_ok() || !previous.is_empty())
        && let Err(error) = cache.mark_attempt(now)
    {
        report(CacheEvent::AttemptNotRecorded {
            error: error.kind(),
        });
    }
    fetched
}

/// Fetch the lists afresh with `get` at `now`: the list of the lists
/// from [`LOTL_LOCATION`], read under `signers`, then each national
/// list it points at. A national list that does not arrive or read
/// keeps its record among `previous`, when there is one, and every
/// list is then read again from the records. A list the new list of
/// the lists no longer points at is not among the records returned.
///
/// # Errors
/// [`TrustedListError`] when the list of the lists does not arrive or
/// does not read.
fn fetch(
    mut get: impl FnMut(&Uri) -> Option<Vec<u8>>,
    now: DateTime,
    signers: &[OwnedCert],
    previous: &[CachedList],
) -> Result<(TrustedLists, Vec<CachedList>), TrustedListError> {
    let previous_lists = (!previous.is_empty())
        .then(|| TrustedLists::from_cache(previous, signers).ok())
        .flatten();
    let lotl_location =
        Uri::parse(LOTL_LOCATION.to_owned()).map_err(|_| TrustedListError::NotFetched)?;
    let lotl = get(&lotl_location).ok_or(TrustedListError::NotFetched)?;
    let (fresh, fetched) = TrustedLists::read(lotl, signers, &mut get, now)?;
    if fresh.list_of_the_lists().is_stale(now) {
        return Err(TrustedListError::Expired);
    }
    if let Some(prev) = &previous_lists
        && fresh
            .list_of_the_lists()
            .is_rollback_of(prev.list_of_the_lists())
    {
        return Err(TrustedListError::Rollback);
    }

    let mut rejected: Vec<(Uri, TrustedListError)> = Vec::new();
    for entry in fresh.national() {
        let (Some(location), Ok(list)) = (entry.location(), entry.outcome()) else {
            continue;
        };
        if list.is_stale(now) {
            rejected.push((location.clone(), TrustedListError::Expired));
            continue;
        }
        if let Some(prev_list) = previous_lists.as_ref().and_then(|prev| {
            prev.national()
                .iter()
                .find(|prev_entry| prev_entry.location() == Some(location))
                .and_then(|prev_entry| prev_entry.outcome().ok())
        }) && list.is_rollback_of(prev_list)
        {
            rejected.push((location.clone(), TrustedListError::Rollback));
        }
    }

    let kept: Vec<CachedList> = fresh
        .national()
        .iter()
        .filter(|list| {
            list.outcome().is_err()
                || list
                    .location()
                    .is_some_and(|loc| rejected.iter().any(|(rej, _)| rej == loc))
        })
        .filter_map(NationalList::location)
        .filter_map(|location| previous.iter().find(|record| record.location() == location))
        .cloned()
        .collect();
    if kept.is_empty() && rejected.is_empty() {
        return Ok((fresh, fetched));
    }

    let mut records: Vec<CachedList> = fetched
        .into_iter()
        .filter(|record| !rejected.iter().any(|(rej, _)| rej == record.location()))
        .collect();
    records.extend(kept);
    let mut lists = TrustedLists::from_cache(&records, signers)?;
    for (location, error) in rejected {
        if lists
            .national()
            .iter()
            .any(|entry| entry.location() == Some(&location) && entry.outcome().is_err())
        {
            lists.record_national_failure(&location, ListFailure::Unreadable(error));
        }
    }
    records.retain(|record| {
        *record.location() == lotl_location
            || lists.pivot_locations().contains(record.location())
            || lists
                .national()
                .iter()
                .any(|list| list.location() == Some(record.location()) && list.outcome().is_ok())
    });
    Ok((lists, records))
}

/// `get`, except that fetching the list of the lists also downloads
/// every national list it points at, eight at a time, for the
/// requests that follow to take, each arrival counted into `progress`
/// as `(fetched, total)`. Only a list of the lists that verifies
/// under `signers` (directly or through pivot LOTLs) is followed.
pub fn prefetching_get<'a>(
    signers: &'a [OwnedCert],
    get: impl Fn(&Uri) -> Option<Vec<u8>> + Sync + 'a,
    progress: &'a (dyn Fn(usize, usize) + Sync),
) -> impl FnMut(&Uri) -> Option<Vec<u8>> + 'a {
    let mut prefetched: Vec<(Uri, Option<Vec<u8>>)> = Vec::new();
    move |location| {
        if location.to_string() == LOTL_LOCATION {
            let lotl = get(location)?;
            prefetched = read_lotl_with_pivots(lotl.clone(), signers, location, &get)
                .map(|(list, pivots)| {
                    let mut cached: Vec<(Uri, Option<Vec<u8>>)> = pivots
                        .into_iter()
                        .map(|pivot| (pivot.location, Some(pivot.bytes)))
                        .collect();
                    cached.extend(prefetch(
                        &national_locations(&list),
                        &get,
                        &|fetched, total| {
                            progress(fetched, total);
                        },
                    ));
                    cached
                })
                .unwrap_or_default();
            return Some(lotl);
        }
        match prefetched.iter().position(|(at, _)| at == location) {
            Some(index) => prefetched.swap_remove(index).1,
            None => get(location),
        }
    }
}

/// The locations of the national lists `lotl` points at, as
/// [`TrustedLists::read`] follows them.
pub(super) fn national_locations(lotl: &TrustedList) -> Vec<Uri> {
    lotl.pointers()
        .iter()
        .filter(|pointer| pointer.names_national_list())
        .filter_map(ListPointer::location)
        .cloned()
        .collect()
}

/// Each of `locations` with what `get` returned for it, fetched by
/// [`PARALLEL_FETCHES`] threads at once; `fetched` hears how many of
/// them have arrived after each one.
pub(super) fn prefetch(
    locations: &[Uri],
    get: impl Fn(&Uri) -> Option<Vec<u8>> + Sync,
    fetched: &(dyn Fn(usize, usize) + Sync),
) -> Vec<(Uri, Option<Vec<u8>>)> {
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(Uri, Option<Vec<u8>>)>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..PARALLEL_FETCHES.min(locations.len()) {
            scope.spawn(|| {
                while let Some(location) = locations.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let bytes = get(location);
                    let mut results = results.lock().unwrap_or_else(PoisonError::into_inner);
                    results.push((location.clone(), bytes));
                    fetched(results.len(), locations.len());
                }
            });
        }
    });
    results.into_inner().unwrap_or_else(PoisonError::into_inner)
}
