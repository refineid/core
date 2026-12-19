// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Fetching, rollback/staleness filtering, and post-gate parallel prefetching
//! of EU trusted lists.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use super::super::{
    CachedList, ListFailure, ListPointer, NationalList, TrustedList, TrustedListError,
    TrustedLists, read_lotl_with_pivots,
};
use super::storage::ListCache;
use super::types::CacheEvent;
use crate::uri::Uri;
use refineid_cms::x509::{DateTime, OwnedCert};

/// How many national lists are downloaded at once.
pub(super) const PARALLEL_FETCHES: usize = 8;

/// Shared inputs for a trusted-list fetch attempt.
pub(super) struct FetchContext<'a> {
    pub(super) cache: Option<&'a ListCache>,
    pub(super) now: DateTime,
    pub(super) signers: &'a [OwnedCert],
    pub(super) previous: &'a [CachedList],
    pub(super) persisted_lotl_sequence: Option<u64>,
}

/// [`fetch`], then record in `cache` that a fetch was tried at `now`,
/// whatever came of it, when the cache holds lists to fall back on:
/// with none, every run tries again.
pub(super) fn fetch_and_mark(
    ctx: &FetchContext<'_>,
    get: impl FnMut(&Uri) -> Option<Vec<u8>>,
    report: &mut dyn FnMut(CacheEvent),
) -> Result<(TrustedLists, Vec<CachedList>), TrustedListError> {
    let fetched = fetch(
        get,
        ctx.now,
        ctx.signers,
        ctx.previous,
        ctx.persisted_lotl_sequence,
    );
    record_attempt(ctx.cache, ctx.now, &fetched, ctx.previous, report);
    fetched
}

/// Fetch with parallel national-list prefetching strictly after LOTL admission,
/// then record the fetch attempt.
pub(super) fn fetch_with_prefetch_and_mark(
    ctx: &FetchContext<'_>,
    get: &(impl Fn(&Uri) -> Option<Vec<u8>> + Sync),
    progress: &(dyn Fn(usize, usize) + Sync),
    report: &mut dyn FnMut(CacheEvent),
) -> Result<(TrustedLists, Vec<CachedList>), TrustedListError> {
    let lotl_location = super::super::collection::lotl_location();
    let lotl = get(&lotl_location).ok_or(TrustedListError::NotFetched);
    let fetched = lotl.and_then(|lotl_bytes| {
        let mut pivot_get = |uri: &Uri| get(uri);
        let (list_of_the_lists, used_pivots) = read_lotl_with_pivots(
            lotl_bytes.clone(),
            ctx.signers,
            &lotl_location,
            &mut pivot_get,
        )?;
        let previous_lists = (!ctx.previous.is_empty())
            .then(|| TrustedLists::from_cache(ctx.previous, ctx.signers).ok())
            .flatten();
        check_lotl_gate(
            &list_of_the_lists,
            ctx.now,
            previous_lists.as_ref(),
            ctx.persisted_lotl_sequence,
        )?;
        // Only prefetch national lists after the LOTL passes verification,
        // freshness, and rollback admission.
        let mut prefetched = prefetch(&national_locations(&list_of_the_lists), get, progress);
        let national_get = |uri: &Uri| match prefetched.iter().position(|(at, _)| at == uri) {
            Some(index) => prefetched.swap_remove(index).1,
            None => get(uri),
        };
        let (fresh, fetched_records) = TrustedLists::assemble_from_admitted_lotl(
            lotl_bytes,
            lotl_location,
            list_of_the_lists,
            used_pivots,
            national_get,
            ctx.now,
        )?;
        merge_with_previous(
            fresh,
            fetched_records,
            ctx.now,
            ctx.signers,
            ctx.previous,
            previous_lists.as_ref(),
        )
    });
    record_attempt(ctx.cache, ctx.now, &fetched, ctx.previous, report);
    fetched
}

fn record_attempt(
    cache: Option<&ListCache>,
    now: DateTime,
    fetched: &Result<(TrustedLists, Vec<CachedList>), TrustedListError>,
    previous: &[CachedList],
    report: &mut dyn FnMut(CacheEvent),
) {
    if let Some(cache) = cache
        && (fetched.is_ok() || !previous.is_empty())
        && let Err(error) = cache.mark_attempt(now)
    {
        report(CacheEvent::AttemptNotRecorded {
            error: error.kind(),
        });
    }
}

fn check_lotl_gate(
    fresh_lotl: &TrustedList,
    now: DateTime,
    previous_lists: Option<&TrustedLists>,
    persisted_lotl_sequence: Option<u64>,
) -> Result<(), TrustedListError> {
    if fresh_lotl.is_stale(now) {
        return Err(TrustedListError::Expired);
    }
    if let Some(prev_seq) = persisted_lotl_sequence
        && fresh_lotl.sequence_number() < prev_seq
    {
        return Err(TrustedListError::Rollback);
    }
    if let Some(prev) = previous_lists
        && fresh_lotl.is_rollback_of(prev.list_of_the_lists())
    {
        return Err(TrustedListError::Rollback);
    }
    Ok(())
}

/// Fetch the lists afresh with `get` at `now`: verify, check freshness, and
/// enforce rollback protection on the LOTL before fetching any national list.
fn fetch(
    mut get: impl FnMut(&Uri) -> Option<Vec<u8>>,
    now: DateTime,
    signers: &[OwnedCert],
    previous: &[CachedList],
    persisted_lotl_sequence: Option<u64>,
) -> Result<(TrustedLists, Vec<CachedList>), TrustedListError> {
    let previous_lists = (!previous.is_empty())
        .then(|| TrustedLists::from_cache(previous, signers).ok())
        .flatten();
    let lotl_location = super::super::collection::lotl_location();
    let lotl = get(&lotl_location).ok_or(TrustedListError::NotFetched)?;
    let (list_of_the_lists, used_pivots) =
        read_lotl_with_pivots(lotl.clone(), signers, &lotl_location, &mut get)?;
    check_lotl_gate(
        &list_of_the_lists,
        now,
        previous_lists.as_ref(),
        persisted_lotl_sequence,
    )?;
    let (fresh, fetched) = TrustedLists::assemble_from_admitted_lotl(
        lotl,
        lotl_location,
        list_of_the_lists,
        used_pivots,
        get,
        now,
    )?;
    merge_with_previous(
        fresh,
        fetched,
        now,
        signers,
        previous,
        previous_lists.as_ref(),
    )
}

fn merge_with_previous(
    fresh: TrustedLists,
    fetched: Vec<CachedList>,
    now: DateTime,
    signers: &[OwnedCert],
    previous: &[CachedList],
    previous_lists: Option<&TrustedLists>,
) -> Result<(TrustedLists, Vec<CachedList>), TrustedListError> {
    let lotl_location = super::super::collection::lotl_location();
    let mut rejected: Vec<(Uri, TrustedListError)> = Vec::new();
    for entry in fresh.national() {
        let (Some(location), Ok(list)) = (entry.location(), entry.outcome()) else {
            continue;
        };
        if list.is_stale(now) {
            rejected.push((location.clone(), TrustedListError::Expired));
            continue;
        }
        if let Some(prev_list) = previous_lists.and_then(|prev| {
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

/// Reconcile national lists in `fresh`/`records` against `prev` (when the
/// prior generation loaded cleanly) or `prev_records` (salvaged intact records
/// verified against `fresh`'s admitted LOTL pointers) under the commit lock.
pub(super) fn reconcile_national_under_lock(
    fresh: &TrustedLists,
    records: Vec<CachedList>,
    prev: Option<&TrustedLists>,
    prev_records: &[CachedList],
    signers: &[OwnedCert],
) -> (Option<TrustedLists>, Vec<CachedList>) {
    let lotl = fresh.list_of_the_lists();
    let mut replacements: Vec<CachedList> = Vec::new();
    for entry in fresh.national() {
        let Some(location) = entry.location() else {
            continue;
        };
        let Some(prev_rec) = prev_records.iter().find(|r| r.location() == location) else {
            continue;
        };
        let verified_prev = prev
            .and_then(|lists| {
                lists
                    .national()
                    .iter()
                    .find(|p| p.location() == Some(location))
                    .and_then(|p| p.outcome().ok())
                    .cloned()
            })
            .or_else(|| {
                let pointer = lotl
                    .pointers()
                    .iter()
                    .find(|p| p.names_national_list() && p.location() == Some(location))?;
                TrustedList::read(prev_rec.bytes().to_vec(), pointer.signers()).ok()
            });
        let Some(prev_list) = verified_prev else {
            continue;
        };
        let keep_previous = match entry.outcome() {
            Err(_) => true,
            Ok(incoming) => incoming.is_rollback_of(&prev_list),
        };
        if keep_previous {
            replacements.push(prev_rec.clone());
        }
    }
    if replacements.is_empty() {
        return (None, records);
    }
    let mut merged: Vec<CachedList> = records
        .into_iter()
        .filter(|rec| {
            !replacements
                .iter()
                .any(|rep| rep.location() == rec.location())
        })
        .collect();
    merged.extend(replacements);
    match TrustedLists::from_cache(&merged, signers) {
        Ok(rebuilt) => (Some(rebuilt), merged),
        Err(_) => (None, merged),
    }
}

/// The locations of the national lists `lotl` points at.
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
