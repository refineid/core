// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Refresh policy, staleness, cache-only mode, retry backoff, and
//! future-dated cache tests.

use core::cell::Cell;

use super::super::{
    AnchorSource, CachedList, LOTL_LOCATION, ListCache, REFRESH_AFTER, Refresh, TrustedListError,
    Uri, age, certificate_issuing_ders, run_anchors,
};
use super::fixture::{
    ENDS, FETCHED, FETCHED_ONCE, LATER, LISTED_ANCHORS, LISTS_DIRECTORY, NATIONAL_LOCATION,
    NOT_FETCHED, OVERDUE, PAST_RETRY, STORED_FILES, WITHIN_RETRY, World, after, discard, long_ago,
    offline, online, transport, unlisted_count,
};
use crate::test_util::{TempDir, TestResult, check, check_true};
use crate::testkit::day;

#[test]
fn a_forced_refresh_fetches_although_the_cache_is_fresh() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-forced")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&world.serve(day(FETCHED))?.1)?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::Now,
        &world.signers()?,
        online(&world, &calls),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "fetched")?;
    check(
        &run.source,
        &AnchorSource::Lists {
            fetched_at: day(LATER),
            stale: false,
        },
        "the new fetch sets the time",
    )
}

#[test]
fn a_cache_older_than_the_refresh_bound_is_fetched_again() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-aged")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&world.serve(long_ago()?)?.1)?;
    check_true(
        age(long_ago()?, day(LATER)) > REFRESH_AFTER,
        "the fixture cache is older than the bound",
    )?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::WhenDue,
        &world.signers()?,
        online(&world, &calls),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "fetched")?;
    check(
        &run.source,
        &AnchorSource::Lists {
            fetched_at: day(LATER),
            stale: false,
        },
        "source",
    )
}

#[test]
fn an_aged_cache_is_used_when_the_fetch_fails() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-aged-offline")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&world.serve(long_ago()?)?.1)?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::WhenDue,
        &world.signers()?,
        offline(&calls),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "a refresh was tried")?;
    check(
        &run.source,
        &AnchorSource::Lists {
            fetched_at: long_ago()?,
            stale: false,
        },
        "the aged lists are used, not stale before their next update",
    )
}

#[test]
fn a_fresh_cache_is_used_without_a_fetch() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-fresh")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&world.serve(day(FETCHED))?.1)?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::WhenDue,
        &world.signers()?,
        offline(&calls),
        &mut discard,
    );
    check(&calls.get(), &NOT_FETCHED, "no fetch")?;
    check(
        &run.source,
        &AnchorSource::Lists {
            fetched_at: day(FETCHED),
            stale: false,
        },
        "source",
    )?;
    check(
        &run.anchors.anchors().len(),
        &(unlisted_count() + LISTED_ANCHORS),
        "anchors",
    )
}

#[test]
fn an_overdue_cache_yields_no_anchors_when_the_fetch_fails() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-stale")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&world.serve(day(FETCHED))?.1)?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(OVERDUE),
        Refresh::WhenDue,
        &world.signers()?,
        offline(&calls),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "a refresh was tried")?;
    check(
        &run.source,
        &AnchorSource::Lists {
            fetched_at: day(FETCHED),
            stale: true,
        },
        "source",
    )?;
    check(
        &run.anchors.anchors().len(),
        &unlisted_count(),
        "an expired list yields no trust anchors",
    )?;
    check(&cache.load().len(), &STORED_FILES, "the cache is kept")
}

#[test]
fn an_overdue_cache_is_replaced_by_a_fetch() -> TestResult {
    const NEXT_SEQUENCE: u64 = 2;
    let world = World::new();
    let dir = TempDir::new("trusted-lists-refresh")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&world.serve(day(FETCHED))?.1)?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(OVERDUE),
        Refresh::WhenDue,
        &world.signers()?,
        transport(
            vec![
                (
                    LOTL_LOCATION,
                    world.lotl_bytes_at(NEXT_SEQUENCE, OVERDUE, ENDS),
                ),
                (
                    NATIONAL_LOCATION,
                    world.national_bytes_at(NEXT_SEQUENCE, OVERDUE, ENDS),
                ),
            ],
            &calls,
        ),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "refreshed")?;
    check(
        &run.anchors.anchors().len(),
        &(unlisted_count() + LISTED_ANCHORS),
        "fresh anchors loaded",
    )?;
    let loaded = cache.load();
    check(&loaded.len(), &STORED_FILES, "same lists")?;
    check_true(
        loaded
            .iter()
            .all(|record| record.fetched_at() == day(OVERDUE)),
        "every record is the new fetch",
    )
}

#[test]
fn no_cache_and_no_network_leaves_the_lists_unavailable() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-offline")?;
    let cache = ListCache::at(dir.path().join(LISTS_DIRECTORY));
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        offline(&calls),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "a fetch was tried")?;
    check(
        &run.source,
        &AnchorSource::Unavailable(TrustedListError::NotFetched),
        "source",
    )?;
    check(&run.anchors.anchors().len(), &unlisted_count(), "anchors")?;
    check_true(
        !dir.path().join(LISTS_DIRECTORY).exists(),
        "nothing written",
    )
}

#[test]
fn cache_only_withholds_overdue_anchors_without_fetching() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-cache-only")?;
    let cache = ListCache::at(dir.path().join(LISTS_DIRECTORY));
    let calls = Cell::new(NOT_FETCHED);
    let _first = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        online(&world, &calls),
        &mut discard,
    );
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(OVERDUE),
        Refresh::CacheOnly,
        &world.signers()?,
        offline(&calls),
        &mut discard,
    );
    check(&calls.get(), &NOT_FETCHED, "nothing fetched")?;
    check(
        &run.anchors.anchors().len(),
        &unlisted_count(),
        "an expired cached list yields no anchor",
    )?;
    check_true(
        certificate_issuing_ders(&run.anchors, day(OVERDUE)).is_empty(),
        "no expired CA is trusted",
    )
}

#[test]
fn cache_only_without_a_cache_fetches_nothing_and_has_no_anchor() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-cache-only-empty")?;
    let cache = ListCache::at(dir.path().join(LISTS_DIRECTORY));
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::CacheOnly,
        &world.signers()?,
        offline(&calls),
        &mut discard,
    );
    check(&calls.get(), &NOT_FETCHED, "nothing fetched")?;
    check(
        &run.source,
        &AnchorSource::Unavailable(TrustedListError::NotFetched),
        "source",
    )?;
    check_true(run.anchors.anchors().is_empty(), "no anchor")
}

#[test]
fn a_list_still_overdue_after_a_fetch_is_not_fetched_again_at_once() -> TestResult {
    // The operator is late: the fetch at OVERDUE brings the same list,
    // still past its next update.
    let world = World::new();
    let dir = TempDir::new("trusted-lists-late-operator")?;
    let cache = ListCache::at(dir.path().join(LISTS_DIRECTORY));
    cache.store(&world.serve(day(FETCHED))?.1)?;
    let calls = Cell::new(NOT_FETCHED);
    let _first = run_anchors(
        Some(&cache),
        day(OVERDUE),
        Refresh::WhenDue,
        &world.signers()?,
        online(&world, &calls),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "the overdue list is fetched")?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        after(day(OVERDUE), WITHIN_RETRY)?,
        Refresh::WhenDue,
        &world.signers()?,
        online(&world, &calls),
        &mut discard,
    );
    check(&calls.get(), &NOT_FETCHED, "not again within the hour")?;
    check(
        &run.anchors.anchors().len(),
        &unlisted_count(),
        "overdue cached list yields no anchors while waiting to retry",
    )?;
    let calls = Cell::new(NOT_FETCHED);
    let _later = run_anchors(
        Some(&cache),
        after(day(OVERDUE), PAST_RETRY)?,
        Refresh::WhenDue,
        &world.signers()?,
        online(&world, &calls),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "again after the hour")
}

#[test]
fn a_cache_with_a_future_fetch_time_is_fetched_again() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-future-fetched-at")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&world.serve(day(LATER))?.1)?;
    cache.mark_attempt(day(LATER))?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        online(&world, &calls),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "future-dated cache refreshes")?;
    check(
        &run.source,
        &AnchorSource::Lists {
            fetched_at: day(FETCHED),
            stale: false,
        },
        "source",
    )?;
    let loaded = cache.load();
    check_true(
        loaded
            .iter()
            .all(|record| record.fetched_at() == day(FETCHED)),
        "every record carries the current fetch time",
    )?;

    let national = Uri::parse(NATIONAL_LOCATION.to_owned())?;
    let mixed: Vec<CachedList> = world
        .serve(day(LATER))?
        .1
        .into_iter()
        .map(|record| {
            let stamp = if *record.location() == national {
                day(FETCHED)
            } else {
                record.fetched_at()
            };
            CachedList::new(
                record.location().clone(),
                stamp,
                record.next_update(),
                record.bytes().to_vec(),
            )
        })
        .collect();
    let mixed_dir = TempDir::new("trusted-lists-future-fetched-at-mixed")?;
    let mixed_cache = ListCache::at(mixed_dir.path().to_path_buf());
    mixed_cache.store(&mixed)?;
    mixed_cache.mark_attempt(day(LATER))?;
    let mixed_calls = Cell::new(NOT_FETCHED);
    let _mixed_run = run_anchors(
        Some(&mixed_cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        online(&world, &mixed_calls),
        &mut discard,
    );
    check(
        &mixed_calls.get(),
        &FETCHED_ONCE,
        "mixed cache with one future-dated record refreshes",
    )
}

#[test]
fn a_missing_chain_can_refresh_a_cache_hit_once() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-chain")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&world.serve(day(FETCHED))?.1)?;
    let calls = Cell::new(NOT_FETCHED);
    let signers = world.signers()?;
    let load = |at, refresh| {
        run_anchors(
            Some(&cache),
            at,
            refresh,
            &signers,
            offline(&calls),
            &mut discard,
        )
    };
    let now = day(LATER);
    check(
        &load(now, Refresh::CacheOnly).on_missing_chain,
        &None,
        "offline",
    )?;
    check(
        &load(now, Refresh::WhenDue).on_missing_chain,
        &Some(Refresh::MissingChain),
        "eligible",
    )?;
    check(&calls.get(), &NOT_FETCHED, "cache hits")?;
    check(
        &load(now, Refresh::MissingChain).on_missing_chain,
        &None,
        "failed fetch is final",
    )?;
    check(
        &load(after(now, WITHIN_RETRY)?, Refresh::WhenDue).on_missing_chain,
        &None,
        "backoff",
    )?;
    check(
        &load(after(now, PAST_RETRY)?, Refresh::WhenDue).on_missing_chain,
        &Some(Refresh::MissingChain),
        "eligible again",
    )?;
    // Another verifier decided to retry against the same snapshot.
    let _racer = load(now, Refresh::MissingChain);
    check(&calls.get(), &FETCHED_ONCE, "only the requested refresh")
}
