// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Source display formatting, cache events, Finnish list gap reporting,
//! pointer discovery, and parallel prefetching.

use core::cell::Cell;

use super::super::{
    AnchorSource, CacheEvent, FinnishListGap, LOTL_LOCATION, ListCache, ListFailure, Mutex,
    PARALLEL_FETCHES, PoisonError, Refresh, TrustedList, TrustedListError, Uri, national_locations,
    prefetch, run_anchors,
};
use super::fixture::{
    FETCHED, FETCHED_ONCE, LATER, LISTS_DIRECTORY, LOTL_OPERATOR, NATIONAL_LOCATION, NOT_FETCHED,
    PROVIDER, WITHIN_RETRY, World, after, discard, offline, online, tampered, transport,
};
use crate::test_util::{TempDir, TestResult, check, check_true};
use crate::testkit::day;

const TWO_CACHE_EVENTS: usize = 2;

#[test]
fn the_source_says_when_the_lists_were_fetched_or_why_there_are_none() -> TestResult {
    check(
        &AnchorSource::Lists {
            fetched_at: day(FETCHED),
            stale: false,
        }
        .to_string(),
        &"trusted lists fetched 2026-06-20T12:00:00Z".to_owned(),
        "fetched",
    )?;
    check(
        &AnchorSource::Lists {
            fetched_at: day(FETCHED),
            stale: true,
        }
        .to_string(),
        &"trusted lists fetched 2026-06-20T12:00:00Z, past their next update".to_owned(),
        "stale",
    )?;
    check(
        &AnchorSource::Unavailable(TrustedListError::NotFetched).to_string(),
        &"trusted lists not fetched yet, nothing can be anchored: \
          the list of the lists was not fetched"
            .to_owned(),
        "unavailable",
    )
}

#[test]
fn the_finnish_list_that_read_leaves_no_gap() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-finnish-read")?;
    let cache = ListCache::at(dir.path().join(LISTS_DIRECTORY));
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        online(&world, &calls),
        &mut discard,
    );
    check(&run.finnish_gap, &None, "no gap")
}

#[test]
fn a_finnish_list_that_does_not_arrive_is_a_gap_beside_the_lists() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-finnish-missing")?;
    let cache = ListCache::at(dir.path().join(LISTS_DIRECTORY));
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        transport(vec![(LOTL_LOCATION, world.lotl_bytes())], &calls),
        &mut discard,
    );
    check_true(
        matches!(run.source, AnchorSource::Lists { .. }),
        "the list of the lists is at hand",
    )?;
    check(
        &run.finnish_gap,
        &Some(FinnishListGap::Failed(ListFailure::NotFetched)),
        "the Finnish list is the gap",
    )
}

#[test]
fn a_list_of_the_lists_without_a_finnish_pointer_is_a_gap() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-finnish-unpointed")?;
    let cache = ListCache::at(dir.path().join(LISTS_DIRECTORY));
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        transport(vec![(LOTL_LOCATION, world.lotl_without_pointers())], &calls),
        &mut discard,
    );
    check(
        &run.finnish_gap,
        &Some(FinnishListGap::NotPointedAt),
        "no Finnish pointer",
    )
}

#[test]
fn a_cache_without_the_finnish_list_is_fetched_again() -> TestResult {
    // The first fetch got the list of the lists but not the Finnish
    // list; a later run fetches again instead of keeping the gap for
    // the cache's thirty days.
    let world = World::new();
    let dir = TempDir::new("trusted-lists-finnish-later")?;
    let cache = ListCache::at(dir.path().join(LISTS_DIRECTORY));
    let calls = Cell::new(NOT_FETCHED);
    let _first = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        transport(vec![(LOTL_LOCATION, world.lotl_bytes())], &calls),
        &mut discard,
    );
    let calls = Cell::new(NOT_FETCHED);
    let soon = run_anchors(
        Some(&cache),
        after(day(FETCHED), WITHIN_RETRY)?,
        Refresh::WhenDue,
        &world.signers()?,
        online(&world, &calls),
        &mut discard,
    );
    check(&calls.get(), &NOT_FETCHED, "not again within the hour")?;
    check_true(soon.finnish_gap.is_some(), "the gap stays meanwhile")?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::WhenDue,
        &world.signers()?,
        online(&world, &calls),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "fetched again")?;
    check(&run.finnish_gap, &None, "the Finnish list is at hand")
}

#[test]
fn prefetch_returns_each_location_once_with_its_bytes() -> TestResult {
    /// Locations each thread takes, so that a thread takes several.
    const PER_THREAD: usize = 3;
    /// The one location nothing is served at.
    const UNSERVED: &str = "https://trusted-list.example/unserved.xml";
    let mut locations = vec![Uri::parse(UNSERVED.to_owned())?];
    for index in 0..PARALLEL_FETCHES * PER_THREAD {
        locations.push(Uri::parse(format!(
            "https://trusted-list.example/{index}.xml"
        ))?);
    }
    let served = |location: &Uri| {
        let text = location.to_string();
        (text != UNSERVED).then(|| text.into_bytes())
    };
    let heard = Mutex::new(Vec::new());
    let fetched = prefetch(&locations, served, &|count, total| {
        heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((count, total));
    });
    check(&fetched.len(), &locations.len(), "one result per location")?;
    let mut heard = heard.into_inner().unwrap_or_else(PoisonError::into_inner);
    heard.sort_unstable();
    let expected: Vec<(usize, usize)> = (1..=locations.len())
        .map(|count| (count, locations.len()))
        .collect();
    check(&heard, &expected, "progress counts every arrival once")?;
    for location in &locations {
        let found: Vec<_> = fetched.iter().filter(|(at, _)| at == location).collect();
        check(&found.len(), &FETCHED_ONCE, "fetched once")?;
        check(
            &found.first().and_then(|(_, bytes)| bytes.clone()),
            &served(location),
            "its own bytes, or none",
        )?;
    }
    Ok(())
}

#[test]
fn national_locations_are_the_pointers_the_lists_follow() -> TestResult {
    let world = World::new();
    let lotl = TrustedList::read(world.lotl_bytes(), &world.signers()?)?;
    check(
        &national_locations(&lotl),
        &vec![Uri::parse(NATIONAL_LOCATION.to_owned())?],
        "the national list's location",
    )
}

#[test]
fn an_unreadable_cache_and_a_failed_fetch_are_reported() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-reported")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&tampered(
        &world.serve(day(FETCHED))?.1,
        LOTL_OPERATOR,
        PROVIDER,
    ))?;
    let calls = Cell::new(NOT_FETCHED);
    let mut events = Vec::new();
    let run = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::WhenDue,
        &world.signers()?,
        offline(&calls),
        &mut |event| events.push(event),
    );
    check(
        &run.source,
        &AnchorSource::Unavailable(TrustedListError::NotFetched),
        "source",
    )?;
    check(&events.len(), &TWO_CACHE_EVENTS, "two events")?;
    check_true(
        matches!(events[0], CacheEvent::CachedListsUnreadable { .. }),
        "the cache did not read",
    )?;
    check_true(
        matches!(events[1], CacheEvent::ListsNotFetched { .. }),
        "the fetch failed",
    )
}

#[test]
fn a_first_run_offline_reports_the_failed_fetch() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-reported-first")?;
    let cache = ListCache::at(dir.path().join(LISTS_DIRECTORY));
    let calls = Cell::new(NOT_FETCHED);
    let mut events = Vec::new();
    let run = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        offline(&calls),
        &mut |event| events.push(event),
    );
    check(
        &run.source,
        &AnchorSource::Unavailable(TrustedListError::NotFetched),
        "source",
    )?;
    check(&events.len(), &1, "one event")?;
    check_true(
        matches!(events[0], CacheEvent::ListsNotFetched { .. }),
        "the fetch failed",
    )
}
