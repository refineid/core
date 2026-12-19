// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Regression tests for post-gate LOTL prefetching (H6), damaged-cache
//! high-water mark preservation (H2), and nonblocking FIFO reads (M3).

use core::cell::Cell;
use std::fs;
use std::sync::Mutex;

use super::super::{
    AnchorSource, CacheEvent, LOTL_LOCATION, ListCache, Refresh, TrustedListError, run_anchors,
    run_anchors_with_prefetch,
};
use super::fixture::{
    ENDS, FETCHED, ISSUED, LATER, LISTED_ANCHORS, NATIONAL_LOCATION, NEXT_UPDATE, NOT_FETCHED,
    OVERDUE, World, discard,
};
use crate::test_util::{TempDir, TestResult, check, check_true};
use crate::testkit::day;

#[test]
fn expired_and_rolled_back_lotl_do_not_prefetch_national_lists() -> TestResult {
    const NEWER_SEQ: u64 = 5;
    const OLDER_SEQ: u64 = 4;

    let world = World::new();
    let dir = TempDir::new("trusted-lists-prefetch-gate")?;
    let cache = ListCache::at(dir.path().to_path_buf());

    // 1. Expired LOTL on initial fetch must never request the national list.
    let expired_requests: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let expired = run_anchors_with_prefetch(
        Some(&cache),
        day(OVERDUE),
        Refresh::WhenDue,
        &world.signers()?,
        &|uri| {
            let text = uri.to_string();
            if let Ok(mut list) = expired_requests.lock() {
                list.push(text.clone());
            }
            if text == LOTL_LOCATION {
                Some(world.lotl_bytes_at(NEWER_SEQ, ISSUED, NEXT_UPDATE))
            } else {
                Some(world.national_bytes_at(NEWER_SEQ, ISSUED, NEXT_UPDATE))
            }
        },
        &|_done, _total| {},
        &mut discard,
    );
    check(
        &expired.source,
        &AnchorSource::Unavailable(TrustedListError::Expired),
        "expired LOTL refused",
    )?;
    check_true(
        !expired_requests
            .lock()
            .expect("lock")
            .iter()
            .any(|u| u == NATIONAL_LOCATION),
        "expired LOTL never prefetched national list",
    )?;

    // 2. Seed seq 5, then offer rolled-back seq 4: national list must never be prefetched.
    let seeded = run_anchors_with_prefetch(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        &|uri| {
            if uri.to_string() == LOTL_LOCATION {
                Some(world.lotl_bytes_at(NEWER_SEQ, LATER, ENDS))
            } else {
                Some(world.national_bytes_at(NEWER_SEQ, LATER, ENDS))
            }
        },
        &|_done, _total| {},
        &mut discard,
    );
    check(&seeded.anchors.anchors().len(), &LISTED_ANCHORS, "seeded")?;

    let rollback_requests: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let _rolled = run_anchors_with_prefetch(
        Some(&cache),
        day(LATER),
        Refresh::Now,
        &world.signers()?,
        &|uri| {
            let text = uri.to_string();
            if let Ok(mut list) = rollback_requests.lock() {
                list.push(text.clone());
            }
            if text == LOTL_LOCATION {
                Some(world.lotl_bytes_at(OLDER_SEQ, ISSUED, ENDS))
            } else {
                Some(world.national_bytes_at(NEWER_SEQ, LATER, ENDS))
            }
        },
        &|_done, _total| {},
        &mut discard,
    );
    check_true(
        !rollback_requests
            .lock()
            .expect("lock")
            .iter()
            .any(|u| u == NATIONAL_LOCATION),
        "rolled-back LOTL never prefetched national list",
    )
}

#[test]
fn damaged_cache_body_still_enforces_manifest_lotl_high_water_mark() -> TestResult {
    const HIGH_SEQ: u64 = 10;
    const LOW_SEQ: u64 = 9;

    let world = World::new();
    let dir = TempDir::new("trusted-lists-hwm-damaged")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    let seeded = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        |uri| {
            if uri.to_string() == LOTL_LOCATION {
                Some(world.lotl_bytes_at(HIGH_SEQ, LATER, ENDS))
            } else {
                Some(world.national_bytes_at(HIGH_SEQ, LATER, ENDS))
            }
        },
        &mut discard,
    );
    check(&seeded.anchors.anchors().len(), &LISTED_ANCHORS, "seeded")?;

    // Corrupt a `.list` body file while leaving `manifest` intact.
    for entry in fs::read_dir(dir.path())? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "list") {
            fs::write(&path, b"corrupted")?;
            break;
        }
    }
    check_true(cache.load().is_empty(), "damaged cache yields no records")?;

    let mut events = Vec::new();
    let calls = Cell::new(NOT_FETCHED);
    let replayed = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::Now,
        &world.signers()?,
        |uri| {
            calls.set(calls.get() + 1);
            if uri.to_string() == LOTL_LOCATION {
                Some(world.lotl_bytes_at(LOW_SEQ, ISSUED, ENDS))
            } else {
                Some(world.national_bytes_at(LOW_SEQ, ISSUED, ENDS))
            }
        },
        &mut |event| events.push(event),
    );
    check(
        &replayed.source,
        &AnchorSource::Unavailable(TrustedListError::Rollback),
        "lower sequence rejected despite damaged list body",
    )?;
    check_true(
        events.iter().any(|event| {
            matches!(
                event,
                CacheEvent::ListsNotFetched {
                    error: TrustedListError::Rollback
                }
            )
        }),
        "rollback event emitted",
    )
}

#[test]
fn concurrent_national_rollback_orphan_overflow_and_unverified_store_are_blocked() -> TestResult {
    const LOTL_SEQ: u64 = 20;
    const NAT_BASE_SEQ: u64 = 40;
    const NAT_OLDER_SEQ: u64 = 41;
    const NAT_NEWER_SEQ: u64 = 42;
    const ORPHAN_COUNT: usize = 135;

    let world = World::new();
    let dir = TempDir::new("trusted-lists-concurrent-national")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    let signers = world.signers()?;

    // Seed LOTL 20 + national 40.
    let seeded = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &signers,
        |uri| {
            if uri.to_string() == LOTL_LOCATION {
                Some(world.lotl_bytes_at(LOTL_SEQ, LATER, ENDS))
            } else {
                Some(world.national_bytes_at(NAT_BASE_SEQ, LATER, ENDS))
            }
        },
        &mut discard,
    );
    check(&seeded.anchors.anchors().len(), &LISTED_ANCHORS, "seeded")?;

    // Public `store()` must refuse overwriting an authenticated cache floor.
    let (_lists, lower_records) = world.serve(day(FETCHED))?;
    let store_err = cache.store(&lower_records);
    check_true(
        matches!(store_err, Err(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "public store refused once authenticated floor exists",
    )?;

    // Drop 135 orphan `.list` files (above 128) simulating an interrupted cleanup:
    // readable manifest and its LOTL floor must survive.
    for index in 0..ORPHAN_COUNT {
        fs::write(
            dir.path().join(format!("orphan-{index:04}.list")),
            b"orphan",
        )?;
    }
    check_true(
        !cache.load().is_empty(),
        "manifest still loads despite >128 orphan .list files",
    )?;

    // Simulate a slower writer (national 41) racing a faster writer that commits
    // national 42 under the same LOTL 20 while the slower writer is mid-fetch.
    let raced = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::Now,
        &signers,
        |uri| {
            if uri.to_string() == LOTL_LOCATION {
                // While this fetch is in flight, another writer commits national 42.
                let _other = run_anchors(
                    Some(&cache),
                    day(LATER),
                    Refresh::Now,
                    &signers,
                    |u| {
                        if u.to_string() == LOTL_LOCATION {
                            Some(world.lotl_bytes_at(LOTL_SEQ, LATER, ENDS))
                        } else {
                            Some(world.national_bytes_at(NAT_NEWER_SEQ, LATER, ENDS))
                        }
                    },
                    &mut discard,
                );
                Some(world.lotl_bytes_at(LOTL_SEQ, LATER, ENDS))
            } else {
                Some(world.national_bytes_at(NAT_OLDER_SEQ, LATER, ENDS))
            }
        },
        &mut discard,
    );
    check(&raced.anchors.anchors().len(), &LISTED_ANCHORS, "anchored")?;
    let reloaded = super::super::TrustedLists::from_cache(&cache.load(), &signers)?;
    let nat_seq = reloaded
        .national()
        .first()
        .and_then(|entry| entry.outcome().ok())
        .map(super::super::TrustedList::sequence_number);
    check(
        &nat_seq,
        &Some(NAT_NEWER_SEQ),
        "slower concurrent writer did not regress national seq 42 to 41",
    )?;

    // Corrupt a trailing manifest line: header floor (LOTL 20) still blocks
    // a seq 19 downgrade and public `store()`.
    const LOWER_LOTL_SEQ: u64 = 19;
    let manifest_path = dir.path().join("manifest");
    let mut manifest_text = fs::read_to_string(&manifest_path)?;
    manifest_text.push_str("entry: not-a-valid-sha256\n");
    fs::write(&manifest_path, manifest_text)?;
    let damaged_store = cache.store(&lower_records);
    check_true(
        matches!(damaged_store, Err(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied),
        "public store refused on damaged manifest",
    )?;
    let downgraded = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::Now,
        &signers,
        |uri| {
            if uri.to_string() == LOTL_LOCATION {
                Some(world.lotl_bytes_at(LOWER_LOTL_SEQ, ISSUED, ENDS))
            } else {
                Some(world.national_bytes_at(NAT_NEWER_SEQ, LATER, ENDS))
            }
        },
        &mut discard,
    );
    check(
        &downgraded.source,
        &AnchorSource::Unavailable(TrustedListError::Rollback),
        "corrupt manifest entry still preserves LOTL 20 floor against seq 19",
    )
}
