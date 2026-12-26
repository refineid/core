// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Cache storage layout, file permissions, tampering recovery, partial
//! refresh retention, unpointed-list pruning, and atomic staging writes.

use core::cell::Cell;
use std::fs;

#[cfg(unix)]
use super::super::{ACCESS_BITS, DIR_MODE_FLAGS, FILE_MODE_FLAGS};
use super::super::{
    AnchorSource, CachedList, KEY_LOCATION, KEY_SEPARATOR, LIST_EXTENSION, LISTS_OF_THE_LISTS,
    LOTL_LOCATION, ListCache, MAX_TEMP_ATTEMPTS, Refresh, TrustedListError, run_anchors,
    temporary_path, write_atomically_with_suffix,
};
use super::fixture::{
    CA, ENDS, FETCHED, FETCHED_ONCE, LATER, LISTED_ANCHORS, LISTS_DIRECTORY, LOTL_OPERATOR,
    NATIONAL_LOCATION, NOT_FETCHED, OVERDUE, PROVIDER, STORED_FILES, World, discard, offline,
    online, tampered, transport, unlisted_count,
};
use crate::test_util::{TempDir, TestResult, check, check_true};
use crate::testkit::day;

#[test]
fn a_first_run_fetches_and_stores_owner_only_files() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-first")?;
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
    check(&calls.get(), &FETCHED_ONCE, "fetched once")?;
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
        "the listed CA is the anchor",
    )?;
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, stat};
        let mode = Mode::from_raw_mode(stat(dir.path().join(LISTS_DIRECTORY).as_path())?.st_mode)
            .intersection(ACCESS_BITS);
        check(&mode, &DIR_MODE_FLAGS, "directory mode")?;
        for entry in fs::read_dir(dir.path().join(LISTS_DIRECTORY))? {
            let mode = Mode::from_raw_mode(stat(entry?.path().as_path())?.st_mode)
                .intersection(ACCESS_BITS);
            check(&mode, &FILE_MODE_FLAGS, "file mode")?;
        }
    }
    let entries = fs::read_dir(dir.path().join(LISTS_DIRECTORY))?.collect::<Result<Vec<_>, _>>()?;
    let lists = entries
        .iter()
        .filter(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|ext| ext == LIST_EXTENSION)
        })
        .count();
    check(&lists, &STORED_FILES, "one file per list")?;
    check(
        &cache.attempted_at(),
        &Some(day(FETCHED)),
        "the fetch time is recorded",
    )
}

#[test]
fn stored_records_read_back_as_they_were() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-round-trip")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    let (_lists, records) = world.serve(day(FETCHED))?;
    cache.store(&records)?;
    let mut loaded = cache.load();
    loaded.sort_by_key(|record| record.location().to_string());
    let mut expected = records;
    expected.sort_by_key(|record| record.location().to_string());
    check(&loaded, &expected, "records")
}

#[test]
fn a_cached_national_list_that_no_longer_reads_is_fetched_again() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-tampered-national")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&tampered(&world.serve(day(FETCHED))?.1, CA, PROVIDER))?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::WhenDue,
        &world.signers()?,
        offline(&calls),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "a fetch was tried")?;
    check(
        &run.anchors.anchors().len(),
        &unlisted_count(),
        "the national list yields nothing",
    )
}

#[test]
fn a_cached_list_of_the_lists_that_no_longer_reads_leaves_the_lists_unavailable() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-tampered-lotl")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&tampered(
        &world.serve(day(FETCHED))?.1,
        LOTL_OPERATOR,
        PROVIDER,
    ))?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(LATER),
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
    )
}

#[test]
fn a_file_without_a_record_does_not_read() -> TestResult {
    let dir = TempDir::new("trusted-lists-garbage")?;
    dir.write("garbage.list", b"synthetic bytes without a record")?;
    dir.write(
        "partial.list",
        format!("{KEY_LOCATION}{KEY_SEPARATOR}{LOTL_LOCATION}\n\nlist").as_bytes(),
    )?;
    check_true(
        ListCache::at(dir.path().to_path_buf()).load().is_empty(),
        "nothing reads",
    )
}

#[test]
fn a_national_list_that_fails_in_a_refresh_keeps_its_cached_copy() -> TestResult {
    const NEXT_SEQUENCE: u64 = 2;
    let world = World::new();
    let dir = TempDir::new("trusted-lists-keep-national")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&world.serve(day(FETCHED))?.1)?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::Now,
        &world.signers()?,
        transport(
            vec![(
                LOTL_LOCATION,
                world.lotl_bytes_at(NEXT_SEQUENCE, LATER, ENDS),
            )],
            &calls,
        ),
        &mut discard,
    );
    check(&calls.get(), &FETCHED_ONCE, "refreshed")?;
    check(
        &run.anchors.anchors().len(),
        &(unlisted_count() + LISTED_ANCHORS),
        "the fresh cached national list still yields its anchor",
    )?;
    check(
        &run.source,
        &AnchorSource::Lists {
            fetched_at: day(FETCHED),
            stale: false,
        },
        "the oldest list sets the time",
    )?;
    let loaded = cache.load();
    let fetched_at = |location: &str| {
        loaded
            .iter()
            .find(|record| record.location().to_string() == location)
            .map(CachedList::fetched_at)
    };
    check(
        &fetched_at(LOTL_LOCATION),
        &Some(day(LATER)),
        "new list of the lists",
    )?;
    check(
        &fetched_at(NATIONAL_LOCATION),
        &Some(day(FETCHED)),
        "kept national list",
    )
}

#[test]
fn a_list_no_longer_pointed_at_leaves_the_cache() -> TestResult {
    const NEXT_SEQUENCE: u64 = 2;
    let world = World::new();
    let dir = TempDir::new("trusted-lists-unpointed")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    cache.store(&world.serve(day(FETCHED))?.1)?;
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(OVERDUE),
        Refresh::WhenDue,
        &world.signers()?,
        transport(
            vec![(
                LOTL_LOCATION,
                world.lotl_without_pointers_at(NEXT_SEQUENCE, OVERDUE, ENDS),
            )],
            &calls,
        ),
        &mut discard,
    );
    check(
        &run.anchors.anchors().len(),
        &unlisted_count(),
        "no national list",
    )?;
    let loaded = cache.load();
    check(
        &loaded.len(),
        &LISTS_OF_THE_LISTS,
        "only the list of the lists",
    )?;
    check_true(
        loaded
            .iter()
            .all(|record| record.location().to_string() == LOTL_LOCATION),
        "the national list is gone",
    )
}

#[test]
fn write_atomically_refuses_colliding_staging_file_and_retries() -> TestResult {
    const COLLIDING_SUFFIX: &str = "colliding";
    const FRESH_SUFFIX: &str = "fresh";
    const INITIAL_CONTENT: &str = "preexisting-staging";
    const PAYLOAD: &str = "trusted-list-payload";
    const FIRST_CALL: usize = 0;

    let dir = TempDir::new("trusted-lists-atomic-collision")?;
    let target = dir.path().join("eu.list");
    let colliding = temporary_path(&target, COLLIDING_SUFFIX);
    fs::write(&colliding, INITIAL_CONTENT.as_bytes())?;

    let calls = Cell::new(FIRST_CALL);
    write_atomically_with_suffix(&target, PAYLOAD.as_bytes(), || {
        let attempt = calls.get();
        calls.set(attempt.saturating_add(FETCHED_ONCE));
        if attempt == FIRST_CALL {
            Ok(COLLIDING_SUFFIX.to_owned())
        } else {
            Ok(FRESH_SUFFIX.to_owned())
        }
    })?;

    check(
        fs::read_to_string(&target)?.as_str(),
        PAYLOAD,
        "target carries atomic payload",
    )?;
    check(
        fs::read_to_string(&colliding)?.as_str(),
        INITIAL_CONTENT,
        "preexisting colliding staging file is untouched",
    )?;

    // Exhausting all retries on an occupied candidate fails closed after
    // exactly MAX_TEMP_ATTEMPTS without modifying either file or leaving
    // extra staging files behind.
    let exhausted_calls = Cell::new(FIRST_CALL);
    let exhausted = write_atomically_with_suffix(&target, b"overwrite", || {
        exhausted_calls.set(exhausted_calls.get().saturating_add(FETCHED_ONCE));
        Ok(COLLIDING_SUFFIX.to_owned())
    });
    check_true(
        matches!(exhausted, Err(ref error) if error.kind() == std::io::ErrorKind::AlreadyExists),
        "repeated collisions fail closed with AlreadyExists",
    )?;
    check(
        &exhausted_calls.get(),
        &MAX_TEMP_ATTEMPTS,
        "exhaustion attempts exactly MAX_TEMP_ATTEMPTS candidates",
    )?;
    check(
        fs::read_to_string(&target)?.as_str(),
        PAYLOAD,
        "target unchanged after retry exhaustion",
    )?;
    check(
        fs::read_to_string(&colliding)?.as_str(),
        INITIAL_CONTENT,
        "colliding file unchanged after retry exhaustion",
    )?;
    let mut entries: Vec<String> = fs::read_dir(dir.path())?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect();
    entries.sort();
    check(
        &entries,
        &vec!["eu.list".to_owned(), "eu.tmp.colliding".to_owned()],
        "no extra staging file left behind",
    )
}

#[cfg(unix)]
#[test]
fn write_atomically_refuses_exact_candidate_symlink_and_retries() -> TestResult {
    use rustix::fs::{Mode, stat};
    use std::os::unix::fs::symlink;

    const SYMLINK_SUFFIX: &str = "symlink";
    const DANGLING_SUFFIX: &str = "dangling";
    const FRESH_SUFFIX: &str = "fresh";
    const VICTIM_ORIGINAL: &str = "victim-original";
    const PAYLOAD: &str = "trusted-list-payload";
    const FIRST_CALL: usize = 0;
    const SECOND_CALL: usize = 1;

    let dir = TempDir::new("trusted-lists-atomic-symlink")?;
    let target = dir.path().join("fi.list");
    let victim = dir.path().join("victim.txt");
    let dangling_victim = dir.path().join("nonexistent-victim.txt");
    fs::write(&victim, VICTIM_ORIGINAL.as_bytes())?;

    let candidate_link = temporary_path(&target, SYMLINK_SUFFIX);
    symlink(&victim, &candidate_link)?;
    let dangling_link = temporary_path(&target, DANGLING_SUFFIX);
    symlink(&dangling_victim, &dangling_link)?;

    let calls = Cell::new(FIRST_CALL);
    write_atomically_with_suffix(&target, PAYLOAD.as_bytes(), || {
        let attempt = calls.get();
        calls.set(attempt.saturating_add(FETCHED_ONCE));
        if attempt == FIRST_CALL {
            Ok(SYMLINK_SUFFIX.to_owned())
        } else if attempt == SECOND_CALL {
            Ok(DANGLING_SUFFIX.to_owned())
        } else {
            Ok(FRESH_SUFFIX.to_owned())
        }
    })?;

    check(
        fs::read_to_string(&target)?.as_str(),
        PAYLOAD,
        "target carries atomic payload after skipping symlink candidates",
    )?;
    check(
        fs::read_to_string(&victim)?.as_str(),
        VICTIM_ORIGINAL,
        "existing symlink target file was never overwritten",
    )?;
    check_true(
        !dangling_victim.exists(),
        "dangling symlink target was never created",
    )?;
    check_true(
        fs::symlink_metadata(&candidate_link)?
            .file_type()
            .is_symlink(),
        "preexisting symlink was not unlinked",
    )?;
    check_true(
        fs::symlink_metadata(&dangling_link)?
            .file_type()
            .is_symlink(),
        "preexisting dangling symlink was not unlinked",
    )?;
    let mode = Mode::from_raw_mode(stat(target.as_path())?.st_mode).intersection(ACCESS_BITS);
    check(
        &mode,
        &FILE_MODE_FLAGS,
        "atomically written file is owner-only",
    )
}

#[test]
fn issuer_registry_reuses_only_intact_verified_generations() -> TestResult {
    let world = World::new();
    let dir = TempDir::new("trusted-lists-issuers")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    let mut registry = super::super::IssuerRegistry::default();
    let records = world.serve(day(FETCHED))?.1;
    let signers = world.signers()?;
    let calls = Cell::new(NOT_FETCHED);
    let verify = || {
        calls.set(calls.get() + FETCHED_ONCE);
        signers.clone()
    };
    cache.store(&records)?;
    let first = registry.resolve(&cache, day(FETCHED), verify);
    check(&first.len(), &LISTED_ANCHORS, "active issuer")?;
    check(
        &registry.resolve(&cache, day(LATER), verify),
        &first,
        "same issuer",
    )?;
    check_true(
        registry.resolve(&cache, day(OVERDUE), verify).is_empty(),
        "expired grant",
    )?;
    check(&calls.get(), &FETCHED_ONCE, "one verification")?;

    cache.store(&tampered(&records, CA, PROVIDER))?;
    check_true(
        registry.resolve(&cache, day(LATER), verify).is_empty(),
        "forged national list",
    )?;
    cache.store(&records)?;
    check(
        &registry.resolve(&cache, day(LATER), verify),
        &first,
        "recovered",
    )?;
    for entry in fs::read_dir(dir.path())? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == LIST_EXTENSION) {
            fs::write(path, b"damaged")?;
        }
    }
    check_true(
        registry.resolve(&cache, day(LATER), verify).is_empty(),
        "damaged record on warm lookup",
    )
}
