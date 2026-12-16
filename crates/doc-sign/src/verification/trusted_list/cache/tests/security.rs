// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Security-focused cache tests: rollback rejection, per-list expiry
//! enforcement, and LOTL pivot chain signer rotation.

use core::cell::Cell;

use super::super::{
    AnchorSource, CacheEvent, LOTL_LOCATION, ListCache, Refresh, TrustedList, TrustedListError,
    TrustedLists, run_anchors,
};
use super::fixture::{
    ENDS, EU, FETCHED, INITIAL_SEQUENCE, ISSUED, LATER, LISTED_ANCHORS, NATIONAL_LOCATION,
    NEXT_UPDATE, NOT_FETCHED, OVERDUE, World, discard, offline, online, spec, transport,
};
use super::xml::{
    MIME_XML, TSL_TYPE_LOTL, TSL_TYPE_NATIONAL, identity, lotl_xml_at, national_xml_at, sign_list,
};
use crate::test_util::{TempDir, TestResult, check, check_true};
use crate::testkit::{TestCurve, TestKey, ca_extensions, certificate, day};

#[test]
fn rollback_of_lotl_or_national_list_is_rejected_and_newer_cache_is_kept() -> TestResult {
    const NEWER_SEQ: u64 = 5;
    const OLDER_SEQ: u64 = 4;
    let world = World::new();
    let dir = TempDir::new("trusted-lists-rollback")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    let calls = Cell::new(NOT_FETCHED);
    let first = run_anchors(
        Some(&cache),
        day(FETCHED),
        Refresh::WhenDue,
        &world.signers()?,
        transport(
            vec![
                (LOTL_LOCATION, world.lotl_bytes_at(NEWER_SEQ, LATER, ENDS)),
                (
                    NATIONAL_LOCATION,
                    world.national_bytes_at(NEWER_SEQ, LATER, ENDS),
                ),
            ],
            &calls,
        ),
        &mut discard,
    );
    check(&first.anchors.anchors().len(), &LISTED_ANCHORS, "seeded")?;

    // Replay an older signed LOTL (lower sequence number).
    let mut events = Vec::new();
    let calls = Cell::new(NOT_FETCHED);
    let replayed_lotl = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::Now,
        &world.signers()?,
        transport(
            vec![
                (LOTL_LOCATION, world.lotl_bytes_at(OLDER_SEQ, ISSUED, ENDS)),
                (
                    NATIONAL_LOCATION,
                    world.national_bytes_at(NEWER_SEQ, LATER, ENDS),
                ),
            ],
            &calls,
        ),
        &mut |event| events.push(event),
    );
    check_true(
        events.iter().any(|event| {
            matches!(
                event,
                CacheEvent::ListsNotFetched {
                    error: TrustedListError::Rollback
                }
            )
        }),
        "LOTL rollback is reported",
    )?;
    check(
        &replayed_lotl.anchors.anchors().len(),
        &LISTED_ANCHORS,
        "newer cached LOTL stays in use",
    )?;

    // Replay an equal-sequence LOTL with an earlier ListIssueDateTime.
    let mut same_seq_events = Vec::new();
    let calls = Cell::new(NOT_FETCHED);
    let _same_seq = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::Now,
        &world.signers()?,
        transport(
            vec![
                (LOTL_LOCATION, world.lotl_bytes_at(NEWER_SEQ, ISSUED, ENDS)),
                (
                    NATIONAL_LOCATION,
                    world.national_bytes_at(NEWER_SEQ, LATER, ENDS),
                ),
            ],
            &calls,
        ),
        &mut |event| same_seq_events.push(event),
    );
    check_true(
        same_seq_events.iter().any(|event| {
            matches!(
                event,
                CacheEvent::ListsNotFetched {
                    error: TrustedListError::Rollback
                }
            )
        }),
        "equal-sequence earlier-issued LOTL rollback is reported",
    )?;

    // Advance the LOTL, but replay an older national list (seq 4 < cached seq 5).
    const NEXT_LOTL_SEQ: u64 = 6;
    let calls = Cell::new(NOT_FETCHED);
    let national_rollback = run_anchors(
        Some(&cache),
        day(LATER),
        Refresh::Now,
        &world.signers()?,
        transport(
            vec![
                (
                    LOTL_LOCATION,
                    world.lotl_bytes_at(NEXT_LOTL_SEQ, LATER, ENDS),
                ),
                (
                    NATIONAL_LOCATION,
                    world.national_bytes_at(OLDER_SEQ, ISSUED, ENDS),
                ),
            ],
            &calls,
        ),
        &mut discard,
    );
    check(
        &national_rollback.anchors.anchors().len(),
        &LISTED_ANCHORS,
        "cached newer national list stays anchored",
    )?;
    let reloaded = TrustedLists::from_cache(&cache.load(), &world.signers()?)?;
    check(
        &reloaded.list_of_the_lists().sequence_number(),
        &NEXT_LOTL_SEQ,
        "new LOTL stored",
    )?;
    let nat_seq = reloaded
        .national()
        .first()
        .and_then(|entry| entry.outcome().ok())
        .map(TrustedList::sequence_number);
    check(
        &nat_seq,
        &Some(NEWER_SEQ),
        "rolled-back national list did not overwrite cached seq 5",
    )
}

#[test]
fn expired_lotl_is_rejected_on_initial_fetch_and_one_expired_national_list_does_not_block_fresh_fi()
-> TestResult {
    const SECOND_LOCATION: &str = "https://trusted-list.example/ee.xml";
    const SECOND_TERRITORY: &str = "EE";
    const SECOND_SERIAL: u8 = 4;
    let world = World::new();

    // 1. Fresh empty cache refuses an already-expired LOTL.
    let empty_dir = TempDir::new("trusted-lists-expired-initial")?;
    let empty_cache = ListCache::at(empty_dir.path().to_path_buf());
    let calls = Cell::new(NOT_FETCHED);
    let rejected = run_anchors(
        Some(&empty_cache),
        day(OVERDUE),
        Refresh::WhenDue,
        &world.signers()?,
        online(&world, &calls),
        &mut discard,
    );
    check(
        &rejected.source,
        &AnchorSource::Unavailable(TrustedListError::Expired),
        "expired LOTL rejected on initial fetch",
    )?;
    check_true(rejected.anchors.anchors().is_empty(), "no anchors")?;
    check_true(empty_cache.load().is_empty(), "nothing cached")?;

    // 2. Fresh LOTL with fresh FI + expired EE accepts FI and excludes EE.
    let second_ca_key = TestKey::derive(TestCurve::P256, b"second listed ca");
    let second_ca = certificate(
        &spec(SECOND_SERIAL, "Second Listed CA", ca_extensions()),
        &second_ca_key,
        &second_ca_key,
    );
    let extra_pointer = format!(
        "<OtherTSLPointer><ServiceDigitalIdentities>{}</ServiceDigitalIdentities><TSLLocation>{SECOND_LOCATION}</TSLLocation><AdditionalInformation><OtherInformation><TSLType>{TSL_TYPE_NATIONAL}</TSLType></OtherInformation><OtherInformation><SchemeTerritory>{SECOND_TERRITORY}</SchemeTerritory></OtherInformation><OtherInformation><ns3:MimeType>{MIME_XML}</ns3:MimeType></OtherInformation></AdditionalInformation></OtherTSLPointer>",
        identity(&world.national)
    );
    let lotl = sign_list(
        &lotl_xml_at(
            &world.national,
            INITIAL_SEQUENCE,
            ISSUED,
            ENDS,
            "",
            &extra_pointer,
        ),
        &world.lotl_key,
        &world.lotl,
    );
    let fi_fresh = world.national_bytes_at(INITIAL_SEQUENCE, ISSUED, ENDS);
    let ee_expired = sign_list(
        &national_xml_at(
            &second_ca,
            SECOND_TERRITORY,
            INITIAL_SEQUENCE,
            ISSUED,
            NEXT_UPDATE,
        ),
        &world.national_key,
        &world.national,
    );

    let dir = TempDir::new("trusted-lists-per-list-freshness")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    let calls = Cell::new(NOT_FETCHED);
    let run = run_anchors(
        Some(&cache),
        day(OVERDUE),
        Refresh::WhenDue,
        &world.signers()?,
        transport(
            vec![
                (LOTL_LOCATION, lotl),
                (NATIONAL_LOCATION, fi_fresh),
                (SECOND_LOCATION, ee_expired),
            ],
            &calls,
        ),
        &mut discard,
    );
    check(
        &run.anchors.anchors().len(),
        &LISTED_ANCHORS,
        "fresh FI anchors while expired EE is excluded",
    )?;
    check(&run.finnish_gap, &None, "FI has no gap")
}

#[test]
fn lotl_pivot_chain_advances_signers_online_and_re_verifies_offline_from_cache() -> TestResult {
    const PIVOT_1_LOCATION: &str = "https://ec.europa.eu/tools/lotl/eu-lotl-pivot-10.xml";
    const PIVOT_2_LOCATION: &str = "https://ec.europa.eu/tools/lotl/eu-lotl-pivot-20.xml";
    const EVIL_HTTP: &str = "http://ec.europa.eu/tools/lotl/eu-lotl-pivot-99.xml";
    const EVIL_ORIGIN: &str = "https://evil.example/tools/lotl/eu-lotl-pivot-99.xml";
    const PIVOT_1_SEQ: u64 = 10;
    const PIVOT_2_SEQ: u64 = 20;
    const CURRENT_SEQ: u64 = 30;
    const LOTL_2_SERIAL: u8 = 11;
    const LOTL_3_SERIAL: u8 = 12;
    const PIVOT_STORED_FILES: usize = 4;

    let world = World::new();
    let lotl_key_2 = TestKey::derive(TestCurve::P256, b"lotl signer gen 2");
    let lotl_cert_2 = certificate(
        &spec(LOTL_2_SERIAL, "Commission Signer Gen 2", Vec::new()),
        &lotl_key_2,
        &lotl_key_2,
    );
    let lotl_key_3 = TestKey::derive(TestCurve::P256, b"lotl signer gen 3");
    let lotl_cert_3 = certificate(
        &spec(LOTL_3_SERIAL, "Commission Signer Gen 3", Vec::new()),
        &lotl_key_3,
        &lotl_key_3,
    );

    let self_pointer = |next_cert: &[u8]| {
        format!(
            "<OtherTSLPointer><ServiceDigitalIdentities>{}</ServiceDigitalIdentities><TSLLocation>{LOTL_LOCATION}</TSLLocation><AdditionalInformation><OtherInformation><TSLType>{TSL_TYPE_LOTL}</TSLType></OtherInformation><OtherInformation><SchemeTerritory>{EU}</SchemeTerritory></OtherInformation><OtherInformation><ns3:MimeType>{MIME_XML}</ns3:MimeType></OtherInformation></AdditionalInformation></OtherTSLPointer>",
            identity(next_cert)
        )
    };

    // Archived pivots have expired NextUpdate (NEXT_UPDATE < OVERDUE) —
    // historical pivots must still verify the key rotation chain.
    let pivot_1 = sign_list(
        &lotl_xml_at(
            &world.national,
            PIVOT_1_SEQ,
            ISSUED,
            NEXT_UPDATE,
            "",
            &self_pointer(&lotl_cert_2),
        ),
        &world.lotl_key,
        &world.lotl,
    );
    let pivot_2 = sign_list(
        &lotl_xml_at(
            &world.national,
            PIVOT_2_SEQ,
            ISSUED,
            NEXT_UPDATE,
            "",
            &self_pointer(&lotl_cert_3),
        ),
        &lotl_key_2,
        &lotl_cert_2,
    );

    let scheme_uris = format!(
        "<SchemeInformationURI><URI xml:lang=\"en\">{EVIL_HTTP}</URI><URI xml:lang=\"en\">{EVIL_ORIGIN}</URI><URI xml:lang=\"en\">{PIVOT_2_LOCATION}</URI><URI xml:lang=\"en\">{PIVOT_1_LOCATION}</URI></SchemeInformationURI>"
    );
    let current_lotl = sign_list(
        &lotl_xml_at(
            &world.national,
            CURRENT_SEQ,
            OVERDUE,
            ENDS,
            &scheme_uris,
            &self_pointer(&lotl_cert_3),
        ),
        &lotl_key_3,
        &lotl_cert_3,
    );
    let current_fi = world.national_bytes_at(CURRENT_SEQ, OVERDUE, ENDS);

    let dir = TempDir::new("trusted-lists-pivots")?;
    let cache = ListCache::at(dir.path().to_path_buf());
    let requested = std::cell::RefCell::new(Vec::<String>::new());
    let served: Vec<(&str, Vec<u8>)> = vec![
        (LOTL_LOCATION, current_lotl.clone()),
        (PIVOT_2_LOCATION, pivot_2),
        (PIVOT_1_LOCATION, pivot_1),
        (NATIONAL_LOCATION, current_fi),
    ];
    let run = run_anchors(
        Some(&cache),
        day(OVERDUE),
        Refresh::WhenDue,
        &world.signers()?,
        |location| {
            let text = location.to_string();
            requested.borrow_mut().push(text.clone());
            served
                .iter()
                .find(|(at, _)| *at == text)
                .map(|(_, bytes)| bytes.clone())
        },
        &mut discard,
    );
    check(
        &run.anchors.anchors().len(),
        &LISTED_ANCHORS,
        "anchors verified through 2-hop pivot chain",
    )?;
    check(
        &run.finnish_gap,
        &None,
        "FI list anchored after pivot rotation",
    )?;
    check_true(
        !requested
            .borrow()
            .iter()
            .any(|url| url == EVIL_HTTP || url == EVIL_ORIGIN),
        "non-HTTPS and cross-origin pivot URIs were never requested",
    )?;
    check(
        &cache.load().len(),
        &PIVOT_STORED_FILES,
        "LOTL + 2 pivots + FI stored in cache",
    )?;

    // Offline cache re-verification starts from pinned gen-1 signers only
    // and re-verifies the entire pivot chain with zero network calls.
    let calls = Cell::new(NOT_FETCHED);
    let offline_run = run_anchors(
        Some(&cache),
        day(OVERDUE),
        Refresh::CacheOnly,
        &world.signers()?,
        offline(&calls),
        &mut discard,
    );
    check(&calls.get(), &NOT_FETCHED, "zero network calls offline")?;
    check(
        &offline_run.anchors.anchors().len(),
        &LISTED_ANCHORS,
        "offline pivot re-verification anchors FI",
    )?;

    // Subsequent WhenDue run recognizes stored pivots via read_count and
    // does not spuriously re-fetch.
    let calls = Cell::new(NOT_FETCHED);
    let cached_run = run_anchors(
        Some(&cache),
        day(OVERDUE),
        Refresh::WhenDue,
        &world.signers()?,
        offline(&calls),
        &mut discard,
    );
    check(
        &calls.get(),
        &NOT_FETCHED,
        "stored pivots do not trigger spurious refresh",
    )?;
    check(
        &cached_run.anchors.anchors().len(),
        &LISTED_ANCHORS,
        "cached pivot run still anchors",
    )?;

    // Forged / missing pivot bridge fails closed.
    let unbridged = TrustedLists::read(current_lotl, &world.signers()?, |_| None, day(OVERDUE));
    check(
        &unbridged.err(),
        &Some(TrustedListError::SignerNotEntitled),
        "without valid pivot bridge, rotated signer is refused",
    )
}
