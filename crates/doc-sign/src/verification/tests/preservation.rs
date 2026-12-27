// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Each test verifies complete files. No live answer is part of an archive.

use super::fixtures::{ANSWERED, ENDS, Signer, Stamp, only, tamper, with_document_timestamp};
use super::world::World;
use crate::pades::append_validation_store;
use crate::testkit::day;
use crate::validation::ValidationMaterial;
use crate::verification::{DocumentFile, Revocation, SignatureLevel, Verdict, verify};

#[test]
fn basic_integrity_is_independent_of_signer_trust() {
    let world = World::new();
    let pdf = world.pdf(
        Signer::Direct,
        Stamp::SelfMade,
        &ValidationMaterial::default(),
    );
    let report = world.verify(pdf.clone()).expect("readable");
    assert_eq!(only(&report).level(), SignatureLevel::Basic);
    assert!(!report.is_valid());
    let altered = world.verify(tamper(pdf)).expect("readable");
    assert_eq!(only(&altered).level(), SignatureLevel::Unverified);
}

#[test]
fn a_live_good_answer_does_not_upgrade_a_timestamp_to_lt() {
    let world = World::new();
    let pdf = world.pdf(
        Signer::Direct,
        Stamp::Anchored,
        &ValidationMaterial::default(),
    );
    let report = world
        .verify(pdf)
        .expect("readable")
        .with_live_revocation(|_| Revocation::Good { at: day(ANSWERED) });
    assert!(report.is_valid());
    assert_eq!(only(&report).level(), SignatureLevel::Timestamped);
}

#[test]
fn lt_needs_proven_time_and_retained_values_for_each_link() {
    let world = World::new();
    let mut store = world.lt_material(None);
    let level = |stamp, material: &ValidationMaterial| {
        let pdf = world.pdf(Signer::Issued, stamp, material);
        only(&world.verify(pdf).expect("readable")).level()
    };
    assert_eq!(level(Stamp::None, &store), SignatureLevel::Basic);
    assert_eq!(level(Stamp::Anchored, &store), SignatureLevel::LongTerm);
    let _ = store.ocsp_responses.pop();
    assert_eq!(level(Stamp::Anchored, &store), SignatureLevel::Timestamped);
}

#[test]
fn only_the_revision_protected_by_the_archive_can_supply_its_dss() {
    let world = World::new();
    let store = world.lt_material(None);
    let signed = world.pdf(
        Signer::Issued,
        Stamp::Anchored,
        &ValidationMaterial::default(),
    );
    let early = with_document_timestamp(&world, &signed);
    let with_dss = append_validation_store(
        &early,
        &store.certificates,
        &store.ocsp_responses,
        &store.crls,
    )
    .expect("DSS");
    let report = world.verify(with_dss.clone()).expect("readable");
    assert_eq!(only(&report).level(), SignatureLevel::LongTerm);
    let renewed = with_document_timestamp(&world, &with_dss);
    let report = world.verify(renewed).expect("readable");
    let validity = only(&report)
        .level()
        .archive_validity()
        .expect("renewal covers all retained answers");
    assert!(!validity.expired());
    assert_eq!(validity.until(), day(ENDS));
}

#[test]
fn archive_renewal_boundary_is_not_signature_expiration() {
    let world = World::new();
    let signed = world.pdf(Signer::Issued, Stamp::Anchored, &world.lt_material(None));
    let file = DocumentFile::from_file(with_document_timestamp(&world, &signed)).expect("PDF");
    let report = verify(&file, &world.anchors(), day(ENDS)).expect("readable");
    let validity = only(&report)
        .level()
        .archive_validity()
        .expect("archive evidence");
    assert!(validity.expired());
    assert_eq!(report.verdict(), Verdict::Valid);
}
