// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Each test verifies complete files. No live answer is part of an archive.

use super::fixtures::{
    ANSWERED, DIRECT_SIGNER_SERIAL, ENDS, NOW, REVOKED_EARLY, ROOT, Signer, Stamp, only, tamper,
    with_document_timestamp, with_document_timestamp_at,
};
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
    let file = DocumentFile::from_file(std::io::Cursor::new(with_document_timestamp(
        &world, &signed,
    )))
    .expect("PDF");
    let report = verify(&file, &world.anchors(), day(ENDS)).expect("readable");
    let validity = only(&report)
        .level()
        .archive_validity()
        .expect("archive evidence");
    assert!(validity.expired());
    assert_eq!(report.verdict(), Verdict::Valid);
}

#[test]
fn an_archive_cannot_predate_a_signature_timestamp_it_covers() {
    let world = World::new();
    let pdf = world.pdf(Signer::Issued, Stamp::Anchored, &world.lt_material(None));
    let reversed = with_document_timestamp_at(&world, &pdf, day(REVOKED_EARLY));
    let report = world.verify(reversed).expect("readable");
    assert_eq!(only(&report).level(), SignatureLevel::LongTerm);
}

#[test]
fn removing_sealed_answers_is_an_unpermitted_revision() {
    let world = World::new();
    let store = world.lt_material(None);
    let signed = world.pdf(Signer::Issued, Stamp::Anchored, &store);
    let sealed = with_document_timestamp(&world, &signed);
    let mut replaced =
        append_validation_store(&sealed, &store.certificates, &[], &[]).expect("DSS");
    // The writer normally merges arrays. Clear only the *new* revision's
    // OCSP references in place so every signed byte and xref stays intact.
    let update = &mut replaced[sealed.len()..];
    let key = b"/OCSPs";
    let at = update
        .windows(key.len())
        .position(|field| field == key)
        .expect("OCSPs");
    let array = &mut update[at..];
    let first = array.iter().position(|byte| *byte == b'[').expect("start") + 1;
    let end = array.iter().position(|byte| *byte == b']').expect("end");
    array[first..end].fill(b' ');
    let report = world.verify(replaced).expect("readable");
    assert_eq!(only(&report).level(), SignatureLevel::Unverified);
    assert_eq!(report.verdict(), Verdict::NotValid);
}

#[test]
fn a_cades_proof_and_a_later_pdf_archive_have_separate_answer_pools() {
    use super::archive_helpers::{ARCHIVED, ArchiveAuthority, ArchiveFault, archived_pdf};
    use crate::cades::DigestAlgorithm;
    use crate::pades::{DEFAULT_SIGNATURE_CAPACITY, prepare_document_timestamp};
    use crate::testkit::timestamp_token;
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let signed = archived_pdf(&world, &archive, ArchiveFault::Sound);
    let response = world.ocsp(
        &world.root,
        ROOT,
        &world.root_key,
        DIRECT_SIGNER_SERIAL,
        None,
        ARCHIVED,
    );
    let stored = append_validation_store(&signed, &[], &[response], &[]).expect("DSS");
    let placeholder =
        prepare_document_timestamp(&stored, DEFAULT_SIGNATURE_CAPACITY).expect("timestamp");
    let digest = placeholder.digest(DigestAlgorithm::Sha256);
    let token = timestamp_token(
        &archive.tsa,
        &archive.key,
        DigestAlgorithm::Sha256,
        &digest,
        day(NOW),
    );
    let sealed = placeholder.finish(&token).expect("finish");
    let file = DocumentFile::from_file(std::io::Cursor::new(sealed.clone())).expect("PDF");
    let report = verify(&file, &archive.anchors(&world), day(NOW)).expect("readable");
    let signature = only(&report);
    assert_eq!(signature.proof_of_existence(), Some(day(ARCHIVED)));
    assert!(signature.level().archive_validity().is_some());

    let revoked = world.ocsp(
        &world.root,
        ROOT,
        &world.root_key,
        DIRECT_SIGNER_SERIAL,
        Some(day(REVOKED_EARLY)),
        NOW,
    );
    let updated = append_validation_store(&sealed, &[], &[revoked], &[]).expect("updated DSS");
    let file = DocumentFile::from_file(std::io::Cursor::new(updated)).expect("PDF");
    let report = verify(&file, &archive.anchors(&world), day(NOW)).expect("readable");
    assert_eq!(only(&report).level(), SignatureLevel::Timestamped);
}

#[test]
fn a_new_signature_cannot_reset_document_archive_chronology() {
    use super::fixtures::judged;
    use crate::verification::exactly;
    let world = World::new();
    let first = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let archived = with_document_timestamp_at(&world, &first, day(NOW));
    let signed = world.sign_pdf(
        archived,
        Signer::Issued,
        Stamp::Anchored,
        &world.lt_material(None),
    );
    let reversed = with_document_timestamp(&world, &signed);
    let report = world.verify(reversed).expect("readable");
    let [_, second] = exactly(report.rows(), "two signatures");
    assert_eq!(judged(second).level(), SignatureLevel::LongTerm);
}

#[test]
fn a_document_stamp_cannot_predate_a_different_signers_token() {
    use super::fixtures::judged;
    use crate::verification::exactly;
    let world = World::new();
    let first = world.pdf(Signer::Issued, Stamp::None, &world.lt_material(None));
    let signed = world.sign_pdf(
        first,
        Signer::Direct,
        Stamp::Anchored,
        &ValidationMaterial::default(),
    );
    let reversed = with_document_timestamp_at(&world, &signed, day(REVOKED_EARLY));
    let report = world.verify(reversed).expect("readable");
    let [first, _] = exactly(report.rows(), "two signatures");
    assert_eq!(judged(first).level(), SignatureLevel::LongTerm);
}
