// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! PAdES and CAdES LTA archive timestamp verification tests.

use super::archive_helpers::{
    ARCHIVED, ArchiveAuthority, ArchiveFault, archive_kinds, archived_pdf, judged_on_expiry,
    verify_expired,
};
use super::fixtures::{Kind, STAMPED, Signer, UNCONFIRMED_REVOCATION, anchor, ders, kinds, only};
use super::world::World;
use crate::cades::DigestAlgorithm;
use crate::testkit::{attribute, day, timestamp_token};
use crate::timestamp::TimestampError;
use crate::verification::{AnchorRole, ArchiveForm, TrustAnchors, Verdict, exactly};
use refineid_cms::oid::known;

#[test]
fn an_lta_pdf_whose_signature_timestamp_authority_expired_stands_on_its_archive_timestamp() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let pdf = archived_pdf(&world, &archive, ArchiveFault::Sound);
    let report = verify_expired(pdf.clone(), &archive.anchors(&world));
    let signature = only(&report);
    assert_eq!(kinds(signature.timestamps()), [Kind::Claimed(day(STAMPED))]);
    assert_eq!(
        archive_kinds(signature),
        [(ArchiveForm::CadesV3, Kind::Anchored(day(ARCHIVED)))]
    );
    let [archived] = exactly(signature.archive_timestamps(), "one archive timestamp");
    let authority = archived.timestamp().authority().expect("a verified token");
    assert_eq!(ders(authority.chain()), [archive.root.as_slice()]);
    assert_eq!(signature.proof_of_existence(), Some(day(ARCHIVED)));
    assert_eq!(signature.validation_time(), day(ARCHIVED));
    assert!(signature.chain_anchored());
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);

    // Without the archive authority nothing proves existence, and the
    // signer, expired by now, is judged now.
    let unarchived = TrustAnchors::new(vec![anchor(&world.root, AnchorRole::CertificateIssuing)]);
    let report = verify_expired(pdf, &unarchived);
    assert_eq!(only(&report).proof_of_existence(), None);
    assert!(!report.is_valid());
}

#[test]
fn an_archive_index_naming_a_value_that_is_not_present_is_invalid() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let report = verify_expired(
        archived_pdf(&world, &archive, ArchiveFault::AbsentValue),
        &archive.anchors(&world),
    );
    let signature = only(&report);
    assert_eq!(
        archive_kinds(signature),
        [(
            ArchiveForm::CadesV3,
            Kind::Invalid(TimestampError::ImprintMismatch)
        )]
    );
    assert_eq!(signature.proof_of_existence(), None);
    assert!(!report.is_valid());
}

#[test]
fn a_tampered_indexed_value_makes_the_archive_timestamp_invalid() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let report = verify_expired(
        archived_pdf(&world, &archive, ArchiveFault::TamperedValue),
        &archive.anchors(&world),
    );
    let signature = only(&report);
    assert_eq!(
        archive_kinds(signature),
        [(
            ArchiveForm::CadesV3,
            Kind::Invalid(TimestampError::ImprintMismatch)
        )]
    );
    assert!(!report.is_valid());
}

#[test]
fn a_v2_archive_timestamp_is_counted_and_not_judged() {
    let world = World::new();
    let pdf = world.foreign_pdf(Signer::Direct, &[], |parts| {
        let token = timestamp_token(
            &world.tsa,
            &world.tsa_key,
            DigestAlgorithm::Sha256,
            &DigestAlgorithm::Sha256.digest(b"archive v2 input"),
            day(ARCHIVED),
        );
        parts.unsigned_attributes = vec![attribute(known::ARCHIVE_TIME_STAMP_V2, &token)];
    });
    let report = world.verify(pdf).expect("report");
    let signature = only(&report);
    assert_eq!(
        archive_kinds(signature),
        [(ArchiveForm::CadesV2, Kind::Unsupported)]
    );
    assert_eq!(signature.proof_of_existence(), None);
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}
#[test]
fn an_archive_attribute_holding_two_values_is_invalid() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let report = verify_expired(
        archived_pdf(&world, &archive, ArchiveFault::TwoValues),
        &archive.anchors(&world),
    );
    let signature = only(&report);
    assert_eq!(
        archive_kinds(signature),
        [(
            ArchiveForm::CadesV3,
            Kind::Invalid(TimestampError::Malformed(
                "archive-time-stamp-v3 holds more than one value"
            ))
        )]
    );
    assert_eq!(signature.proof_of_existence(), None);
    assert!(!report.is_valid());
}
#[test]
fn material_the_archive_index_covers_is_used_at_the_archive_time() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let (kinds, chain, verdict) = judged_on_expiry(
        &world,
        &archive,
        archived_pdf(&world, &archive, ArchiveFault::IntermediateCovered),
    );
    assert_eq!(
        kinds,
        [(ArchiveForm::CadesV3, Kind::Anchored(day(ARCHIVED)))]
    );
    assert!(chain);
    assert_eq!(verdict, UNCONFIRMED_REVOCATION);
}

#[test]
fn a_certificate_added_after_the_archive_timestamp_is_not_used_at_the_archive_time() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let (kinds, chain, verdict) = judged_on_expiry(
        &world,
        &archive,
        archived_pdf(&world, &archive, ArchiveFault::IntermediateAfter),
    );
    assert_eq!(
        kinds,
        [(ArchiveForm::CadesV3, Kind::Anchored(day(ARCHIVED)))]
    );
    assert!(
        !chain,
        "the intermediate is not covered by the archive index"
    );
    assert!(verdict != Verdict::Valid);
}

#[test]
fn an_unsigned_attribute_after_the_archive_timestamp_is_not_demanded() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let (kinds, _chain, verdict) = judged_on_expiry(
        &world,
        &archive,
        archived_pdf(&world, &archive, ArchiveFault::AttributeAfter),
    );
    assert_eq!(
        kinds,
        [(ArchiveForm::CadesV3, Kind::Anchored(day(ARCHIVED)))]
    );
    assert_eq!(verdict, UNCONFIRMED_REVOCATION);
}

#[test]
fn an_index_under_another_algorithm_than_the_token_is_invalid() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    let (kinds, _chain, _valid) = judged_on_expiry(
        &world,
        &archive,
        archived_pdf(&world, &archive, ArchiveFault::IndexAlgorithm),
    );
    assert_eq!(
        kinds,
        [(
            ArchiveForm::CadesV3,
            Kind::Invalid(TimestampError::ImprintMismatch)
        )]
    );
}

#[test]
fn a_token_with_no_index_or_two_is_invalid() {
    let world = World::new();
    let archive = ArchiveAuthority::new();
    for (fault, reason) in [
        (ArchiveFault::NoIndex, "ats-hash-index-v3 absent"),
        (ArchiveFault::TwoIndexes, "ats-hash-index-v3 repeated"),
    ] {
        let (kinds, _chain, verdict) =
            judged_on_expiry(&world, &archive, archived_pdf(&world, &archive, fault));
        assert_eq!(
            kinds,
            [(
                ArchiveForm::CadesV3,
                Kind::Invalid(TimestampError::Malformed(reason))
            )]
        );
        assert!(verdict != Verdict::Valid);
    }
}
