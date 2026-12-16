// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! PAdES, CAdES, ASiC-E format and document-level verification tests.

use super::fixtures::{
    DIRECT_SIGNER, GARBAGE_DER, Kind, NOTE, REVOKED_EARLY, RSA_SIGNER, STAMPED, SUBFILTER_PADES,
    SUBFILTER_PKCS7, SUBFILTER_UNKNOWN, Signer, Stamp, UNCONFIRMED_REVOCATION, judged, kind, only,
    tamper, with_document_timestamp,
};
use super::world::World;
use crate::cades::DigestAlgorithm;
use crate::document::Format;
use crate::pades::{
    DEFAULT_SIGNATURE_CAPACITY, SignatureMetadata, prepare, prepare_document_timestamp,
};
use crate::testkit::{
    CmsParts, SEQUENCE, attribute, cms, day, minimal_pdf, timestamp_token, tlv, utc_time,
};
use crate::timestamp::TimestampError;
use crate::validation::ValidationMaterial;
use crate::verification::cades::CadesReadError;
use crate::verification::{
    DocumentFailure, Revision, SignatureOutcome, SignerIdentity, TimestampReport,
    UnsupportedProfile, UnsupportedSignature, Verdict, exactly,
};
use refineid_cms::oid::known;

#[test]
fn a_document_timestamp_covering_the_signature_proves_existence() {
    let world = World::new();
    let signed = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let stamped = with_document_timestamp(&world, &signed);
    let length = stamped.len();
    let report = world.verify(stamped).expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert_eq!(signature.proof_of_existence(), Some(day(STAMPED)));
    assert_eq!(signature.revision(), Revision::LaterRevisionsHarmless);
    let [stamp] = exactly(report.document_timestamps(), "one document timestamp");
    assert_eq!(kind(stamp.timestamp()), Kind::Anchored(day(STAMPED)));
    assert_eq!(stamp.covers(), length);
    assert_eq!(
        signature.covering_document_timestamps(),
        report.document_timestamps(),
        "the signature names the document timestamp that covers it"
    );
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}

#[test]
fn a_signature_without_a_document_timestamp_is_covered_by_none() {
    let world = World::new();
    let report = world
        .verify(world.pdf(
            Signer::Direct,
            Stamp::Anchored,
            &ValidationMaterial::default(),
        ))
        .expect("report");
    assert!(only(&report).covering_document_timestamps().is_empty());
}

#[test]
fn a_document_timestamp_over_other_bytes_is_invalid_and_proves_nothing() {
    let world = World::new();
    let signed = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let placeholder =
        prepare_document_timestamp(&signed, DEFAULT_SIGNATURE_CAPACITY).expect("prepares");
    let token = timestamp_token(
        &world.tsa,
        &world.tsa_key,
        DigestAlgorithm::Sha256,
        &DigestAlgorithm::Sha256.digest(NOTE),
        day(STAMPED),
    );
    let report = world
        .verify(placeholder.finish(&token).expect("finishes"))
        .expect("report");
    assert_eq!(only(&report).proof_of_existence(), None);
    let [stamp] = exactly(report.document_timestamps(), "one document timestamp");
    assert!(matches!(
        stamp.timestamp(),
        TimestampReport::Invalid {
            error: TimestampError::ImprintMismatch,
            claimed_time: Some(_),
        }
    ));
    assert_eq!(
        stamp.timestamp().claimed_time(),
        Some(day(STAMPED)),
        "the token's claim is reported beside its failure"
    );
    assert_eq!(stamp.timestamp().proven_time(), None);
    assert_eq!(
        only(&report).covering_document_timestamps(),
        report.document_timestamps(),
        "a covering document timestamp is named whatever it was found to be"
    );
    assert_eq!(only(&report).verdict(), UNCONFIRMED_REVOCATION);
    assert_eq!(
        report.verdict(),
        UNCONFIRMED_REVOCATION,
        "a document timestamp that fails decides nothing"
    );
}

#[test]
fn a_changed_byte_in_the_signed_span_breaks_only_integrity() {
    let world = World::new();
    let pdf = tamper(world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default()));
    let report = world.verify(pdf).expect("report");
    let signature = only(&report);
    assert!(!signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert!(signature.chain_anchored());
    assert!(!report.is_valid());
}

#[test]
fn both_subfilters_verify_and_only_pades_requires_the_ess_binding() {
    let world = World::new();
    // `contentType` and `messageDigest` alone, no ESS attribute, under
    // the subfilter `subfilter` names.
    let unbound = |subfilter: &[u8]| {
        let placeholder = prepare(
            &minimal_pdf(),
            &SignatureMetadata::default(),
            DEFAULT_SIGNATURE_CAPACITY,
        )
        .expect("prepares")
        .respelled(SUBFILTER_PADES, subfilter);
        let content = placeholder.signed_octets();
        let parts = CmsParts::detached(&world.signer_key, &world.direct_signer, &content);
        placeholder.finish(&cms(&parts)).expect("fits")
    };

    let report = world.verify(unbound(SUBFILTER_PKCS7)).expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(
        signature.cryptographic_signature_valid(),
        "adbe.pkcs7.detached needs no ESS"
    );
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);

    let report = world.verify(unbound(SUBFILTER_PADES)).expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(
        !signature.cryptographic_signature_valid(),
        "ETSI.CAdES.detached requires the ESS binding"
    );
}

#[test]
fn a_pades_signature_with_a_signing_time_attribute_is_not_valid() {
    let world = World::new();
    let signing_time = attribute(known::SIGNING_TIME, &utc_time(day(STAMPED)));
    let report = world
        .verify(world.foreign_pdf(Signer::Direct, &[signing_time], |_parts| {}))
        .expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(!signature.cryptographic_signature_valid());
    assert!(!report.is_valid());

    let report = world
        .verify(world.foreign_pdf(Signer::Direct, &[], |_parts| {}))
        .expect("report");
    assert_eq!(
        only(&report).verdict(),
        UNCONFIRMED_REVOCATION,
        "the same signature without it"
    );
}

#[test]
fn an_rsa_2048_pades_signature_verifies() {
    let world = World::new();
    let report = world
        .verify(world.pdf(Signer::Rsa, Stamp::Anchored, &ValidationMaterial::default()))
        .expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert!(signature.chain_anchored());
    assert_eq!(signature.signer().name(), RSA_SIGNER);
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}

#[test]
fn an_asic_e_xades_container_verifies() {
    let world = World::new();
    let report = world
        .verify(world.note(Format::AsicEXades))
        .expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert!(signature.chain_anchored());
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}

#[test]
fn an_asic_e_cades_container_verifies() {
    let world = World::new();
    let report = world
        .verify(world.note(Format::AsicECades))
        .expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert!(signature.chain_anchored());
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}

#[test]
fn an_attached_cades_file_verifies() {
    let world = World::new();
    let report = world.verify(world.note(Format::Cades)).expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert!(signature.chain_anchored());
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}

#[test]
fn files_the_verifier_cannot_judge_are_typed_failures() {
    let world = World::new();
    assert_eq!(
        world.verify(NOTE.to_vec()).map(|_report| ()),
        Err(DocumentFailure::NotASignedDocument)
    );
    assert_eq!(
        world.verify(minimal_pdf()).map(|_report| ()),
        Err(DocumentFailure::NoSignatures)
    );
    assert_eq!(
        world
            .verify(world.note(Format::CadesDetached))
            .map(|_report| ()),
        Err(DocumentFailure::UnsupportedProfile(
            UnsupportedProfile::DetachedCms
        ))
    );
    assert!(matches!(
        world.verify(tlv(SEQUENCE, GARBAGE_DER)).map(|_report| ()),
        Err(DocumentFailure::UnsupportedProfile(
            UnsupportedProfile::Cms(CadesReadError::Cms(_))
        ))
    ));
}

#[test]
fn serial_signatures_are_each_judged_against_their_own_range() {
    let world = World::new();
    let once = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let twice = world.sign_pdf(
        once,
        Signer::Rsa,
        Stamp::None,
        &ValidationMaterial::default(),
    );
    let report = world.verify(twice).expect("report");
    let [first, second] = exactly(report.rows(), "two signatures");
    let (first, second) = (judged(first), judged(second));
    assert_eq!(first.signer().name(), DIRECT_SIGNER);
    assert_eq!(first.revision(), Revision::LaterRevisionsHarmless);
    assert_eq!(first.verdict(), UNCONFIRMED_REVOCATION);
    assert_eq!(second.signer().name(), RSA_SIGNER);
    assert_eq!(second.revision(), Revision::WholeDocument);
    assert_eq!(second.verdict(), UNCONFIRMED_REVOCATION);
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}

#[test]
fn an_unsupported_signature_is_its_own_row_and_blocks_the_document() {
    let world = World::new();
    let once = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let placeholder = prepare(
        &once,
        &SignatureMetadata::default(),
        DEFAULT_SIGNATURE_CAPACITY,
    )
    .expect("prepares")
    .respelled(SUBFILTER_PADES, SUBFILTER_UNKNOWN);
    let content = placeholder.signed_octets();
    let parts = CmsParts::detached(&world.signer_key, &world.direct_signer, &content);
    let twice = placeholder.finish(&cms(&parts)).expect("fits");
    let report = world.verify(twice).expect("report");
    let [first, second] = exactly(report.rows(), "two signatures");
    assert_eq!(first.verdict(), Verdict::NotValid);
    assert!(!judged(first).document_intact());
    assert!(matches!(
        second.outcome(),
        SignatureOutcome::Unsupported {
            reason: UnsupportedSignature::PdfSubFilter,
            ..
        }
    ));
    assert_eq!(
        second.signer().map(SignerIdentity::name),
        Some(DIRECT_SIGNER),
        "the unjudged signature still names its signer"
    );
    assert_eq!(
        first.signer().map(SignerIdentity::name),
        Some(DIRECT_SIGNER)
    );
    assert!(!report.is_valid());
}

#[test]
fn every_format_reports_the_signing_time_it_claims() {
    let world = World::new();
    let pdf = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    for (what, file) in [
        ("PAdES, from /M", pdf),
        ("ASiC-E XAdES", world.note(Format::AsicEXades)),
        ("ASiC-E CAdES", world.note(Format::AsicECades)),
        ("attached CAdES", world.note(Format::Cades)),
    ] {
        let report = world.verify(file).expect("report");
        assert_eq!(
            only(&report).claimed_signing_time(),
            Some(day(STAMPED)),
            "{what}"
        );
    }
}

#[test]
fn a_pdf_signing_time_attribute_outranks_its_m_entry() {
    let world = World::new();
    let signing_time = attribute(known::SIGNING_TIME, &utc_time(day(REVOKED_EARLY)));
    let report = world
        .verify(world.foreign_pdf(Signer::Direct, &[signing_time], |_parts| {}))
        .expect("report");
    assert_eq!(
        only(&report).claimed_signing_time(),
        Some(day(REVOKED_EARLY))
    );
}
