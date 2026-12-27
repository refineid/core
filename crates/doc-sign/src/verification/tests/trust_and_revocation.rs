// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Trust anchor, chain building and revocation verification tests.

use super::fixtures::{
    ANSWERED, CROSS_SERIAL, DIRECT_SIGNER, DIRECT_SIGNER_SERIAL, ENDS, INTERMEDIATE, ISSUED, Kind,
    NOW, REVOKED_EARLY, REVOKED_LATER, ROOT, SECOND_ROOT, SECOND_ROOT_SERIAL, STAMPED, Signer,
    Stamp, UNCONFIRMED_REVOCATION, anchor, ders, kinds, only, verify_under,
};
use super::world::{World, spec};
use crate::crl::CrlReason;
use crate::testkit::{TestCurve, TestKey, ca_extensions, certificate, day};
use crate::validation::ValidationMaterial;
use crate::verification::{
    AnchorRole, GrantedPeriod, Revision, Revocation, TrustAnchor, TrustAnchors, Verdict, exactly,
};
use refineid_cms::x509::OwnedCert;

#[test]
fn a_level_b_pdf_is_intact_valid_and_anchored_without_proof_of_existence() {
    let world = World::new();
    let report = world
        .verify(world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default()))
        .expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert!(signature.chain_anchored());
    assert_eq!(signature.proof_of_existence(), None);
    assert!(signature.timestamps().is_empty());
    assert_eq!(signature.validation_time(), day(NOW));
    assert_eq!(signature.revision(), Revision::WholeDocument);
    assert_eq!(signature.revocation(), Revocation::Unavailable);
    assert_eq!(signature.signer().name(), DIRECT_SIGNER);
    assert_eq!(ders(signature.chain()), [world.root.as_slice()]);
    assert_eq!(signature.verdict(), UNCONFIRMED_REVOCATION);
    assert!(report.document_timestamps().is_empty());
    assert_eq!(report.anchors_fetched_at(), None);
    assert_eq!(report.verdict(), UNCONFIRMED_REVOCATION);
}

#[test]
fn a_signature_timestamp_proves_existence() {
    let world = World::new();
    let report = world
        .verify(world.pdf(
            Signer::Direct,
            Stamp::Anchored,
            &ValidationMaterial::default(),
        ))
        .expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert!(signature.chain_anchored());
    assert_eq!(
        kinds(signature.timestamps()),
        [Kind::Anchored(day(STAMPED))]
    );
    let [stamp] = exactly(signature.timestamps(), "one timestamp");
    let authority = stamp.authority().expect("a verified token");
    assert_eq!(authority.signer().to_der(), world.tsa.as_slice());
    assert_eq!(
        ders(authority.chain()),
        [world.tsa_root.as_slice()],
        "the token signer's path ends in the time-stamping anchor"
    );
    assert_eq!(signature.proof_of_existence(), Some(day(STAMPED)));
    assert_eq!(signature.validation_time(), day(STAMPED));
    assert_eq!(signature.verdict(), UNCONFIRMED_REVOCATION);
}

#[test]
fn level_lt_chains_through_the_store_and_reads_a_later_ocsp_answer() {
    let world = World::new();
    let pdf = world.pdf(Signer::Issued, Stamp::Anchored, &world.lt_material(None));
    let report = world.verify(pdf).expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert!(signature.chain_anchored());
    assert_eq!(signature.revision(), Revision::LaterRevisionsHarmless);
    assert_eq!(
        ders(signature.chain()),
        [world.intermediate.as_slice(), world.root.as_slice()]
    );
    assert_eq!(
        signature.revocation(),
        Revocation::Good { at: day(ANSWERED) }
    );
    assert_eq!(report.verdict(), Verdict::Valid);
}

#[test]
fn a_signer_revoked_before_the_proof_of_existence_is_not_valid() {
    let world = World::new();
    let pdf = world.pdf(
        Signer::Issued,
        Stamp::Anchored,
        &world.lt_material(Some(REVOKED_EARLY)),
    );
    let report = world.verify(pdf).expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert!(signature.chain_anchored());
    assert_eq!(
        signature.revocation(),
        Revocation::Revoked {
            at: day(REVOKED_EARLY),
            reason: None,
        }
    );
    assert!(!signature.is_valid());
    assert!(!report.is_valid());
}

#[test]
fn a_compromise_on_another_path_to_an_anchor_makes_the_signature_not_valid() {
    let world = World::new();
    // A second trusted root cross-certifies the intermediate, so the
    // signer has two anchored paths through one intermediate key. The
    // first path answers good; the second root's CRL revokes its
    // cross-certificate after the proof of existence.
    let second_root_key = TestKey::derive(TestCurve::P384, b"second root");
    let second_root = certificate(
        &spec(
            SECOND_ROOT_SERIAL,
            SECOND_ROOT,
            SECOND_ROOT,
            ca_extensions(),
        ),
        &second_root_key,
        &second_root_key,
    );
    let cross = certificate(
        &spec(CROSS_SERIAL, INTERMEDIATE, SECOND_ROOT, ca_extensions()),
        &world.intermediate_key,
        &second_root_key,
    );
    let anchors = TrustAnchors::new(vec![
        anchor(&world.root, AnchorRole::CertificateIssuing),
        anchor(&second_root, AnchorRole::CertificateIssuing),
        anchor(&world.tsa_root, AnchorRole::TimeStamping),
    ]);
    for (reason, decisive) in [
        (CrlReason::CaCompromise, true),
        (CrlReason::Superseded, false),
    ] {
        let mut material = world.lt_material(None);
        material
            .certificates
            .extend([cross.clone(), second_root.clone()]);
        material.crls.push(crate::testkit::crl_with_reason(
            SECOND_ROOT,
            &second_root_key,
            day(NOW),
            Some(day(ENDS)),
            &[CROSS_SERIAL],
            day(REVOKED_LATER),
            Some(reason),
        ));
        let pdf = world.pdf(Signer::Issued, Stamp::Anchored, &material);
        let report = verify_under(pdf, &anchors).expect("report");
        let signature = only(&report);
        assert!(signature.chain_anchored());
        assert_eq!(signature.proof_of_existence(), Some(day(STAMPED)));
        if decisive {
            assert_eq!(
                signature.revocation(),
                Revocation::Revoked {
                    at: day(REVOKED_LATER),
                    reason: Some(reason),
                }
            );
            assert_eq!(
                signature
                    .compromise()
                    .map(|compromise| compromise.certificate().to_der()),
                Some(cross.clone()),
                "the report names the certificate the compromise was found on"
            );
            assert_eq!(signature.verdict(), Verdict::NotValid);
            assert_eq!(report.verdict(), Verdict::NotValid);
        } else {
            assert_eq!(
                signature.revocation(),
                Revocation::Good { at: day(ANSWERED) },
                "the path that answers good decides"
            );
            assert_eq!(signature.compromise(), None);
            assert_eq!(signature.verdict(), Verdict::Valid);
        }
    }
}

#[test]
fn a_revocation_after_the_proof_of_existence_leaves_the_signature_valid() {
    let world = World::new();
    let pdf = world.pdf(
        Signer::Issued,
        Stamp::Anchored,
        &world.lt_material(Some(REVOKED_LATER)),
    );
    let report = world.verify(pdf).expect("report");
    let signature = only(&report);
    assert_eq!(signature.proof_of_existence(), Some(day(STAMPED)));
    assert_eq!(
        signature.revocation(),
        Revocation::Revoked {
            at: day(REVOKED_LATER),
            reason: None,
        }
    );
    assert_eq!(signature.verdict(), Verdict::Valid);
    assert_eq!(report.verdict(), Verdict::Valid);
}

#[test]
fn an_untrusted_root_leaves_the_chain_unverified_but_names_the_issuer() {
    let world = World::new();
    let mut material = world.lt_material(None);
    material.certificates.push(world.root.clone());
    let pdf = world.pdf(Signer::Issued, Stamp::Anchored, &material);
    let anchors = TrustAnchors::new(vec![
        anchor(&world.stranger, AnchorRole::CertificateIssuing),
        anchor(&world.tsa_root, AnchorRole::TimeStamping),
    ]);
    let report = verify_under(pdf, &anchors).expect("report");
    let signature = only(&report);
    assert!(signature.document_intact());
    assert!(signature.cryptographic_signature_valid());
    assert!(!signature.chain_anchored());
    assert_eq!(
        signature
            .chain()
            .certificates()
            .first()
            .map(OwnedCert::to_der)
            .as_deref(),
        Some(world.intermediate.as_slice())
    );
    assert!(!report.is_valid());
}

#[test]
fn an_anchor_outside_its_granted_period_does_not_anchor() {
    let world = World::new();
    let pdf = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let lapsed = TrustAnchors::new(vec![
        TrustAnchor::new(
            OwnedCert::from_der(&world.root).expect("root parses"),
            AnchorRole::CertificateIssuing,
            vec![GrantedPeriod::new(day(ISSUED), Some(day(STAMPED))).expect("a period")],
        )
        .expect("an anchor"),
    ])
    .fetched(day(ANSWERED));
    let report = verify_under(pdf.clone(), &lapsed).expect("report");
    assert!(!only(&report).chain_anchored());
    assert_eq!(report.anchors_fetched_at(), Some(day(ANSWERED)));
    assert!(
        !report.anchors_stale(),
        "anchors from no list are never stale"
    );

    // Anchors from a list past its next update do not anchor, and the
    // report says the list is stale.
    let stale = world
        .anchors()
        .fetched(day(ANSWERED))
        .valid_until(day(REVOKED_LATER));
    let report = verify_under(pdf.clone(), &stale).expect("report");
    assert!(!only(&report).chain_anchored());
    assert!(report.anchors_stale());
    let fresh = world.anchors().valid_until(day(ENDS));
    let fresh_report = verify_under(pdf.clone(), &fresh).expect("report");
    assert!(only(&fresh_report).chain_anchored());
    assert!(!fresh_report.anchors_stale());

    // The root as a time-stamping anchor issues no signer.
    let wrong_role = TrustAnchors::new(vec![anchor(&world.root, AnchorRole::TimeStamping)]);
    assert!(
        !only(&verify_under(pdf, &wrong_role).expect("report")).chain_anchored(),
        "an anchor counts only for its role"
    );
}
#[test]
fn a_live_answer_fills_only_an_unavailable_status_on_a_verified_chain() {
    let world = World::new();
    let pdf = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let live = Revocation::Revoked {
        at: day(NOW),
        reason: None,
    };
    let report = world
        .verify(pdf.clone())
        .expect("report")
        .with_live_revocation(|_signature| live);
    assert_eq!(only(&report).revocation(), live);
    assert!(!report.is_valid(), "a revocation without proof counts");

    let anchors = TrustAnchors::new(vec![anchor(
        &world.stranger,
        AnchorRole::CertificateIssuing,
    )]);
    let mut asked = false;
    let report = verify_under(pdf, &anchors)
        .expect("report")
        .with_live_revocation(|_signature| {
            asked = true;
            Revocation::Good { at: day(NOW) }
        });
    assert!(!asked, "an unverified chain is not asked about");
    assert_eq!(only(&report).revocation(), Revocation::Unavailable);
}
/// A key compromise invalidates the signature whatever the proof of
/// existence; another reason after the proof leaves it valid.
#[test]
fn a_key_compromise_counts_whatever_the_proof_of_existence() {
    let world = World::new();
    for (reason, valid) in [
        (CrlReason::KeyCompromise, false),
        (CrlReason::Superseded, true),
    ] {
        let material = ValidationMaterial {
            certificates: Vec::new(),
            ocsp_responses: Vec::new(),
            crls: vec![crate::testkit::crl_with_reason(
                ROOT,
                &world.root_key,
                day(REVOKED_LATER),
                Some(day(ENDS)),
                &[DIRECT_SIGNER_SERIAL],
                day(REVOKED_LATER),
                Some(reason),
            )],
        };
        let report = world
            .verify(world.pdf(Signer::Direct, Stamp::Anchored, &material))
            .expect("report");
        let signature = only(&report);
        assert_eq!(signature.proof_of_existence(), Some(day(STAMPED)));
        assert_eq!(
            signature.revocation(),
            Revocation::Revoked {
                at: day(REVOKED_LATER),
                reason: Some(reason)
            }
        );
        assert_eq!(signature.is_valid(), valid, "{reason:?}");
    }
}

#[test]
fn only_an_unresolved_primary_chain_calls_for_new_lists() {
    let world = World::new();
    let pdf = world.pdf(Signer::Direct, Stamp::None, &ValidationMaterial::default());
    let empty = TrustAnchors::default();
    let missing = verify_under(pdf.clone(), &empty).expect("no issuer");
    assert!(missing.missing_trust_anchor());
    let mut report = world.verify(pdf.clone()).expect("no revocation data");
    assert!(!report.missing_trust_anchor());
    report.rows.extend(missing.rows);
    assert!(report.missing_trust_anchor());
    let changed = verify_under(super::fixtures::tamper(pdf), &empty).expect("changed");
    report.rows.extend(changed.rows);
    assert!(!report.missing_trust_anchor());
}
