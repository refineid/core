// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0
//! Signature and document timestamp trust, freshness and revocation tests.

use super::fixtures::{
    ANSWERED, ENDS, Kind, NOW, PDF_NAME, PDF_TYPE, POST_DATED_DAY, REVOKED_EARLY, REVOKED_LATER,
    SIGNING_TIME, STAMPED, Signer, Stamp, TSA, TSA_ROOT, TSA_SERIAL, anchor, kinds, only,
    verify_under,
};
use super::world::{OCSP_FIRST, World, spec};
use crate::asic::DataObject;
use crate::cades::{DigestAlgorithm, SignatureAlgorithm, SignerParameters};
use crate::document::{Format, plan};
use crate::pades::SignatureMetadata;
use crate::testkit::{
    OcspSpec, ResponderName, TestCurve, TestKey, attribute, certificate, day, minimal_pdf,
    ocsp_response, timestamp_token,
};
use crate::validation::ValidationMaterial;
use crate::verification::{
    AnchorRole, CertificationPath, Revocation, TimestampAuthority, TrustAnchors, Verdict, exactly,
};
use refineid_cms::oid::known;
use refineid_cms::x509::OwnedCert;

/// The loss scenario of the design: a self-made timestamp whose time
/// lies inside the signer certificate's validity, over a signer revoked
/// since. The token verifies but is unproven, the signature is judged
/// at now, the revocation is found, and the report says not valid.
#[test]
fn a_self_made_timestamp_is_unproven_and_the_signature_is_judged_at_now() {
    let world = World::new();
    let material = world.direct_revoked_on(REVOKED_LATER);
    let report = world
        .verify(world.pdf(Signer::Direct, Stamp::SelfMade, &material))
        .expect("report");
    let signature = only(&report);
    assert_eq!(kinds(signature.timestamps()), [Kind::Claimed(day(STAMPED))]);
    let [stamp] = exactly(signature.timestamps(), "one timestamp");
    let authority = stamp.authority().expect("a verified token");
    assert_eq!(authority.signer().to_der(), world.rogue_tsa.as_slice());
    assert!(
        authority.chain().certificates().is_empty(),
        "the self-made root is not in the evidence"
    );
    assert_eq!(signature.proof_of_existence(), None);
    assert_eq!(signature.validation_time(), day(NOW));
    assert!(signature.chain_anchored());
    assert_eq!(
        signature.revocation(),
        Revocation::Revoked {
            at: day(REVOKED_LATER),
            reason: None,
        }
    );
    assert!(!signature.is_valid());

    // An anchored token at the same time proves the signature existed
    // before the revocation.
    let report = world
        .verify(world.pdf(Signer::Direct, Stamp::Anchored, &material))
        .expect("report");
    let signature = only(&report);
    assert_eq!(signature.proof_of_existence(), Some(day(STAMPED)));
    assert_eq!(signature.verdict(), Verdict::Valid);
}

#[test]
fn a_timestamp_from_a_signing_anchor_is_not_anchored() {
    let world = World::new();
    let pdf = world.pdf(
        Signer::Direct,
        Stamp::Anchored,
        &ValidationMaterial::default(),
    );
    let issuing_only = TrustAnchors::new(vec![
        anchor(&world.root, AnchorRole::CertificateIssuing),
        anchor(&world.tsa_root, AnchorRole::CertificateIssuing),
    ]);
    let report = verify_under(pdf, &issuing_only).expect("report");
    assert_eq!(
        kinds(only(&report).timestamps()),
        [Kind::Claimed(day(STAMPED))]
    );
}
/// The evidence a timestamp token carries in its own `SignedData.crls`
/// is judged with the authority's path: an answer that the TSA was
/// revoked before the token's time unanchors the token.
#[test]
fn a_token_s_own_revocation_evidence_is_judged() {
    let world = World::new();
    let tsa_root_key = TestKey::derive(TestCurve::P384, b"time-stamping root");
    let tsa_root = OwnedCert::from_der(&world.tsa_root).expect("root parses");
    let stamped_pdf = |revocation_info: &[Vec<u8>]| {
        world.foreign_pdf(Signer::Direct, &[], |parts| {
            let signed = parts.signed_attributes.clone().expect("signed attributes");
            let signature = parts.key.sign(&signed);
            let token = crate::testkit::timestamp_token_imprinting(
                &world.tsa,
                &world.tsa_key,
                &DigestAlgorithm::Sha256.algorithm_identifier(),
                &DigestAlgorithm::Sha256.digest(&signature),
                day(STAMPED),
                revocation_info,
            );
            parts.unsigned_attributes = vec![attribute(known::SIGNATURE_TIME_STAMP_TOKEN, &token)];
            parts.signature = Some(signature);
        })
    };
    let revoked = ocsp_response(&OcspSpec {
        responder_key: &tsa_root_key,
        responder: ResponderName::ByName(TSA_ROOT),
        issuer: &tsa_root,
        serial: TSA_SERIAL,
        revoked: Some(day(REVOKED_EARLY)),
        revocation_reason: None,
        produced_at: day(REVOKED_EARLY),
        this_update: day(REVOKED_EARLY),
        next_update: Some(day(ENDS)),
        embedded: Vec::new(),
        cert_id: crate::testkit::CertIdAlgorithm::Sha1,
        response_extensions: Vec::new(),
    });

    let report = world.verify(stamped_pdf(&[])).expect("report");
    assert_eq!(
        kinds(only(&report).timestamps()),
        [Kind::Anchored(day(STAMPED))]
    );
    let report = world
        .verify(stamped_pdf(&[crate::testkit::ocsp_revocation_info(
            &revoked,
        )]))
        .expect("report");
    assert_eq!(
        kinds(only(&report).timestamps()),
        [Kind::Claimed(day(STAMPED))]
    );
}
#[test]
fn a_post_dated_future_timestamp_is_claimed_and_does_not_prove_existence() {
    let world = World::new();
    let (key, der) = world.signer(Signer::Direct);
    let owned = OwnedCert::from_der(der).expect("signer parses");
    let certificate = owned.view();
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::EcdsaSha256,
        signing_time: Some(SIGNING_TIME),
    };
    let planned = plan(
        Format::Pades,
        vec![DataObject {
            name: PDF_NAME.to_owned(),
            mime_type: PDF_TYPE.to_owned(),
            content: minimal_pdf(),
        }],
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plans");
    let signature = key.sign_raw(planned.to_be_signed().as_bytes());
    let imprint = planned
        .timestamp_digest(&parameters, &signature, DigestAlgorithm::Sha256)
        .expect("timestamp digest");

    // Token generated on day 25, while verification `now` is day 20.
    let future_token = timestamp_token(
        &world.tsa,
        &world.tsa_key,
        DigestAlgorithm::Sha256,
        &imprint,
        day(POST_DATED_DAY),
    );
    let pdf = planned
        .finish(
            &parameters,
            &signature,
            &[future_token],
            &ValidationMaterial::default(),
        )
        .expect("finishes");

    let report = world.verify(pdf).expect("report");
    let signature = only(&report);
    assert_eq!(
        kinds(signature.timestamps()),
        [Kind::Claimed(day(POST_DATED_DAY))]
    );
    assert_eq!(
        signature.proof_of_existence(),
        None,
        "post-dated token cannot establish proof of existence"
    );
    assert_eq!(
        signature.validation_time(),
        day(NOW),
        "validation falls back to caller clock"
    );
}

#[test]
fn ca_issued_tsa_without_ocsp_no_check_requires_good_revocation() {
    let world = World::new();
    // TSA certificate without ocsp_no_check, issued by TSA root
    let tsa_without_nocheck = certificate(
        &spec(
            TSA_SERIAL,
            TSA,
            TSA_ROOT,
            refineid_cms::testkit::timestamping_extensions_without_no_check(),
        ),
        &world.tsa_key,
        &world.tsa_root_key,
    );

    let (key, der) = world.signer(Signer::Direct);
    let owned = OwnedCert::from_der(der).expect("signer parses");
    let certificate = owned.view();
    let parameters = SignerParameters {
        certificate: &certificate,
        digest_algorithm: DigestAlgorithm::Sha256,
        signature_algorithm: SignatureAlgorithm::EcdsaSha256,
        signing_time: Some(SIGNING_TIME),
    };
    let planned = plan(
        Format::Pades,
        vec![DataObject {
            name: PDF_NAME.to_owned(),
            mime_type: PDF_TYPE.to_owned(),
            content: minimal_pdf(),
        }],
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plans");
    let signature = key.sign_raw(planned.to_be_signed().as_bytes());
    let imprint = planned
        .timestamp_digest(&parameters, &signature, DigestAlgorithm::Sha256)
        .expect("timestamp digest");

    let token = timestamp_token(
        &tsa_without_nocheck,
        &world.tsa_key,
        DigestAlgorithm::Sha256,
        &imprint,
        day(STAMPED),
    );

    // Case 1: No revocation evidence for TSA -> Revocation::Unavailable -> Claimed
    let pdf_unavailable = planned
        .finish(
            &parameters,
            &signature,
            core::slice::from_ref(&token),
            &ValidationMaterial::default(),
        )
        .expect("finishes");
    let report_unavailable = world.verify(pdf_unavailable).expect("report");
    let sig_unavailable = only(&report_unavailable);
    assert_eq!(
        kinds(sig_unavailable.timestamps()),
        [Kind::Claimed(day(STAMPED))],
        "TSA certificate without ocsp_no_check and with unavailable revocation must be Claimed"
    );
    assert_eq!(sig_unavailable.proof_of_existence(), None);

    // Case 2: Good OCSP response for TSA provided in ValidationMaterial -> Anchored
    let tsa_ocsp = world.ocsp(
        &world.tsa_root,
        TSA_ROOT,
        &world.tsa_root_key,
        TSA_SERIAL,
        None,
        ANSWERED,
    );
    let mut material_good = ValidationMaterial::default();
    material_good.ocsp_responses.push(tsa_ocsp);

    let planned_again = plan(
        Format::Pades,
        vec![DataObject {
            name: PDF_NAME.to_owned(),
            mime_type: PDF_TYPE.to_owned(),
            content: minimal_pdf(),
        }],
        &parameters,
        &SignatureMetadata::default(),
    )
    .expect("plans");
    let signature_again = key.sign_raw(planned_again.to_be_signed().as_bytes());
    let pdf_good = planned_again
        .finish(&parameters, &signature_again, &[token], &material_good)
        .expect("finishes");
    let report_good = world.verify(pdf_good).expect("report");
    let sig_good = only(&report_good);
    assert_eq!(
        kinds(sig_good.timestamps()),
        [Kind::Anchored(day(STAMPED))],
        "TSA certificate without ocsp_no_check and with good revocation must be Anchored"
    );
    assert_eq!(sig_good.proof_of_existence(), Some(day(STAMPED)));
}

struct TsaOcspSource(Vec<u8>);

impl crate::verification::live::AnswerSource for TsaOcspSource {
    fn ocsp(&self, _url: &crate::uri::Uri, _request: &[u8]) -> Option<Vec<u8>> {
        Some(self.0.clone())
    }

    fn crl(&self, _url: &crate::uri::Uri) -> Option<Vec<u8>> {
        None
    }
}

#[test]
fn live_tsa_revocation_checks_authority_responders() {
    let world = World::new();
    let tsa_without_nocheck = certificate(
        &spec(
            TSA_SERIAL,
            TSA,
            TSA_ROOT,
            vec![
                refineid_cms::testkit::extended_key_usage(
                    refineid_cms::oid::known::KP_TIME_STAMPING,
                ),
                crate::testkit::ocsp_access(&[OCSP_FIRST]),
            ],
        ),
        &world.tsa_key,
        &world.tsa_root_key,
    );
    let tsa_cert = OwnedCert::from_der(&tsa_without_nocheck).expect("tsa parses");
    let root_cert = OwnedCert::from_der(&world.tsa_root).expect("root parses");
    let authority = TimestampAuthority {
        signer: tsa_cert,
        chain: CertificationPath::Anchored(vec![root_cert]),
    };
    let ocsp = world.ocsp(
        &world.tsa_root,
        TSA_ROOT,
        &world.tsa_root_key,
        TSA_SERIAL,
        None,
        NOW,
    );
    let source = TsaOcspSource(ocsp);
    let anchors = TrustAnchors::new(vec![anchor(&world.tsa_root, AnchorRole::TimeStamping)]);
    let status = crate::verification::live::live_tsa_revocation_from(
        &authority,
        &anchors,
        day(STAMPED),
        day(NOW),
        &source,
    );
    assert!(matches!(status, Revocation::Good { .. }));
}

#[test]
fn live_tsa_revocation_for_anchor_itself_does_not_claim_freshness() {
    let world = World::new();
    let root_cert = OwnedCert::from_der(&world.tsa_root).expect("root parses");
    let authority = TimestampAuthority {
        signer: root_cert,
        chain: CertificationPath::Anchored(Vec::new()),
    };
    let source = TsaOcspSource(Vec::new());
    let anchors = TrustAnchors::new(vec![anchor(&world.tsa_root, AnchorRole::TimeStamping)]);
    let status = crate::verification::live::live_tsa_revocation_from(
        &authority,
        &anchors,
        day(STAMPED),
        day(NOW),
        &source,
    );
    assert_eq!(status, Revocation::Unavailable);
}
