// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    DateTime, GoodEvidence, MAX_DEPTH, MaterialError, OwnedCert, REFERENCE_HOUR, REFERENCE_MONTH,
    REFERENCE_YEAR, TestResult, WalkGuard, aped_ocsp_der, check, check_crl_times, check_ocsp_times,
    check_true, collect_chains_seeded_with, dvv_intermediate_der, dvv_root_ecc_der, ocsp, oids,
    reference_time, replace_extension_oid_last_arc, start, validate_direct_issuer_for_path,
    validate_issuing_certificate,
};

const LEAF_AND_INTERMEDIATE_STATUS_COUNT: usize = 2;
const AFTER_EXPIRY_YEAR: u16 = 2050;
const OLD_OCSP_MONTH: u8 = 7;
const OLD_OCSP_DAY: u8 = 20;
const TWO_DAYS_BEFORE_DAY: u8 = 2;
const YESTERDAY_DAY: u8 = 3;
const TOMORROW_DAY: u8 = 5;
const SECTIGO_SIGNER_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test-vectors/sectigo-qualified-tsa-signer-3.der"
);
const SECTIGO_CA_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test-vectors/sectigo-qualified-tsa-ca-r35.der"
);
const SECTIGO_VALID_YEAR: u16 = 2023;
const SECTIGO_VALID_MONTH: u8 = 11;
const SECTIGO_VALID_DAY: u8 = 14;
const SECTIGO_VALID_HOUR: u8 = 22;
const SECTIGO_VALID_MINUTE: u8 = 13;
const SECTIGO_VALID_SECOND: u8 = 20;

#[test]
fn chain_builder_backtracks_past_unanchored_duplicate_issuer() -> TestResult {
    use crate::testkit::{
        CertificateSpec, FIXTURE_LAST_DAY, KEY_USAGE_DIGITAL_SIGNATURE,
        KEY_USAGE_DIGITAL_SIGNATURE_UNUSED, TestCurve, TestKey, ca_extensions, certificate, day,
        key_usage,
    };

    const ROOT_SERIAL: u8 = 0x01;
    const DEAD_CA_SERIAL: u8 = 0x02;
    const GOOD_CA_SERIAL: u8 = 0x03;
    const LEAF_SERIAL: u8 = 0x04;
    const VALID_FROM_DAY: u8 = 1;
    const CHECK_DAY: u8 = 15;

    // Cross-signed intermediate: two distinct certificates share the same
    // subject DN and key. Place the unanchored branch ahead of the
    // anchored one; backtracking must abandon the dead end and complete
    // the path through the approved anchor.
    let root_good_key = TestKey::derive(TestCurve::P256, b"backtrack-root-good");
    let root_dead_key = TestKey::derive(TestCurve::P256, b"backtrack-root-dead");
    let ca_key = TestKey::derive(TestCurve::P256, b"backtrack-intermediate");
    let leaf_key = TestKey::derive(TestCurve::P256, b"backtrack-leaf");

    let not_before = day(VALID_FROM_DAY);
    let not_after = day(FIXTURE_LAST_DAY);
    let check_time = day(CHECK_DAY);

    let root_good = certificate(
        &CertificateSpec {
            serial: ROOT_SERIAL,
            subject: "Backtrack Good Root",
            issuer: "Backtrack Good Root",
            not_before,
            not_after,
            extensions: ca_extensions(),
        },
        &root_good_key,
        &root_good_key,
    );
    let ca_dead = certificate(
        &CertificateSpec {
            serial: DEAD_CA_SERIAL,
            subject: "Backtrack Shared CA",
            issuer: "Backtrack Unapproved Root",
            not_before,
            not_after,
            extensions: ca_extensions(),
        },
        &ca_key,
        &root_dead_key,
    );
    let ca_good = certificate(
        &CertificateSpec {
            serial: GOOD_CA_SERIAL,
            subject: "Backtrack Shared CA",
            issuer: "Backtrack Good Root",
            not_before,
            not_after,
            extensions: ca_extensions(),
        },
        &ca_key,
        &root_good_key,
    );
    let leaf = certificate(
        &CertificateSpec {
            serial: LEAF_SERIAL,
            subject: "Backtrack Leaf",
            issuer: "Backtrack Shared CA",
            not_before,
            not_after,
            extensions: vec![key_usage(
                KEY_USAGE_DIGITAL_SIGNATURE_UNUSED,
                KEY_USAGE_DIGITAL_SIGNATURE,
            )],
        },
        &leaf_key,
        &ca_key,
    );

    let provider = GoodEvidence::default();
    let approved = [root_good.as_slice()];
    let mut chain = start(&leaf, &approved, false)?;
    chain.reference_time = check_time;
    let candidates = [ca_dead.as_slice(), ca_good.as_slice()];
    let material = collect_chains_seeded_with(&[chain], &candidates, check_time, &provider)?;
    check(
        &provider.statuses.get(),
        &LEAF_AND_INTERMEDIATE_STATUS_COUNT,
        "anchored path collects revocation status for leaf and intermediate",
    )?;
    check(
        &material.certificates,
        &vec![ca_good],
        "only the anchored intermediate is retained in validation material",
    )
}

#[test]
fn child_signature_is_verified_before_issuer_acceptance() -> TestResult {
    let mut tampered = dvv_intermediate_der().to_vec();
    let last = tampered
        .last_mut()
        .ok_or("intermediate fixture unexpectedly empty")?;
    *last ^= 1;
    let child = OwnedCert::from_der(&tampered)?;
    let issuer = OwnedCert::from_der(dvv_root_ecc_der())?;
    let error =
        validate_direct_issuer_for_path(&child.view(), &issuer.view(), reference_time()?, 0, false)
            .err()
            .ok_or("tampered child signature unexpectedly verified")?;
    check_true(
        matches!(error, MaterialError::InvalidIssuer(detail) if detail.contains("signature")),
        "signature failure surfaced",
    )
}

#[test]
fn non_ca_ocsp_responder_cannot_issue_path_certificates() -> TestResult {
    let response = ocsp::OwnedOcspResponse::from_der(aped_ocsp_der())?;
    let response_view = response.view();
    let basic = response_view
        .basic
        .ok_or("APED fixture unexpectedly has no basic response")?;
    let responder_der = basic
        .embedded_cert_ders
        .first()
        .copied()
        .ok_or("APED fixture unexpectedly has no responder certificate")?;
    let responder = OwnedCert::from_der(responder_der)?;
    let error = validate_issuing_certificate(&responder.view(), reference_time()?, 0)
        .err()
        .ok_or("non-CA OCSP responder unexpectedly accepted as issuer")?;
    check_true(
        matches!(error, MaterialError::InvalidIssuer(detail) if detail.contains("not a CA")),
        "CA constraint enforced",
    )
}

#[test]
fn issuer_must_be_valid_at_the_chain_reference_time() -> TestResult {
    let root = OwnedCert::from_der(dvv_root_ecc_der())?;
    let after_expiry = DateTime::new(AFTER_EXPIRY_YEAR, 1, 1, 0, 0, 0)?;
    let error = validate_issuing_certificate(&root.view(), after_expiry, 0)
        .err()
        .ok_or("expired issuer unexpectedly accepted")?;
    check_true(
        matches!(error, MaterialError::InvalidIssuer(detail) if detail.contains("expired")),
        "issuer validity enforced",
    )
}

#[test]
fn ocsp_freshness_is_bounded_even_without_next_update() -> TestResult {
    let now = reference_time()?;
    check(
        &check_ocsp_times(now, now, None, now),
        &Ok(()),
        "fresh response without nextUpdate",
    )?;

    let old = DateTime::new(
        REFERENCE_YEAR,
        OLD_OCSP_MONTH,
        OLD_OCSP_DAY,
        REFERENCE_HOUR,
        0,
        0,
    )?;
    let error = check_ocsp_times(now, old, None, now)
        .err()
        .ok_or("old response without nextUpdate unexpectedly accepted")?;
    check_true(
        matches!(error, MaterialError::Revocation(detail) if detail.contains("too old")),
        "unbounded old OCSP response rejected",
    )?;

    let issued = DateTime::new(
        REFERENCE_YEAR,
        REFERENCE_MONTH,
        TWO_DAYS_BEFORE_DAY,
        REFERENCE_HOUR,
        0,
        0,
    )?;
    let expired = DateTime::new(
        REFERENCE_YEAR,
        REFERENCE_MONTH,
        YESTERDAY_DAY,
        REFERENCE_HOUR,
        0,
        0,
    )?;
    let error = check_ocsp_times(issued, issued, Some(expired), now)
        .err()
        .ok_or("expired OCSP response unexpectedly accepted")?;
    check_true(
        matches!(error, MaterialError::Revocation(_)),
        "expired OCSP response rejected",
    )
}

#[test]
fn crl_requires_a_current_ordered_next_update() -> TestResult {
    let now = reference_time()?;
    let yesterday = DateTime::new(
        REFERENCE_YEAR,
        REFERENCE_MONTH,
        YESTERDAY_DAY,
        REFERENCE_HOUR,
        0,
        0,
    )?;
    let tomorrow = DateTime::new(
        REFERENCE_YEAR,
        REFERENCE_MONTH,
        TOMORROW_DAY,
        REFERENCE_HOUR,
        0,
        0,
    )?;
    check(
        &check_crl_times(yesterday, Some(tomorrow), now),
        &Ok(()),
        "current CRL",
    )?;
    check(
        &check_crl_times(yesterday, None, now),
        &Err("CRL has no nextUpdate"),
        "missing nextUpdate",
    )?;
    check(
        &check_crl_times(yesterday, Some(yesterday), now),
        &Err("CRL nextUpdate is not after thisUpdate"),
        "unordered CRL validity",
    )?;
    let two_days_ago = DateTime::new(
        REFERENCE_YEAR,
        REFERENCE_MONTH,
        TWO_DAYS_BEFORE_DAY,
        REFERENCE_HOUR,
        0,
        0,
    )?;
    check(
        &check_crl_times(two_days_ago, Some(yesterday), tomorrow),
        &Err("CRL is past nextUpdate"),
        "expired CRL",
    )
}

#[test]
fn walk_guard_rejects_cycles_and_excessive_depth() -> TestResult {
    let mut cycle = WalkGuard::default();
    let first = OwnedCert::from_der(dvv_root_ecc_der())?;
    cycle.enter(&first)?;
    let reparsed = OwnedCert::from_der(&first.to_der())?;
    check(
        &cycle.enter(&reparsed),
        &Err(MaterialError::ChainCycle),
        "cycle error",
    )?;

    let mut deep = WalkGuard::default();
    // Distinct encodings of the signature field exercise full identity,
    // independently of the link verification performed during a real walk.
    for index in 0..MAX_DEPTH {
        let mut der = dvv_intermediate_der().to_vec();
        let byte = der.last_mut().ok_or("missing fixture signature")?;
        *byte ^= u8::try_from(index)?;
        deep.enter(&OwnedCert::from_der(&der)?)?;
    }
    check(
        &deep.enter(&first),
        &Err(MaterialError::ChainTooDeep),
        "depth error",
    )
}

#[test]
fn time_stamping_ca_requires_child_to_assert_time_stamping_eku() -> TestResult {
    let signer_der = std::fs::read(SECTIGO_SIGNER_PATH)?;
    let ca_der = std::fs::read(SECTIGO_CA_PATH)?;
    let signer = OwnedCert::from_der(&signer_der)?;
    let ca = OwnedCert::from_der(&ca_der)?;
    let valid_instant = DateTime::new(
        SECTIGO_VALID_YEAR,
        SECTIGO_VALID_MONTH,
        SECTIGO_VALID_DAY,
        SECTIGO_VALID_HOUR,
        SECTIGO_VALID_MINUTE,
        SECTIGO_VALID_SECOND,
    )?;

    check(
        &validate_direct_issuer_for_path(&signer.view(), &ca.view(), valid_instant, 0, false),
        &Ok(()),
        "signer with time stamping EKU accepted under time stamping CA",
    )?;

    let tampered_signer_der = replace_extension_oid_last_arc(&signer_der, oids::KP_TIME_STAMPING)?;
    let tampered_signer = OwnedCert::from_der(&tampered_signer_der)?;
    let error = validate_direct_issuer_for_path(
        &tampered_signer.view(),
        &ca.view(),
        valid_instant,
        0,
        false,
    )
    .err()
    .ok_or("signer without time stamping EKU unexpectedly accepted under time stamping CA")?;
    check_true(
        matches!(error, MaterialError::InvalidIssuer(detail) if detail.contains("Time Stamping")),
        "child without time stamping EKU rejected",
    )
}
