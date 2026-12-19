// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    CRL_FRESH_NEXT_UPDATE_UTC, Certificate, Crl, DateTime, OCSP_FRESH_NEXT_UPDATE_GEN,
    OcspResponse, OcspResponseStatus, RevocationCache, RevocationEvidence, RevocationSource,
    RevocationStatus, VerifiedCrl, after_window, before_this_update, build_cert, build_crl,
    build_ocsp_response, check_against_crl, check_against_ocsp_response, different_issuer,
    gen_time, good_cert_and_response, issuer_name, now, unlisted_cert_and_crl, verified_for_test,
    wrap,
};

const THIS_UPDATE_YEAR: u16 = 2026;
const THIS_UPDATE_MONTH: u8 = 5;
const THIS_UPDATE_DAY: u8 = 20;
const THIS_UPDATE_HOUR: u8 = 12;
const SERIAL_ONE: &[u8] = &[0x01];
const SERIAL_REVOKED: &[u8] = &[0x42];
const SERIAL_UNKNOWN: &[u8] = &[0x07];
const SERIAL_ABSENT: &[u8] = &[0x99];
const SERIAL_MULTI_BYTE: &[u8] = &[0x01, 0x23];
const SERIAL_CACHE_MISS: &[u8] = &[0xAB];
const TAG_OCSP_GOOD: u8 = 0x80;
const TAG_OCSP_REVOKED: u8 = 0xA1;
const TAG_OCSP_UNKNOWN: u8 = 0x82;
const TAG_REASON_EXPLICIT: u8 = 0xA0;
const REASON_SUPERSEDED_ENUM: &[u8] = &[0x0A, 0x01, 0x04];
const OCSP_STATUS_TRY_LATER: u8 = 3;
/// Fixture CRL `nextUpdate` prior to `now()` to exercise staleness (UTCTime: 2026-05-22 12:00:00Z).
const CRL_STALE_NEXT_UPDATE_UTC: &str = "260522120000";
/// Fixture OCSP `nextUpdate` prior to `now()` to exercise staleness (GeneralizedTime: 2026-05-22 12:00:00Z).
const OCSP_STALE_NEXT_UPDATE_GEN: &str = "20260522120000";
/// Fixture OCSP `RevokedInfo.revocationTime` (GeneralizedTime: 2026-05-01 08:00:00Z).
const OCSP_REVOCATION_TIME_GEN: &str = "20260501080000";

#[test]
fn crl_good_when_serial_not_present() {
    let (cert_der, crl_der) = unlisted_cert_and_crl();
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let crl = VerifiedCrl::from_unverified_for_test(Crl::parse(&crl_der).expect("crl"));
    assert_eq!(check_against_crl(cert, &crl, now()), RevocationStatus::Good);
}

#[test]
fn crl_not_yet_valid_when_this_update_in_future() {
    let (cert_der, crl_der) = unlisted_cert_and_crl();
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let crl = VerifiedCrl::from_unverified_for_test(Crl::parse(&crl_der).expect("crl"));
    assert_eq!(
        check_against_crl(cert, &crl, before_this_update()),
        RevocationStatus::NotYetValid
    );
}

#[test]
fn crl_is_valid_from_its_this_update() {
    let (cert_der, crl_der) = unlisted_cert_and_crl();
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let crl = VerifiedCrl::from_unverified_for_test(Crl::parse(&crl_der).expect("crl"));
    let at_this_update = DateTime::new(
        THIS_UPDATE_YEAR,
        THIS_UPDATE_MONTH,
        THIS_UPDATE_DAY,
        THIS_UPDATE_HOUR,
        0,
        0,
    )
    .expect("valid test instant");
    assert_eq!(
        check_against_crl(cert, &crl, at_this_update),
        RevocationStatus::Good
    );
}

#[test]
fn listed_serial_on_future_crl_is_not_yet_valid() {
    let cert_der = build_cert(SERIAL_ONE, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let crl_der = build_crl(
        Some(SERIAL_ONE),
        &issuer_name(),
        Some(CRL_FRESH_NEXT_UPDATE_UTC),
    );
    let crl = VerifiedCrl::from_unverified_for_test(Crl::parse(&crl_der).expect("crl"));
    assert_eq!(
        check_against_crl(cert, &crl, before_this_update()),
        RevocationStatus::NotYetValid
    );
}

#[test]
fn ocsp_not_yet_valid_when_this_update_in_future() {
    let (cert_der, resp_der) = good_cert_and_response();
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let verified = verified_for_test(OcspResponse::parse(&resp_der).expect("ocsp"));
    assert_eq!(
        check_against_ocsp_response(cert, &verified, before_this_update()),
        RevocationStatus::NotYetValid
    );
}

#[test]
fn crl_revoked_when_serial_present() {
    let cert_der = build_cert(SERIAL_ONE, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let crl_der = build_crl(
        Some(SERIAL_ONE),
        &issuer_name(),
        Some(CRL_FRESH_NEXT_UPDATE_UTC),
    );
    let crl = VerifiedCrl::from_unverified_for_test(Crl::parse(&crl_der).expect("crl"));
    let status = check_against_crl(cert, &crl, now());
    assert!(matches!(status, RevocationStatus::Revoked { .. }));
}

#[test]
fn crl_inapplicable_when_issuer_mismatch() {
    let cert_der = build_cert(SERIAL_ONE, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let crl_der = build_crl(None, &different_issuer(), Some(CRL_FRESH_NEXT_UPDATE_UTC));
    let crl = VerifiedCrl::from_unverified_for_test(Crl::parse(&crl_der).expect("crl"));
    assert!(matches!(
        check_against_crl(cert, &crl, now()),
        RevocationStatus::Inapplicable(_)
    ));
}

#[test]
fn crl_stale_when_now_past_next_update() {
    let cert_der = build_cert(SERIAL_ONE, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    // nextUpdate = 2026-05-22, now = 2026-05-23 -> stale.
    let crl_der = build_crl(None, &issuer_name(), Some(CRL_STALE_NEXT_UPDATE_UTC));
    let crl = VerifiedCrl::from_unverified_for_test(Crl::parse(&crl_der).expect("crl"));
    assert_eq!(
        check_against_crl(cert, &crl, now()),
        RevocationStatus::Stale
    );
}

#[test]
fn ocsp_good_translates() {
    let (cert_der, resp_der) = good_cert_and_response();
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let verified = verified_for_test(OcspResponse::parse(&resp_der).expect("ocsp"));
    assert_eq!(
        check_against_ocsp_response(cert, &verified, now()),
        RevocationStatus::Good
    );
}

#[test]
fn ocsp_revoked_translates() {
    let cert_der = build_cert(SERIAL_REVOKED, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    // RevokedInfo: SEQUENCE { revocationTime, [0] CRLReason }
    let revocation_time = gen_time(OCSP_REVOCATION_TIME_GEN);
    let reason_explicit = wrap(TAG_REASON_EXPLICIT, REASON_SUPERSEDED_ENUM);
    let mut revoked_info = Vec::new();
    revoked_info.extend_from_slice(&revocation_time);
    revoked_info.extend_from_slice(&reason_explicit);
    let resp_der = build_ocsp_response(
        SERIAL_REVOKED,
        TAG_OCSP_REVOKED,
        &revoked_info,
        Some(OCSP_FRESH_NEXT_UPDATE_GEN),
        0,
    );
    let verified = verified_for_test(OcspResponse::parse(&resp_der).expect("ocsp"));
    let status = check_against_ocsp_response(cert, &verified, now());
    let reason = match status {
        RevocationStatus::Revoked { reason, .. } => Some(reason),
        RevocationStatus::Good
        | RevocationStatus::Inapplicable(_)
        | RevocationStatus::Stale
        | RevocationStatus::NotYetValid
        | RevocationStatus::Unknown => None,
    }
    .expect("expected Revoked status");
    assert_eq!(reason, Some(crate::crl::CrlReason::Superseded));
}

#[test]
fn ocsp_unknown_translates() {
    let cert_der = build_cert(SERIAL_UNKNOWN, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let resp_der = build_ocsp_response(SERIAL_UNKNOWN, TAG_OCSP_UNKNOWN, &[], None, 0);
    let verified = verified_for_test(OcspResponse::parse(&resp_der).expect("ocsp"));
    assert_eq!(
        check_against_ocsp_response(cert, &verified, now()),
        RevocationStatus::Unknown
    );
}

#[test]
fn try_later_response_has_no_verifiable_body() {
    /// Universal constructed SEQUENCE tag (ITU-T X.680 Table 1).
    const DER_SEQUENCE_TAG: u8 = 0x30;
    /// Universal ENUMERATED tag (ITU-T X.680 Table 1).
    const DER_ENUMERATED_TAG: u8 = 0x0A;

    // Valid RFC 6960 responseStatus = tryLater (3) with no responseBytes.
    let valid_try_later = wrap(
        DER_SEQUENCE_TAG,
        &wrap(DER_ENUMERATED_TAG, &[OCSP_STATUS_TRY_LATER]),
    );
    let resp = OcspResponse::parse(&valid_try_later).expect("valid tryLater parses");
    assert!(resp.basic.is_none());
    assert!(resp.status != OcspResponseStatus::Successful);

    // Malformed tryLater carrying trailing responseBytes must be rejected.
    let malformed =
        build_ocsp_response(SERIAL_ONE, TAG_OCSP_GOOD, &[], None, OCSP_STATUS_TRY_LATER);
    assert!(OcspResponse::parse(&malformed).is_err());
}

#[test]
fn ocsp_inapplicable_when_serial_not_in_response() {
    let cert_der = build_cert(SERIAL_ABSENT, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let resp_der = build_ocsp_response(SERIAL_ONE, TAG_OCSP_GOOD, &[], None, 0);
    let verified = verified_for_test(OcspResponse::parse(&resp_der).expect("ocsp"));
    assert!(matches!(
        check_against_ocsp_response(cert, &verified, now()),
        RevocationStatus::Inapplicable(_)
    ));
}

#[test]
fn ocsp_stale_when_now_past_next_update() {
    let cert_der = build_cert(SERIAL_ONE, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    // nextUpdate 2026-05-22; now 2026-05-23 -> stale.
    let resp_der = build_ocsp_response(
        SERIAL_ONE,
        TAG_OCSP_GOOD,
        &[],
        Some(OCSP_STALE_NEXT_UPDATE_GEN),
        0,
    );
    let verified = verified_for_test(OcspResponse::parse(&resp_der).expect("ocsp"));
    assert_eq!(
        check_against_ocsp_response(cert, &verified, now()),
        RevocationStatus::Stale
    );
}

#[test]
fn evidence_from_verified_ocsp_carries_status_source_window() {
    let cert_der = build_cert(SERIAL_MULTI_BYTE, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let resp_der = build_ocsp_response(
        SERIAL_MULTI_BYTE,
        TAG_OCSP_GOOD,
        &[],
        Some(OCSP_FRESH_NEXT_UPDATE_GEN),
        0,
    );
    let verified = verified_for_test(OcspResponse::parse(&resp_der).expect("ocsp"));
    let evidence = RevocationEvidence::from_ocsp(cert, &verified, now());
    assert_eq!(evidence.status(), RevocationStatus::Good);
    assert_eq!(evidence.source(), RevocationSource::Ocsp);
    assert!(evidence.is_fresh(now())); // 2026-05-23 <= 2026-06-22
    assert!(!evidence.is_fresh(after_window())); // 2026-07-01 > window
}

#[test]
fn evidence_from_verified_crl_carries_status_source() {
    let cert_der = build_cert(SERIAL_ONE, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let crl_der = build_crl(None, &issuer_name(), Some(CRL_FRESH_NEXT_UPDATE_UTC));
    let crl = VerifiedCrl::from_unverified_for_test(Crl::parse(&crl_der).expect("crl"));
    let evidence = RevocationEvidence::from_crl(cert, &crl, now());
    assert_eq!(evidence.status(), RevocationStatus::Good);
    assert_eq!(evidence.source(), RevocationSource::Crl);
}

#[test]
fn cache_serves_fresh_good_misses_stale_good() {
    let cert_der = build_cert(SERIAL_MULTI_BYTE, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let resp_der = build_ocsp_response(
        SERIAL_MULTI_BYTE,
        TAG_OCSP_GOOD,
        &[],
        Some(OCSP_FRESH_NEXT_UPDATE_GEN),
        0,
    );
    let verified = verified_for_test(OcspResponse::parse(&resp_der).expect("ocsp"));
    let evidence = RevocationEvidence::from_ocsp(cert, &verified, now());

    let mut cache = RevocationCache::default();
    cache.insert(cert, evidence);
    // Fresh: within the window -> hit.
    assert!(cache.get(cert, now()).is_some());
    // Stale good: past nextUpdate -> miss (caller must re-check).
    assert!(cache.get(cert, after_window()).is_none());
}

#[test]
fn cache_serves_revoked_even_when_stale() {
    let cert_der = build_cert(SERIAL_REVOKED, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    // RevokedInfo: SEQUENCE { revocationTime, [0] CRLReason }.
    let revocation_time = gen_time(OCSP_REVOCATION_TIME_GEN);
    let reason_explicit = wrap(TAG_REASON_EXPLICIT, REASON_SUPERSEDED_ENUM);
    let mut revoked_info = Vec::new();
    revoked_info.extend_from_slice(&revocation_time);
    revoked_info.extend_from_slice(&reason_explicit);
    let resp_der = build_ocsp_response(
        SERIAL_REVOKED,
        TAG_OCSP_REVOKED,
        &revoked_info,
        Some(OCSP_FRESH_NEXT_UPDATE_GEN),
        0,
    );
    let verified = verified_for_test(OcspResponse::parse(&resp_der).expect("ocsp"));
    // Checked while fresh -> verdict is Revoked, window 2026-06-22.
    let evidence = RevocationEvidence::from_ocsp(cert, &verified, now());
    assert!(matches!(
        evidence.status(),
        RevocationStatus::Revoked { .. }
    ));

    let mut cache = RevocationCache::default();
    cache.insert(cert, evidence);
    // Past the window, Revoked is still served (sticky).
    assert!(cache.get(cert, after_window()).is_some());
}

#[test]
fn cache_misses_unknown_cert() {
    let cert_der = build_cert(SERIAL_CACHE_MISS, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let cache = RevocationCache::default();
    assert!(cache.get(cert, now()).is_none());
}

#[test]
fn cache_never_replaces_revoked_with_good() {
    const CERT_SERIAL: &[u8] = &[0x43];
    const TAG_GOOD: u8 = 0x80;
    const TAG_REVOKED: u8 = 0xA1;
    const TAG_REASON_EXPLICIT: u8 = 0xA0;
    const REASON_SUPERSEDED_ENUM: &[u8] = &[0x0A, 0x01, 0x04];
    const OCSP_TOP_SUCCESSFUL: u8 = 0;

    let cert_der = build_cert(CERT_SERIAL, &issuer_name());
    let cert = Certificate::from_der(&cert_der).expect("cert");
    let revocation_time = gen_time(OCSP_REVOCATION_TIME_GEN);
    let reason_explicit = wrap(TAG_REASON_EXPLICIT, REASON_SUPERSEDED_ENUM);
    let mut revoked_info = Vec::new();
    revoked_info.extend_from_slice(&revocation_time);
    revoked_info.extend_from_slice(&reason_explicit);
    let revoked_der = build_ocsp_response(
        CERT_SERIAL,
        TAG_REVOKED,
        &revoked_info,
        Some(OCSP_FRESH_NEXT_UPDATE_GEN),
        OCSP_TOP_SUCCESSFUL,
    );
    let revoked_verified =
        verified_for_test(OcspResponse::parse(&revoked_der).expect("revoked ocsp"));
    let revoked = RevocationEvidence::from_ocsp(cert, &revoked_verified, now());
    assert!(matches!(revoked.status(), RevocationStatus::Revoked { .. }));

    let good_der = build_ocsp_response(
        CERT_SERIAL,
        TAG_GOOD,
        &[],
        Some(OCSP_FRESH_NEXT_UPDATE_GEN),
        OCSP_TOP_SUCCESSFUL,
    );
    let good_verified = verified_for_test(OcspResponse::parse(&good_der).expect("good ocsp"));
    let good = RevocationEvidence::from_ocsp(cert, &good_verified, now());
    assert!(matches!(good.status(), RevocationStatus::Good));

    let mut cache = RevocationCache::default();
    cache.insert(cert, revoked);
    cache.insert(cert, good);
    let stored = cache.get(cert, now()).expect("sticky revoked entry");
    assert!(matches!(stored.status(), RevocationStatus::Revoked { .. }));
}
