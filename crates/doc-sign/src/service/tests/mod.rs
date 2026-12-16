// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

#[cfg(debug_assertions)]
pub(super) use super::level_below_failure;
pub(super) use super::{
    ARCHIVE_TIMESTAMP_WITHOUT_EVIDENCE, ArchiveTimestampRefusal, BaselineLevel,
    BelowRequestedLevel, CommonName, DEFAULT_TIMESTAMP_AUTHORITY, DateTime, DigestAlgorithm,
    DocumentError, DocumentRequest, Format, LocalVerifyOutcome, MaterialError, MaterialPath,
    NO_ARCHIVE_TIMESTAMP, NO_SIGNATURE_TIMESTAMP, OwnedCert, PendingSignedName, PinRole,
    SIGNATURE_TIMESTAMP_WITHOUT_EVIDENCE, Sha256, SignErrorKind, SignOutput, SignReport, SignSlot,
    SignatureMetadata, SigningBuild, SigningDevice, SigningTime, TIMESTAMP_RETRY_MAX_ATTEMPTS,
    TIMESTAMP_RETRY_MAX_DELAY, TIMESTAMP_RETRY_TOTAL_BUDGET, TimestampCredentials,
    TimestampEvidenceError, ValidationMaterial, VerifiedTimestampToken,
    authenticate_archive_timestamp_with, embedded_timestamp_path, ensure_visible_signature_format,
    merge_material, reported_timestamp_tokens, request_token, require_archive_path_covered,
    require_live_timestamp_time, retry_timestamp_query, retry_transient_authority_failures,
    timestamp_validation_material,
};

pub(super) use crate::test_util::{TestResult, check, check_true};
pub(super) use std::path::{Path, PathBuf};

mod part_1;

mod part_2;

mod part_3;

const HTTP_TOO_MANY_REQUESTS: u16 = 429;
const HTTP_SERVICE_UNAVAILABLE: u16 = 503;
const TEST_SIGNING_YEAR: u16 = 2026;
const TEST_SIGNING_MONTH: u8 = 8;
const TEST_SIGNING_DAY: u8 = 4;
const TEST_SIGNING_HOUR: u8 = 12;
const SAMPLE_INPUT_LEN: u64 = 11;
const SAMPLE_RSA_SIG_LEN: usize = 384;

/// The ECC root, a self-signed certificate that names no CA
/// Issuers address.
fn root_ecc_der() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/dvv-gov-root-ca-g3-ecc.der"
    ))
    .expect("read dvv ECC root test vector")
}

/// The RSA root, unrelated to the ECC root.
fn root_rsa_der() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/dvv-gov-root-ca-g3-rsa.der"
    ))
    .expect("read dvv RSA root test vector")
}

/// An LTA request with one authority and the RSA root as the only
/// signer anchor, signing in `build`.
fn lta_request(build: SigningBuild) -> DocumentRequest {
    DocumentRequest {
        archive: true,
        long_term: true,
        signer_anchors: vec![root_rsa_der()],
        timestamp_anchors: vec![root_rsa_der()],
        timestamp_authorities: vec!["https://tsa.example/qualified".to_owned()],
        build,
        ..pades_request()
    }
}

fn too_many_requests() -> crate::http::HttpError {
    crate::http::HttpError::HttpStatus {
        code: HTTP_TOO_MANY_REQUESTS,
        reason: "Too Many Requests".to_owned(),
        location: None,
    }
}

fn service_unavailable() -> crate::http::HttpError {
    crate::http::HttpError::HttpStatus {
        code: HTTP_SERVICE_UNAVAILABLE,
        reason: "Service Unavailable".to_owned(),
        location: None,
    }
}

fn pades_request() -> DocumentRequest {
    DocumentRequest {
        format: Format::Pades,
        additional_inputs: Vec::new(),
        signing_time: SigningTime {
            year: TEST_SIGNING_YEAR,
            month: TEST_SIGNING_MONTH,
            day: TEST_SIGNING_DAY,
            hour: TEST_SIGNING_HOUR,
            minute: 0,
            second: 0,
        },
        metadata: SignatureMetadata::default(),
        archive: false,
        long_term: false,
        signer_anchors: Vec::new(),
        timestamp_anchors: Vec::new(),
        timestamp_authorities: Vec::new(),
        timestamp_credentials: None,
        build: SigningBuild::Release,
    }
}

/// A self-issued certificate standing in for a time-stamping
/// authority's: a test fixture, not a trust anchor.
fn self_issued_tsa_der() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/sectigo-qualified-time-stamping-root-r45.der"
    ))
    .expect("read sectigo TSA root test vector")
}

fn self_anchored_token_fixture() -> Result<VerifiedTimestampToken, Box<dyn core::error::Error>> {
    let signer = OwnedCert::from_der(&self_issued_tsa_der())?;
    let generated_at = signer.view().not_before;
    Ok(VerifiedTimestampToken::from_parts_for_test(
        vec![1],
        signer.clone(),
        vec![signer.clone()],
        generated_at,
    ))
}

// ---- SignReport Display ----

fn sample_report(cn: Option<CommonName>) -> SignReport {
    SignReport {
        device: SigningDevice::Reader("OMNIKEY 5422".to_owned()),
        slot: SignSlot::Qualified,
        input_len: SAMPLE_INPUT_LEN,
        input_sha256: Sha256::of(b"hello world"),
        signature_path: PathBuf::from("/tmp/out.sig"),
        cert_path: Some(PathBuf::from("/tmp/out.crt")),
        signature_len: SAMPLE_RSA_SIG_LEN,
        timestamps: 0,
        best_signature_time: None,
        output_len: SAMPLE_RSA_SIG_LEN,
        cert_subject_cn: cn,
        pin_retries_after: None,
        local_verify: LocalVerifyOutcome::Ok,
        below_requested_level: None,
        timestamp_warnings: Vec::new(),
    }
}

// ---- Output: a default name never replaces a file. ----

fn pending_name(dir: &std::path::Path) -> Result<PendingSignedName, Box<dyn core::error::Error>> {
    Ok(PendingSignedName::new(
        vec![dir.join("report.pdf")],
        Format::Pades,
        crate::testkit::day(1),
    ))
}
