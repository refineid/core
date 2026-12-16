// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

pub(super) use super::*;

pub(super) use crate::test_util::{TestResult, check, check_true};

mod part_1;

mod part_2;

mod part_3;

/// The ECC root, a self-signed certificate that names no CA
/// Issuers address.
const ROOT_ECC: &[u8] = include_bytes!("../../../test-vectors/dvv-gov-root-ca-g3-ecc.der");

/// The RSA root, unrelated to the ECC root.
const ROOT_RSA: &[u8] = include_bytes!("../../../test-vectors/dvv-gov-root-ca-g3-rsa.der");

/// An LTA request with one authority and the RSA root as the only
/// signer anchor, signing in `build`.
fn lta_request(build: SigningBuild) -> DocumentRequest {
    DocumentRequest {
        archive: true,
        long_term: true,
        signer_anchors: vec![ROOT_RSA.to_vec()],
        timestamp_anchors: vec![ROOT_RSA.to_vec()],
        timestamp_authorities: vec!["https://tsa.example/qualified".to_owned()],
        build,
        ..pades_request()
    }
}

fn too_many_requests() -> crate::http::HttpError {
    crate::http::HttpError::HttpStatus {
        code: 429,
        reason: "Too Many Requests".to_owned(),
        location: None,
    }
}

fn service_unavailable() -> crate::http::HttpError {
    crate::http::HttpError::HttpStatus {
        code: 503,
        reason: "Service Unavailable".to_owned(),
        location: None,
    }
}

fn pades_request() -> DocumentRequest {
    DocumentRequest {
        format: Format::Pades,
        additional_inputs: Vec::new(),
        signing_time: SigningTime {
            year: 2026,
            month: 8,
            day: 4,
            hour: 12,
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
const SELF_ISSUED_TSA_DER: &[u8] =
    include_bytes!("../../../test-vectors/sectigo-qualified-time-stamping-root-r45.der");

fn self_anchored_token_fixture() -> Result<VerifiedTimestampToken, Box<dyn core::error::Error>> {
    let signer = OwnedCert::from_der(SELF_ISSUED_TSA_DER)?;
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
        input_len: 11,
        input_sha256: Sha256::of(b"hello world"),
        signature_path: PathBuf::from("/tmp/out.sig"),
        cert_path: Some(PathBuf::from("/tmp/out.crt")),
        signature_len: 384,
        timestamps: 0,
        best_signature_time: None,
        output_len: 384,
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
