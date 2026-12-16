// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::*;

/// A release build signs every format at `B-LTA` and refuses any
/// lower request before the card is asked.
#[test]
fn a_release_build_signs_every_format_only_at_lta() -> TestResult {
    let formats = [
        Format::Pades,
        Format::AsicECades,
        Format::AsicEXades,
        Format::Cades,
        Format::CadesDetached,
    ];
    let lta = |format| DocumentRequest {
        format,
        archive: true,
        long_term: true,
        signer_anchors: vec![
            include_bytes!("../../../test-vectors/dvv-gov-root-ca-g3-ecc.der").to_vec(),
        ],
        timestamp_anchors: vec![
            include_bytes!("../../../test-vectors/dvv-gov-root-ca-g3-ecc.der").to_vec(),
        ],
        timestamp_authorities: vec!["https://tsa.example/qualified".to_owned()],
        ..pades_request()
    };
    for format in formats {
        check_true(
            lta(format).validate_signing_policy().is_ok(),
            "every format is signed at LTA",
        )?;
        let long_term = DocumentRequest {
            archive: false,
            ..lta(format)
        };
        check_true(
            matches!(
                long_term.validate_signing_policy(),
                Err(SignErrorKind::BelowArchivalLevel {
                    requested: BaselineLevel::Lt,
                    ..
                })
            ),
            "B-LT is not long-term enough for a release build",
        )?;
    }
    let refused = DocumentRequest {
        archive: false,
        ..lta(Format::AsicEXades)
    }
    .validate_signing_policy()
    .err()
    .ok_or("refused")?;
    check(
        &refused.to_string(),
        &"a release build signs only at B-LTA, not ASiC-E XAdES B-LT".to_owned(),
        "the reason",
    )
}

#[test]
fn successful_archive_timestamp_is_included_in_reported_token_count() -> TestResult {
    check(
        &reported_timestamp_tokens(2, true),
        &3_usize,
        "two signature timestamps and one archive timestamp",
    )?;
    check(
        &reported_timestamp_tokens(2, false),
        &2_usize,
        "signature timestamps without archive",
    )
}

#[test]
fn embedded_path_terminates_at_approved_timestamp_anchor() -> TestResult {
    let token = self_anchored_token_fixture()?;
    let anchors = [SELF_ISSUED_TSA_DER];
    let path = embedded_timestamp_path(&token, &anchors)?;
    check(
        &path,
        &vec![token.signer_certificate().as_der().to_vec()],
        "the approved timestamp anchor terminates the path",
    )?;
    check_true(
        matches!(
            embedded_timestamp_path(&token, &[]),
            Err(TimestampEvidenceError::EmbeddedPath(
                MaterialError::NoTrustAnchor
            ))
        ),
        "an empty anchor list never self-anchors on embedded certs",
    )
}

#[test]
fn sectigo_timestamp_path_runs_to_approved_anchor() -> TestResult {
    const SECTIGO_TEST_VALIDITY_INSTANT: u64 = 1_700_000_000;
    let signer_der =
        include_bytes!("../../../test-vectors/sectigo-qualified-tsa-signer-3.der").to_vec();
    let ca_der = include_bytes!("../../../test-vectors/sectigo-qualified-tsa-ca-r35.der").to_vec();
    let root_der = SELF_ISSUED_TSA_DER;
    let signer = OwnedCert::from_der(&signer_der)?;
    let ca = OwnedCert::from_der(&ca_der)?;
    let root = OwnedCert::from_der(root_der)?;
    let generated_at = DateTime::from_unix_duration(core::time::Duration::from_secs(
        SECTIGO_TEST_VALIDITY_INSTANT,
    ))?;
    let token = VerifiedTimestampToken::from_parts_for_test(
        vec![1],
        signer.clone(),
        vec![signer.clone(), ca.clone()],
        generated_at,
    );
    check(
        &embedded_timestamp_path(&token, &[ca_der.as_slice()])?,
        &vec![signer_der.clone(), ca_der.clone()],
        "with the CA approved as anchor, the path stops there",
    )?;
    let token = VerifiedTimestampToken::from_parts_for_test(
        vec![1],
        signer.clone(),
        vec![signer, ca, root],
        generated_at,
    );
    check(
        &embedded_timestamp_path(&token, &[root_der])?,
        &vec![signer_der, ca_der, root_der.to_vec()],
        "with the root approved as anchor, the path reaches the root",
    )
}

#[test]
fn archive_rejects_a_token_without_current_complete_evidence() -> TestResult {
    let token = self_anchored_token_fixture()?;
    let covered_material = ValidationMaterial {
        certificates: vec![token.signer_certificate().as_der().to_vec()],
        ..ValidationMaterial::default()
    };
    let anchors = [SELF_ISSUED_TSA_DER];
    let unavailable =
        MaterialError::Revocation("current validation evidence unavailable".to_owned());
    let error = authenticate_archive_timestamp_with(
        &token,
        &covered_material,
        &anchors,
        |_token, _anchors| Err(TimestampEvidenceError::Material(unavailable.clone())),
    )
    .err()
    .ok_or("archive token unexpectedly survived missing validation evidence")?;
    check(
        &error,
        &ArchiveTimestampRefusal::Evidence(TimestampEvidenceError::Material(unavailable)),
        "archive evidence failure",
    )
}

#[test]
fn archive_path_must_be_frozen_in_the_covered_lt_store() -> TestResult {
    let leaf = b"archive-tsa-leaf".to_vec();
    let identity = b"archive-tsa-service-identity".to_vec();
    let covered_material = ValidationMaterial {
        certificates: vec![leaf.clone(), identity.clone()],
        ..ValidationMaterial::default()
    };
    check(
        &require_archive_path_covered(&[leaf, identity.clone()], &covered_material),
        &Ok(()),
        "covered archive path",
    )?;

    let rotated = b"rotated-archive-tsa-leaf".to_vec();
    let error = require_archive_path_covered(&[rotated, identity], &covered_material)
        .err()
        .ok_or("rotated outer timestamp path unexpectedly passed LT coverage")?;
    check(
        &error,
        &ArchiveTimestampRefusal::PathNotCovered,
        "rotated path is rejected",
    )
}

#[test]
fn validation_material_merge_deduplicates_each_der_collection() -> TestResult {
    let mut material = ValidationMaterial {
        certificates: vec![vec![1]],
        ocsp_responses: vec![vec![2]],
        crls: vec![vec![3]],
    };
    merge_material(
        &mut material,
        ValidationMaterial {
            certificates: vec![vec![1], vec![4]],
            ocsp_responses: vec![vec![2], vec![5]],
            crls: vec![vec![3], vec![6]],
        },
    );
    check(
        &material,
        &ValidationMaterial {
            certificates: vec![vec![1], vec![4]],
            ocsp_responses: vec![vec![2], vec![5]],
            crls: vec![vec![3], vec![6]],
        },
        "merged material",
    )
}

#[test]
fn live_timestamp_time_is_bounded_by_the_exchange() -> TestResult {
    let requested_at =
        DateTime::from_unix_duration(core::time::Duration::from_secs(1_700_000_000))?;
    let received_at = DateTime::from_unix_duration(core::time::Duration::from_secs(1_700_000_030))?;
    let signer = self_anchored_token_fixture()?.signer_certificate().clone();
    let token_at = |seconds| -> Result<VerifiedTimestampToken, Box<dyn core::error::Error>> {
        Ok(VerifiedTimestampToken::from_parts_for_test(
            Vec::new(),
            signer.clone(),
            Vec::new(),
            DateTime::from_unix_duration(core::time::Duration::from_secs(seconds))?,
        ))
    };

    require_live_timestamp_time(&token_at(1_699_999_700)?, requested_at, received_at)?;
    require_live_timestamp_time(&token_at(1_700_000_330)?, requested_at, received_at)?;
    check_true(
        require_live_timestamp_time(&token_at(1_699_999_699)?, requested_at, received_at).is_err(),
        "materially backdated token rejected",
    )?;
    check_true(
        require_live_timestamp_time(&token_at(1_700_000_331)?, requested_at, received_at).is_err(),
        "future token rejected",
    )
}

#[test]
#[ignore = "needs the live Sectigo qualified timestamp service"]
fn live_sectigo_timestamp_response_verifies_directly() -> TestResult {
    let digest = DigestAlgorithm::Sha384.digest(b"RefineID Sectigo interoperability probe");
    let token = request_token(
        "http://timestamp.sectigo.com/qualified",
        None,
        false,
        &digest,
        DigestAlgorithm::Sha384,
    )?;
    check_true(!token.token().is_empty(), "timestamp token returned")?;
    check_true(
        !token.signer_certificate().as_der().is_empty(),
        "timestamp signer certificate authenticated",
    )?;
    check_true(
        token.embedded_certificates().len() >= 2,
        "timestamp signer chain retained",
    )?;
    let anchors = [SELF_ISSUED_TSA_DER];
    let path = embedded_timestamp_path(&token, &anchors)?;
    check_true(!path.is_empty(), "timestamp path verified")?;
    let material = timestamp_validation_material(&token, &anchors)?;
    check_true(
        !material.certificates.is_empty(),
        "timestamp path and LT evidence collected",
    )
}

#[test]
#[ignore = "needs live timestamp authorities and revocation services"]
fn live_qualified_timestamp_and_lt_evidence_probe() -> TestResult {
    let digest = [0_u8; 32];
    let anchors = [SELF_ISSUED_TSA_DER];
    let mut successes = 0_usize;
    let mut failures = Vec::new();
    for url in [DEFAULT_TIMESTAMP_AUTHORITY] {
        let token = match request_token(url, None, false, &digest, DigestAlgorithm::Sha256) {
            Ok(token) => token,
            Err(error) => {
                failures.push(format!("{url}: {error}"));
                continue;
            }
        };
        if let Err(error) = embedded_timestamp_path(&token, &anchors) {
            failures.push(format!("{url}: path: {error}"));
            continue;
        }
        match timestamp_validation_material(&token, &anchors) {
            Ok(material) if !material.certificates.is_empty() => {
                successes = successes.saturating_add(1);
            }
            Ok(_empty) => failures.push(format!("{url}: LT material was empty")),
            Err(error) => failures.push(format!("{url}: LT evidence: {error}")),
        }
    }
    for failure in &failures {
        eprintln!("{failure}");
    }
    check_true(
        successes > 0,
        "at least one configured authority produced a token with complete LT evidence",
    )
}

#[test]
fn material_display_names_the_path() -> TestResult {
    let error = MaterialError::Revocation("responder unreachable".to_owned());
    let authority = "https://tsa.example".to_owned();
    let material = |path| SignErrorKind::Material {
        path,
        error: error.clone(),
    };
    check(
        &material(MaterialPath::Signer).to_string(),
        &"validation material: signer path: revocation: responder unreachable".to_owned(),
        "signer path",
    )?;
    check(
        &material(MaterialPath::SignatureTimestamp {
            authority: authority.clone(),
        })
        .to_string(),
        &format!(
            "timestamp: {NO_SIGNATURE_TIMESTAMP} -- {authority}: {SIGNATURE_TIMESTAMP_WITHOUT_EVIDENCE}: revocation: responder unreachable"
        ),
        "signature timestamp path",
    )?;
    check(
        &material(MaterialPath::ArchiveTimestamp {
            authority: authority.clone(),
        })
        .to_string(),
        &format!(
            "timestamp: {NO_ARCHIVE_TIMESTAMP} -- {authority} {ARCHIVE_TIMESTAMP_WITHOUT_EVIDENCE} (revocation: responder unreachable), trying the next"
        ),
        "archive timestamp path",
    )
}

#[test]
fn io_error_display_includes_path() -> TestResult {
    let err = SignErrorKind::InputRead {
        path: PathBuf::from("/tmp/msg"),
        source: std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"),
    };
    let s = err.to_string();
    check_true(s.contains("/tmp/msg"), "io error path")?;
    check_true(s.contains("no such file"), "io error source")
}

#[test]
fn sign_report_display_renders_all_present_fields() -> TestResult {
    // Pull a real CommonName off a fixture certificate rather than
    // constructing one (the field is private to lib-core).
    let cert = OwnedCert::from_der(
        include_bytes!("../../../test-vectors/dvv-gov-root-ca-g3-rsa.der").as_slice(),
    )
    .map_err(|e| format!("parse fixture: {e}"))?;
    let cn = cert.view().subject.common_name();
    check_true(cn.is_some(), "fixture has a CN")?;

    let s = sample_report(cn).to_string();
    check_true(s.contains("reader: OMNIKEY 5422"), "reader line")?;
    check_true(s.contains("key: qualified-signature"), "key line")?;
    check_true(s.contains("cert subject CN: DVV"), "subject cn line")?;
    check_true(s.contains("input length: 11 bytes"), "input length")?;
    check_true(s.contains("input sha256: "), "input sha256")?;
    check_true(
        s.contains("output: /tmp/out.sig (384 bytes)"),
        "output line",
    )?;
    check_true(
        s.contains("card signature: 384 bytes"),
        "card signature line",
    )?;
    check_true(s.contains("cert DER: /tmp/out.crt"), "cert der line")?;
    check_true(
        s.contains("local verify (against on-card qualified-signature cert pubkey): ok"),
        "local verify line",
    )
}

#[test]
fn sign_report_labels_timestamp_tokens_without_calling_them_authorities() -> TestResult {
    let mut report = sample_report(None);
    report.timestamps = 2;
    let rendered = report.to_string();
    check_true(
        rendered.contains("timestamp tokens obtained: 2"),
        "inner and archive token count",
    )?;
    check_true(
        !rendered.contains("timestamp authorities"),
        "token count is not mislabeled as distinct authorities",
    )
}

#[test]
fn sign_report_display_omits_absent_optionals() -> TestResult {
    // No CN, no saved cert, no retry counter -> those lines
    // are skipped entirely.
    let s = sample_report(None).to_string();
    check_true(!s.contains("cert subject CN:"), "no cn line")?;
    // cert_path is Some in sample_report; flip it for this case.
    let mut report = sample_report(None);
    report.cert_path = None;
    let s2 = report.to_string();
    check_true(!s2.contains("cert DER:"), "no cert der line")?;
    check_true(!s2.contains("retries after verify"), "no retry line")
}

#[test]
fn each_slot_names_its_own_pin() -> TestResult {
    check(
        &SignSlot::Authentication.pin_role(),
        &PinRole::Pin1,
        "auth PIN",
    )?;
    check(&SignSlot::Qualified.pin_role(), &PinRole::Pin2, "sign PIN")
}
