// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

#[cfg(debug_assertions)]
use super::level_below_failure;
use super::{
    BaselineLevel, BelowRequestedLevel, DocumentError, DocumentRequest, Format,
    HTTP_SERVICE_UNAVAILABLE, LocalVerifyOutcome, MaterialError, MaterialPath, Path, PathBuf,
    Sha256, SignErrorKind, SigningBuild, TIMESTAMP_RETRY_MAX_ATTEMPTS, TIMESTAMP_RETRY_MAX_DELAY,
    TIMESTAMP_RETRY_TOTAL_BUDGET, TestResult, TimestampCredentials, check, check_true,
    ensure_visible_signature_format, lta_request, pades_request, retry_timestamp_query,
    retry_transient_authority_failures, root_ecc_der, service_unavailable, too_many_requests,
};

const TWO_AUTHORITIES: usize = 2;
const EXPECTED_BACKOFF_SECS: &[u64] = &[1, 2, 4, 8, 16, 32, 60];
const HTTP_UNAUTHORIZED: u16 = 401;

#[test]
fn this_build_signs_as_its_profile_says() -> TestResult {
    #[cfg(debug_assertions)]
    let expected = SigningBuild::Development;
    #[cfg(not(debug_assertions))]
    let expected = SigningBuild::Release;
    check(&SigningBuild::THIS, &expected, "the build profile decides")?;
    check(
        &SigningBuild::default(),
        &SigningBuild::Release,
        "the default is the release rule",
    )
}

#[test]
fn a_release_build_refuses_an_unreachable_signer_path_before_signing() -> TestResult {
    let root_ecc = refineid_cms::x509::OwnedCert::from_der(&root_ecc_der()).expect("fixture");
    let refused = lta_request(SigningBuild::Release).check_signer_path(&root_ecc);
    check_true(
        matches!(
            &refused,
            Err(SignErrorKind::Material {
                path: MaterialPath::Signer,
                error: MaterialError::NoIssuer(_),
            })
        ),
        "no issuer among the anchors and no CA Issuers address",
    )?;
    check(
        &refused.map_err(|error| error.to_string()),
        &Err("validation material: signer path: no issuer certificate: certificate has no CA Issuers address and is not an approved anchor".to_owned()),
        "the reason the holder is shown",
    )?;
    let mut level_b = lta_request(SigningBuild::Release);
    level_b.archive = false;
    level_b.long_term = false;
    check_true(
        level_b.check_signer_path(&root_ecc).is_ok(),
        "a level that needs no material checks no path",
    )
}

#[test]
fn the_requested_level_follows_the_request() -> TestResult {
    let mut request = lta_request(SigningBuild::Release);
    check(&request.requested_level(), &BaselineLevel::Lta, "archive")?;
    request.archive = false;
    check(&request.requested_level(), &BaselineLevel::Lt, "long term")?;
    request.long_term = false;
    check(&request.requested_level(), &BaselineLevel::T, "authority")?;
    request.timestamp_authorities.clear();
    check(&request.requested_level(), &BaselineLevel::B, "none")
}

#[test]
fn a_marked_name_carries_the_reached_level_before_the_extension() -> TestResult {
    let below = BelowRequestedLevel {
        format: Format::Pades,
        requested: BaselineLevel::Lta,
        reached: BaselineLevel::T,
        reasons: vec!["validation material: signer path: no anchor".to_owned()],
    };
    check(&below.file_suffix(), &"-dev-B-T".to_owned(), "suffix")?;
    check(
        &below.mark(Path::new(
            "/documents/report-signed-2001-02-03T04-05-06Z.pdf",
        )),
        &PathBuf::from("/documents/report-signed-2001-02-03T04-05-06Z-dev-B-T.pdf"),
        "default name",
    )?;
    check(
        &below.mark(Path::new("contract")),
        &PathBuf::from("contract-dev-B-T"),
        "no extension",
    )?;
    check(
        &below.to_string(),
        &"development build: saved as PAdES B-T, without long-term validation material, not the B-LTA a release build requires: validation material: signer path: no anchor".to_owned(),
        "what the holder is told",
    )
}

#[cfg(debug_assertions)]
#[test]
fn a_development_build_signs_on_without_an_anchor_or_a_reachable_path() -> TestResult {
    let mut request = lta_request(SigningBuild::Development);
    check_true(
        request
            .check_signer_path(
                &refineid_cms::x509::OwnedCert::from_der(&root_ecc_der()).expect("fixture"),
            )
            .is_ok(),
        "the path is left to the finish, which lowers the level",
    )?;
    request.signer_anchors.clear();
    check_true(
        request.validate_signing_policy().is_ok(),
        "no anchor lowers the level instead of refusing",
    )?;
    request.build = SigningBuild::Release;
    check_true(
        request.validate_signing_policy().is_err(),
        "the release build refuses the same request",
    )
}

#[cfg(debug_assertions)]
#[test]
fn only_a_missing_material_or_timestamp_lowers_the_level() -> TestResult {
    let signer = |error| SignErrorKind::Material {
        path: MaterialPath::Signer,
        error,
    };
    check(
        &level_below_failure(BaselineLevel::Lta, &signer(MaterialError::NoTrustAnchor)),
        &Some(BaselineLevel::T),
        "the signer path fails alike at LT",
    )?;
    check(
        &level_below_failure(
            BaselineLevel::Lta,
            &SignErrorKind::Timestamp("archive".to_owned()),
        ),
        &Some(BaselineLevel::Lt),
        "an archive timestamp lost",
    )?;
    check(
        &level_below_failure(
            BaselineLevel::T,
            &SignErrorKind::Timestamp("tsa".to_owned()),
        ),
        &Some(BaselineLevel::B),
        "the signature timestamp lost",
    )?;
    check(
        &level_below_failure(
            BaselineLevel::B,
            &SignErrorKind::Timestamp("tsa".to_owned()),
        ),
        &None,
        "nothing below B-B",
    )?;
    check(
        &level_below_failure(
            BaselineLevel::Lta,
            &signer(MaterialError::Revoked {
                revoked_at: crate::testkit::day(1),
                reason: None,
                detail: "revoked".to_owned(),
            }),
        ),
        &None,
        "a revoked certificate is never signed below its level",
    )?;
    check(
        &level_below_failure(
            BaselineLevel::Lta,
            &SignErrorKind::Document(DocumentError::NoInput),
        ),
        &None,
        "a document failure is not a level failure",
    )?;
    check(
        &level_below_failure(
            BaselineLevel::Lta,
            &signer(MaterialError::Certificate("expired".to_owned())),
        ),
        &None,
        "an unusable certificate is not missing material",
    )
}

#[test]
fn timestamp_credentials_are_encoded_and_redacted() -> TestResult {
    let user = "test-user";
    // Derived fixture password: deterministic for the vector,
    // but not a literal credential a scanner could mistake
    // for a real secret.
    let pass = crate::base64::encode(Sha256::of(b"redaction-fixture").as_bytes());
    let credentials =
        TimestampCredentials::new(user.to_owned(), pass.clone()).map_err(str::to_owned)?;
    let expected_header = format!(
        "Basic {}",
        crate::base64::encode(format!("{user}:{pass}").as_bytes())
    );
    check(
        &credentials.authorization_header().as_str(),
        &expected_header.as_str(),
        "RFC 7617 Basic header",
    )?;
    check_true(
        !format!("{credentials:?}").contains(user)
            && !format!("{credentials:?}").contains(pass.as_str()),
        "credential debug output is redacted",
    )
}

#[test]
fn timestamp_retry_uses_capped_exponential_backoff_until_success() {
    assert!(retry_transient_authority_failures(1));
    assert!(!retry_transient_authority_failures(TWO_AUTHORITIES));
    let mut attempts = 0_u32;
    let mut delays = Vec::new();
    let token = retry_timestamp_query(
        || {
            attempts = attempts.saturating_add(1);
            if attempts < TIMESTAMP_RETRY_MAX_ATTEMPTS {
                Err(too_many_requests())
            } else {
                Ok("timestamp")
            }
        },
        |attempt, delay, _error| delays.push((attempt, delay)),
    )
    .expect("the last permitted attempt succeeds");
    assert_eq!(token, "timestamp");
    assert_eq!(attempts, TIMESTAMP_RETRY_MAX_ATTEMPTS);
    let expected: Vec<_> = (1_u32..)
        .zip(
            EXPECTED_BACKOFF_SECS
                .iter()
                .copied()
                .map(core::time::Duration::from_secs),
        )
        .collect();
    assert_eq!(delays, expected);
}

#[test]
fn timestamp_retry_gives_up_after_the_attempt_bound() {
    let mut attempts = 0_u32;
    let mut waits = 0_u32;
    let error = retry_timestamp_query(
        || {
            attempts = attempts.saturating_add(1);
            Err::<(), _>(service_unavailable())
        },
        |_attempt, _delay, _error| waits = waits.saturating_add(1),
    )
    .expect_err("an authority that never answers is reported");
    assert!(matches!(
        error,
        crate::http::HttpError::HttpStatus {
            code: HTTP_SERVICE_UNAVAILABLE,
            ..
        }
    ));
    assert_eq!(attempts, TIMESTAMP_RETRY_MAX_ATTEMPTS);
    assert_eq!(waits, TIMESTAMP_RETRY_MAX_ATTEMPTS - 1);
}

#[test]
fn timestamp_retry_gives_up_when_the_budget_would_be_exceeded() {
    let mut delays = Vec::new();
    retry_timestamp_query(
        || Err::<(), _>(service_unavailable()),
        |_attempt, delay, _error| delays.push(delay),
    )
    .expect_err("an authority that never answers is reported");
    let waited = delays
        .iter()
        .fold(core::time::Duration::ZERO, |sum, delay| {
            sum.saturating_add(*delay)
        });
    assert!(waited <= TIMESTAMP_RETRY_TOTAL_BUDGET);
    assert!(
        delays
            .iter()
            .all(|delay| *delay <= TIMESTAMP_RETRY_MAX_DELAY)
    );
}

#[test]
fn timestamp_retry_does_not_repeat_authentication_failure() {
    let mut attempts = 0_u8;
    let mut waited = false;
    let error = retry_timestamp_query(
        || {
            attempts = attempts.saturating_add(1);
            Err::<(), _>(crate::http::HttpError::HttpStatus {
                code: HTTP_UNAUTHORIZED,
                reason: "Unauthorized".to_owned(),
                location: None,
            })
        },
        |_attempt, _delay, _error| waited = true,
    )
    .expect_err("authentication failure is permanent");
    assert!(!waited, "permanent failure must not wait");
    assert!(matches!(
        error,
        crate::http::HttpError::HttpStatus {
            code: HTTP_UNAUTHORIZED,
            ..
        }
    ));
    assert_eq!(attempts, 1);
}

// ---- LocalVerifyOutcome: is_ok / is_failed keep "rejected"
// and "not run" distinct, because the CLI maps only Failed to
// a sign-flow failure. ----

#[test]
fn local_verify_predicates_separate_ok_failed_skipped() -> TestResult {
    check_true(LocalVerifyOutcome::Ok.is_ok(), "Ok.is_ok")?;
    check_true(!LocalVerifyOutcome::Ok.is_failed(), "Ok.is_failed")?;

    let failed = LocalVerifyOutcome::Failed("nope".to_owned());
    check_true(!failed.is_ok(), "Failed.is_ok")?;
    check_true(failed.is_failed(), "Failed.is_failed")?;

    let skipped = LocalVerifyOutcome::Skipped("ECDSA verify not wired");
    check_true(!skipped.is_ok(), "Skipped.is_ok")?;
    check_true(!skipped.is_failed(), "Skipped.is_failed")
}

#[test]
fn local_verify_display() -> TestResult {
    check(&LocalVerifyOutcome::Ok.to_string(), &"ok".to_owned(), "ok")?;
    check(
        &LocalVerifyOutcome::Failed("bad sig".to_owned()).to_string(),
        &"FAILED: bad sig".to_owned(),
        "failed",
    )?;
    check(
        &LocalVerifyOutcome::Skipped("p384").to_string(),
        &"skipped (p384)".to_owned(),
        "skipped",
    )
}

#[test]
fn visible_signature_is_refused_outside_pades() -> TestResult {
    let mut request = pades_request();
    request.metadata.visible_signature = Some(crate::pades::VisibleSignature::verification(
        crate::pades::StampLanguage::Finnish,
    ));
    check_true(
        ensure_visible_signature_format(&request).is_ok(),
        "PAdES carries the visible mark",
    )?;
    request.format = Format::CadesDetached;
    check_true(
        matches!(
            ensure_visible_signature_format(&request),
            Err(SignErrorKind::VisibleSignatureFormat)
        ),
        "a format without a page refuses the visible mark",
    )
}

#[test]
fn archive_request_implies_lt_material_for_direct_api_callers() -> TestResult {
    let mut request = DocumentRequest {
        archive: true,
        ..pades_request()
    };
    check_true(
        request.requires_long_term_material(),
        "archive implies complete LT collection independently of CLI normalization",
    )?;
    check_true(
        request.validate_signing_policy().is_err(),
        "missing archive authority is rejected before card access",
    )?;
    request
        .timestamp_authorities
        .push("https://tsa.example/qualified".to_owned());
    check_true(
        matches!(
            request.validate_signing_policy(),
            Err(SignErrorKind::Material {
                path: MaterialPath::Signer,
                error: MaterialError::NoTrustAnchor,
            })
        ),
        "long-term material without a signer anchor is refused before card access",
    )?;
    request.signer_anchors.push(root_ecc_der());
    check_true(
        matches!(
            request.validate_signing_policy(),
            Err(SignErrorKind::Material {
                path: MaterialPath::SignatureTimestamp { .. },
                error: MaterialError::NoTrustAnchor,
            })
        ),
        "long-term material without a timestamp anchor is refused before card access",
    )?;
    request.timestamp_anchors.push(root_ecc_der());
    check_true(
        request.validate_signing_policy().is_ok(),
        "archive with authority and anchors is normalized to LT",
    )?;
    // Derived fixture password: deterministic for the vector,
    // but not a literal credential a scanner could mistake
    // for a real secret.
    let fixture_pass = crate::base64::encode(Sha256::of(b"policy-fixture").as_bytes());
    request.timestamp_credentials =
        Some(TimestampCredentials::new("user".to_owned(), fixture_pass).map_err(str::to_owned)?);
    check_true(
        request.validate_signing_policy().is_ok(),
        "one HTTPS authority may carry credentials",
    )?;
    request.timestamp_authorities[0] = "http://tsa.example/qualified".to_owned();
    check_true(
        request.validate_signing_policy().is_err(),
        "credential transport is rejected before card access",
    )?;
    request.timestamp_authorities[0] = "https://tsa.example/qualified".to_owned();
    request.timestamp_credentials = None;
    request.format = Format::Cades;
    check_true(
        request.validate_signing_policy().is_ok(),
        "a CMS signature archives too",
    )
}
