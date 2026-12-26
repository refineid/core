// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

use super::{
    OwnedCert, PathBuf, RsaVerifyError, VerifyErrorKind, VerifyOptions, VerifyReport,
    decode_cert_pem_or_der, verify_offline,
};
use crate::test_util::{TempDir, TestResult, check, check_true};

const BIT_FLIP_MASK: u8 = 0xFF;
const SAMPLE_MESSAGE_LEN: u64 = 5;
const SAMPLE_RSA_3072_SIG_LEN: usize = 384;

fn icao_csca_pem() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/icao-pkd-un-csca-2.pem"
    ))
    .expect("read ICAO CSCA test vector")
}

fn dvv_root_ecc_der() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/dvv-gov-root-ca-g3-ecc.der"
    ))
    .expect("read DVV root ECC test vector")
}

/// The TBS bytes + signature of the bundled CSCA. A
/// self-signed `sha256WithRSAEncryption` cert IS a valid
/// RSA-PKCS1v15-SHA256 signature by its own key over its own
/// TBS, so feeding (cert, tbs, signature) to `verify_offline`
/// is a genuine accept case -- no private key needed.
fn csca_tbs_and_signature() -> Result<(Vec<u8>, Vec<u8>), Box<dyn core::error::Error>> {
    let pem = icao_csca_pem();
    let der = decode_cert_pem_or_der(&pem).ok_or("decode pem")?;
    let cert = OwnedCert::from_der(&der).map_err(|e| format!("parse: {e}"))?;
    let view = cert.view();
    Ok((
        view.tbs_der().into_owned(),
        view.signature_bits.as_bytes().to_vec(),
    ))
}

#[test]
fn valid_self_signature_verifies_ok() -> TestResult {
    let (tbs, sig) = csca_tbs_and_signature()?;
    let dir = TempDir::new("verify-ok")?;
    let opts = VerifyOptions {
        cert: dir.write("c.pem", &icao_csca_pem())?,
        message: dir.write("m.bin", &tbs)?,
        signature: dir.write("s.bin", &sig)?,
    };
    let report = verify_offline(&opts).map_err(|e| format!("verify_offline: {e}"))?;
    check_true(report.ok, "ok=true on a valid signature")?;
    check_true(report.failure_reason.is_none(), "no failure reason")?;
    check_true(
        report.cert_subject_cn.as_deref() == Some("United Nations CSCA"),
        "subject CN surfaced",
    )?;
    let expected_len = u64::try_from(tbs.len()).unwrap_or(u64::MAX);
    check(&report.message_len, &expected_len, "message length")?;
    check(&report.signature_len, &sig.len(), "signature length")
}

#[test]
fn tampered_signature_reports_not_ok_without_erroring() -> TestResult {
    let (tbs, mut sig) = csca_tbs_and_signature()?;
    // Flip a byte: length is unchanged (still the modulus
    // octet count), so it passes the length gate and fails the
    // digest/padding check inside lib-core.
    *sig.first_mut().ok_or("empty signature")? ^= BIT_FLIP_MASK;
    let dir = TempDir::new("verify-bad")?;
    let opts = VerifyOptions {
        cert: dir.write("c.pem", &icao_csca_pem())?,
        message: dir.write("m.bin", &tbs)?,
        signature: dir.write("s.bin", &sig)?,
    };
    // A non-verifying signature is a report outcome, NOT an
    // Err -- the CLI picks the exit code from `ok`.
    let report = verify_offline(&opts).map_err(|e| format!("verify_offline: {e}"))?;
    check_true(!report.ok, "ok=false on a tampered signature")?;
    check_true(report.failure_reason.is_some(), "failure reason present")
}

#[test]
fn ec_cert_is_rejected_as_not_rsa() -> TestResult {
    // verify is RSA-only; an EC cert is refused before the
    // message/signature are even read.
    let dir = TempDir::new("verify-ec")?;
    let opts = VerifyOptions {
        cert: dir.write("c.der", &dvv_root_ecc_der())?,
        message: dir.path().join("missing-msg"),
        signature: dir.path().join("missing-sig"),
    };
    check_true(
        matches!(verify_offline(&opts), Err(VerifyErrorKind::CertNotRsa(_))),
        "CertNotRsa",
    )
}

#[test]
fn missing_cert_is_a_cert_read_error() -> TestResult {
    let dir = TempDir::new("verify-nocert")?;
    let opts = VerifyOptions {
        cert: dir.path().join("nope.pem"),
        message: dir.path().join("m"),
        signature: dir.path().join("s"),
    };
    check_true(
        matches!(verify_offline(&opts), Err(VerifyErrorKind::CertRead { .. })),
        "CertRead",
    )
}

#[test]
fn garbage_cert_is_a_cert_decode_error() -> TestResult {
    let dir = TempDir::new("verify-badcert")?;
    let opts = VerifyOptions {
        cert: dir.write("c.pem", b"not a certificate at all")?,
        message: dir.path().join("m"),
        signature: dir.path().join("s"),
    };
    check_true(
        matches!(
            verify_offline(&opts),
            Err(VerifyErrorKind::CertDecode { .. })
        ),
        "CertDecode",
    )
}

#[test]
fn missing_message_and_signature_files_map_to_their_errors() -> TestResult {
    // Valid RSA cert, but the message file is missing: the
    // read order is cert -> message -> signature.
    let dir = TempDir::new("verify-readorder")?;
    let cert_path = dir.write("c.pem", &icao_csca_pem())?;
    let opts_no_msg = VerifyOptions {
        cert: cert_path.clone(),
        message: dir.path().join("missing-msg"),
        signature: dir.path().join("missing-sig"),
    };
    check_true(
        matches!(
            verify_offline(&opts_no_msg),
            Err(VerifyErrorKind::MessageRead { .. })
        ),
        "MessageRead",
    )?;

    // Message present, signature missing -> SignatureRead.
    let opts_no_sig = VerifyOptions {
        cert: cert_path,
        message: dir.write("m.bin", b"hello")?,
        signature: dir.path().join("missing-sig"),
    };
    check_true(
        matches!(
            verify_offline(&opts_no_sig),
            Err(VerifyErrorKind::SignatureRead { .. })
        ),
        "SignatureRead",
    )
}

#[test]
fn error_display_includes_paths() -> TestResult {
    check_true(
        VerifyErrorKind::CertNotRsa(PathBuf::from("/c.der"))
            .to_string()
            .contains("/c.der is not RSA"),
        "not-rsa display",
    )?;
    check_true(
        VerifyErrorKind::MessageRead {
            path: PathBuf::from("/m"),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "gone"),
        }
        .to_string()
        .contains("read message /m: gone"),
        "message-read display",
    )
}

#[test]
fn report_display_ok_and_failed_branches() -> TestResult {
    let ok = VerifyReport {
        cert_path: PathBuf::from("/c.pem"),
        cert_subject_cn: None,
        message_path: PathBuf::from("/m"),
        message_len: SAMPLE_MESSAGE_LEN,
        signature_path: PathBuf::from("/s"),
        signature_len: SAMPLE_RSA_3072_SIG_LEN,
        ok: true,
        failure_reason: None,
    };
    check_true(ok.to_string().contains("verify: ok"), "ok branch")?;

    let failed = VerifyReport {
        cert_path: PathBuf::from("/c.pem"),
        cert_subject_cn: None,
        message_path: PathBuf::from("/m"),
        message_len: SAMPLE_MESSAGE_LEN,
        signature_path: PathBuf::from("/s"),
        signature_len: SAMPLE_RSA_3072_SIG_LEN,
        ok: false,
        failure_reason: Some(RsaVerifyError::BadDigest),
    };
    let s = failed.to_string();
    check_true(s.contains("verify: FAILED ("), "failed branch")?;
    check_true(s.contains("digest"), "failure detail rendered")
}
