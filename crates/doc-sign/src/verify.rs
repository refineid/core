// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! `refineid verify`: offline RSA-PKCS1v15-SHA256 signature verify.
//!
//! No card required -- given a cert (PEM or DER), a message, and
//! a signature, run `verify_pkcs1v15_sha256(cert_pubkey, message,
//! signature)` from lib-core and report ok / FAILED. Pairs with
//! `card sign-auth` / `card sign-qualified`: anyone receiving the
//! signature + cert pair can verify with just this binary.

use core::fmt;
use std::path::PathBuf;

use crate::identity::CommonName;
use refineid_cms::container::{RsaPkcs1Sha256, Signature};
use refineid_cms::rsa::RsaVerifyError;
use refineid_cms::x509::{OwnedCert, extract_rsa_public_key};

use crate::text::decode_cert_pem_or_der;

/// Inputs.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    /// Filesystem path to the cert that signed `message`. Wire
    /// form (PEM vs DER) is sniffed at decode time.
    pub cert: PathBuf,
    /// Filesystem path to the original message bytes that were
    /// hashed and signed.
    pub message: PathBuf,
    /// Filesystem path to the raw RSA-PKCS#1 v1.5 signature
    /// bytes (no PEM armour, no DER envelope).
    pub signature: PathBuf,
}

/// One verify-run's result. Not `Clone` -- lib-core's
/// [`RsaVerifyError`] isn't `Clone` and there's no reason to
/// copy a verify report anyway.
#[derive(Debug)]
pub struct VerifyReport {
    /// Path that was passed in as `cert`; carried through so the
    /// report header can name the cert without re-deriving it.
    pub cert_path: PathBuf,
    /// Subject Common Name extracted from the cert per RFC 5280
    /// §4.1.2.6, for the operator to see "who signed". `None` if
    /// absent / unparseable.
    pub cert_subject_cn: Option<CommonName>,
    /// Path that was passed in as `message`.
    pub message_path: PathBuf,
    /// Length in bytes of the message file. Tier 0 `u64` -- file
    /// size from `std::fs::metadata`, no domain bound.
    pub message_len: u64,
    /// Path that was passed in as `signature`.
    pub signature_path: PathBuf,
    /// Length in bytes of the signature file (modulus-octet
    /// count for the RSA-PKCS#1 v1.5 form). Tier 0 `usize`.
    pub signature_len: usize,
    /// `true` when the signature verified against the cert's
    /// public key, `false` when it didn't. The lib-core verdict
    /// is captured here so the CLI can pick its exit code.
    pub ok: bool,
    /// On failure, the lib-core error that fired. `None` on success.
    pub failure_reason: Option<RsaVerifyError>,
}

/// Error returned from `verify_offline` for problems that
/// prevent the verify from even running.
///
/// Causes covered: file I/O, parse, algorithm mismatch. The
/// signature-doesn't-verify outcome is surfaced via
/// [`VerifyReport::ok`], not as an error.
#[derive(Debug)]
pub enum VerifyErrorKind {
    /// Cert file I/O failure (`NotFound`, `PermissionDenied`, ...).
    CertRead {
        /// Filesystem path the read was attempted against.
        path: PathBuf,
        /// Underlying `std::io::Error`.
        source: std::io::Error,
    },
    /// Message file I/O failure.
    MessageRead {
        /// Filesystem path the read was attempted against.
        path: PathBuf,
        /// Underlying `std::io::Error`.
        source: std::io::Error,
    },
    /// Signature file I/O failure.
    SignatureRead {
        /// Filesystem path the read was attempted against.
        path: PathBuf,
        /// Underlying `std::io::Error`.
        source: std::io::Error,
    },
    /// Couldn't decode the cert as PEM or DER.
    CertDecode {
        /// Filesystem path the decode was attempted against.
        path: PathBuf,
        /// Human-readable decoder / parser error. Tier 0
        /// `String`; presentational.
        detail: String,
    },
    /// Parsed cert exists but doesn't carry an RSA public key the
    /// lib-core parser recognises.
    CertNotRsa(PathBuf),
}

impl fmt::Display for VerifyErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CertRead { path, source } => write!(f, "read cert {}: {source}", path.display()),
            Self::MessageRead { path, source } => {
                write!(f, "read message {}: {source}", path.display())
            }
            Self::SignatureRead { path, source } => {
                write!(f, "read signature {}: {source}", path.display())
            }
            Self::CertDecode { path, detail } => {
                write!(f, "decode cert {}: {detail}", path.display())
            }
            Self::CertNotRsa(path) => write!(
                f,
                "cert {} is not RSA; verify is RSA-PKCS1v15-SHA256 only",
                path.display()
            ),
        }
    }
}

impl core::error::Error for VerifyErrorKind {}

/// Run an offline signature verify.
///
/// # Errors
/// Cert / message / signature read or parse failures. A
/// `signature != message-hash` outcome is *not* an error; it lands
/// on the report as `ok = false` with the lib-core
/// [`RsaVerifyError`] preserved in `failure_reason` so the CLI
/// can choose its own exit code.
#[allow(
    dead_code,
    reason = "exercised by the verify tests today; the GUI Verify tab becomes the production caller"
)]
pub fn verify_offline(options: &VerifyOptions) -> Result<VerifyReport, VerifyErrorKind> {
    let cert_bytes = std::fs::read(&options.cert).map_err(|source| VerifyErrorKind::CertRead {
        path: options.cert.clone(),
        source,
    })?;
    let cert_der =
        decode_cert_pem_or_der(&cert_bytes).ok_or_else(|| VerifyErrorKind::CertDecode {
            path: options.cert.clone(),
            detail: "not PEM or DER cert bytes".to_owned(),
        })?;
    let cert_owned = OwnedCert::from_der(&cert_der).map_err(|e| VerifyErrorKind::CertDecode {
        path: options.cert.clone(),
        detail: format!("parse: {e}"),
    })?;
    let cert = cert_owned.view();
    let cert_subject_cn = cert.subject.common_name();
    let Some(pubkey) = extract_rsa_public_key(&cert.spki.to_der()) else {
        return Err(VerifyErrorKind::CertNotRsa(options.cert.clone()));
    };

    let message =
        std::fs::read(&options.message).map_err(|source| VerifyErrorKind::MessageRead {
            path: options.message.clone(),
            source,
        })?;
    // `Vec<u8>::len()` is bounded by addressable memory; on 64-bit
    // targets `usize` is `u64`, on 32-bit it fits.
    let message_len: u64 = u64::try_from(message.len()).unwrap_or(u64::MAX);

    let sig_bytes =
        std::fs::read(&options.signature).map_err(|source| VerifyErrorKind::SignatureRead {
            path: options.signature.clone(),
            source,
        })?;
    let signature_len = sig_bytes.len();
    let signature: Signature<RsaPkcs1Sha256> = Signature::new(sig_bytes);

    let (ok, failure_reason) = match pubkey.verify_pkcs1v15_sha256(&message, &signature) {
        Ok(()) => (true, None),
        Err(e) => (false, Some(e)),
    };

    Ok(VerifyReport {
        cert_path: options.cert.clone(),
        cert_subject_cn,
        message_path: options.message.clone(),
        message_len,
        signature_path: options.signature.clone(),
        signature_len,
        ok,
        failure_reason,
    })
}

impl fmt::Display for VerifyReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "cert: {}", self.cert_path.display())?;
        if let Some(cn) = &self.cert_subject_cn {
            writeln!(f, "cert subject CN: {cn}")?;
        }
        writeln!(
            f,
            "message: {} ({} bytes)",
            self.message_path.display(),
            self.message_len
        )?;
        writeln!(
            f,
            "signature: {} ({} bytes)",
            self.signature_path.display(),
            self.signature_len
        )?;
        if self.ok {
            writeln!(f, "verify: ok")?;
        } else {
            writeln!(
                f,
                "verify: FAILED ({})",
                self.failure_reason
                    .as_ref()
                    .map_or_else(|| "no detail".to_owned(), ToString::to_string)
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
