// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Signing output destinations, device identity, and human-readable reports.

use core::fmt;
use std::path::PathBuf;

use crate::digest::Sha256;
use crate::identity::CommonName;
use crate::signed_name::{BestSignatureTime, PendingSignedName};

use super::error::SignErrorKind;
use super::level::BelowRequestedLevel;
use super::request::SignSlot;

/// Where a signing writes its result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignOutput {
    /// This path, created or replaced.
    At(PathBuf),
    /// The default signed-document name, carrying the signature's
    /// best-signature-time once the signature exists. Created new: it
    /// never replaces an existing file.
    SignedName(PendingSignedName),
}

impl SignOutput {
    /// The path, given the signature's best-signature-time.
    #[must_use]
    pub fn path(&self, best: Option<BestSignatureTime>) -> PathBuf {
        match self {
            Self::At(path) => path.clone(),
            Self::SignedName(pending) => pending.path(best),
        }
    }

    /// Write `bytes` to [`Self::path`], marked by `below` when a
    /// development build saves a document below the requested level
    /// ([`BelowRequestedLevel::mark`]), and return that path.
    pub(crate) fn write(
        &self,
        best: Option<BestSignatureTime>,
        below: Option<&BelowRequestedLevel>,
        bytes: &[u8],
    ) -> Result<PathBuf, SignErrorKind> {
        use std::io::Write as _;
        let path = self.path(best);
        let path = match below {
            Some(below) => below.mark(&path),
            None => path,
        };
        let written = match self {
            Self::At(_) => std::fs::write(&path, bytes),
            Self::SignedName(_) => std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .and_then(|mut file| file.write_all(bytes)),
        };
        match written {
            Ok(()) => Ok(path),
            Err(source) => Err(SignErrorKind::SignatureWrite { path, source }),
        }
    }
}

/// Where the private-key operation ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningDevice {
    /// A card in this computer's reader, named as PC/SC names the
    /// reader.
    Reader(String),
    /// The card held by the paired phone, reached over RAPP.
    PairedPhone,
}

impl fmt::Display for SigningDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reader(name) => write!(f, "reader: {name}"),
            Self::PairedPhone => f.write_str("signed on: the paired phone"),
        }
    }
}

/// One document's or one bare signature's worth of sign output.
#[derive(Debug, Clone)]
pub struct SignReport {
    /// Where the private-key operation ran.
    pub device: SigningDevice,
    /// Which key signed.
    pub slot: SignSlot,
    /// Length of the input file in bytes.
    pub input_len: u64,
    /// SHA-256 of the input.
    pub input_sha256: Sha256,
    /// Where the signature was written.
    pub signature_path: PathBuf,
    /// Where the cert DER was written, when `save_cert` was set.
    pub cert_path: Option<PathBuf>,
    /// Signature length in bytes (384 for RSA-3072, 96 for P-384).
    pub signature_len: usize,
    /// How many timestamp tokens were actually obtained.
    ///
    /// This includes the outer archive timestamp for an LTA document,
    /// in addition to the signature timestamps. It is a token count,
    /// not a count of distinct authorities: one authority may issue
    /// both kinds of token.
    pub timestamps: usize,
    /// The earliest `genTime` of the validated signature timestamps,
    /// the signature's best-signature-time (ETSI EN 319 102-1 clause
    /// 5.5); `None` without one, when a default name carries the clock.
    pub best_signature_time: Option<BestSignatureTime>,
    /// Size of the file that was written.
    ///
    /// Equal to `signature_len` for a bare sign, and the size of the
    /// finished document otherwise -- which is the number an operator
    /// looking at `--out` expects to see.
    pub output_len: usize,
    /// Subject CN of the on-card cert, when we could parse it.
    pub cert_subject_cn: Option<CommonName>,
    /// PIN retries reported by the card when VERIFY succeeded
    /// without an explicit retry counter. `None` means the card
    /// returned plain success (SW 9000, no count surfaced).
    pub pin_retries_after: Option<u8>,
    /// Local-verify outcome.
    ///
    /// Whether refineid re-verified the card-produced signature
    /// against the on-card cert's public key before returning.
    /// Distinguishes "verified ok", "verified failed", and
    /// "skipped" (e.g. ECDSA local verify not yet wired) so the
    /// CLI exit-status and the human report don't conflate the
    /// three.
    pub local_verify: LocalVerifyOutcome,
    /// Set only by a development build that saved the document below
    /// the requested level: the level reached and why. The holder is
    /// to be shown it; `None` for a document at the requested level and
    /// for a bare signature.
    pub below_requested_level: Option<BelowRequestedLevel>,
    /// Non-fatal timestamp authority refusals recorded when another
    /// configured authority succeeded.
    pub timestamp_warnings: Vec<String>,
}

impl fmt::Display for SignReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.device)?;
        writeln!(f, "key: {}", self.slot.key_label())?;
        if let Some(cn) = &self.cert_subject_cn {
            writeln!(f, "cert subject CN: {cn}")?;
        }
        writeln!(f, "input length: {} bytes", self.input_len)?;
        writeln!(f, "input sha256: {}", self.input_sha256)?;
        writeln!(
            f,
            "output: {} ({} bytes)",
            self.signature_path.display(),
            self.output_len
        )?;
        // Named separately from the file size, which for a document
        // format is the whole document rather than the signature.
        writeln!(f, "card signature: {} bytes", self.signature_len)?;
        // How many tokens were obtained, including the outer archive
        // timestamp. This is deliberately not called an authority
        // count because one authority may issue both kinds of token.
        if self.timestamps > 0 {
            writeln!(f, "timestamp tokens obtained: {}", self.timestamps)?;
        }
        if let Some(p) = &self.cert_path {
            writeln!(f, "cert DER: {}", p.display())?;
        }
        if let Some(r) = self.pin_retries_after {
            writeln!(f, "{} retries after verify: {r}", self.slot.pin_label())?;
        }
        writeln!(
            f,
            "local verify (against on-card {} cert pubkey): {}",
            self.slot.key_label(),
            self.local_verify,
        )?;
        if let Some(below) = &self.below_requested_level {
            writeln!(f, "{below}")?;
        }
        Ok(())
    }
}

/// Whether refineid re-verified the on-card signature against
/// the cert's public key before reporting success.
#[derive(Debug, Clone)]
pub enum LocalVerifyOutcome {
    /// `verify_pkcs1v15_sha256(pubkey, input, signature)` (RSA
    /// path) or the equivalent ECDSA verify returned `Ok(())`.
    Ok,
    /// Local verify ran and rejected the signature. The carried
    /// string is the diagnostic from the lower-level verifier.
    Failed(String),
    /// Local verify was not performed for this signature. Used
    /// today for the ECDSA-P384 chain (the raw-r||s -> DER
    /// conversion + pub exposure of the verify primitives are
    /// the follow-on commit). Tier 0 `&'static str`; describes
    /// why the skip happened.
    Skipped(&'static str),
}

impl LocalVerifyOutcome {
    /// `true` iff the variant is [`LocalVerifyOutcome::Ok`].
    /// Used by the CLI to map the verify result onto an exit
    /// status without losing the distinction between Failed and
    /// Skipped (both are not-Ok, but only Failed is a sign-flow
    /// failure).
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }

    /// `true` iff the variant is [`LocalVerifyOutcome::Failed`].
    /// Distinguishes the "verify rejected the signature" case
    /// from [`LocalVerifyOutcome::Skipped`] (verify not run).
    #[must_use]
    pub const fn is_failed(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

impl fmt::Display for LocalVerifyOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => write!(f, "ok"),
            Self::Failed(s) => write!(f, "FAILED: {s}"),
            Self::Skipped(reason) => write!(f, "skipped ({reason})"),
        }
    }
}
