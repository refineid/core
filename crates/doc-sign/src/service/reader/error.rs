// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Error type and card/transport error conversions for reader signing.

use core::fmt;

use crate::pin::PinEntryError;
use crate::service::{SignErrorKind, SignSlot};
use refineid_apdu::status_word::StatusWord;
use refineid_auth::{AuthError, RetryFloorRefusal, VerifyOutcome};
use refineid_cms::x509::EcCurve;
use refineid_pace::PaceError;
use refineid_pcsc::{PcscError, ReaderPickError};
use refineid_pkcs15::Pkcs15Error;
use refineid_sign::{QualifiedUnlockError, SignError};

/// Why the card in this computer's reader did not sign.
///
/// The reader, the card session, the PIN and the sign chain have their
/// own variants. What fails in the service's shared part -- the
/// request, the document, the timestamps, the files -- arrives as
/// [`Self::Document`], the same [`SignErrorKind`] the phone path
/// reports. Card-side outcomes that don't preclude further action
/// (wrong PIN with retries left, etc.) are folded into
/// [`Self::PinRejected`].
#[derive(Debug)]
pub enum ReaderSignError {
    /// Reader-selection failure (none / multiple / bad filter).
    ReaderPick(ReaderPickError),
    /// PC/SC connect / transmit error.
    Pcsc(PcscError),
    /// The live card is not the card the operator was shown; refused
    /// before PIN verification.
    DisplayedCard(String),
    /// VERIFY of the slot's PIN returned a non-Ok outcome.
    PinRejected {
        /// Which key's PIN the VERIFY targeted.
        slot: SignSlot,
        /// Card-side outcome (`WrongPin{retries}`, `Locked`,
        /// `AuthenticationFailed`, ...).
        outcome: VerifyOutcome,
    },
    /// The card's retry counter for the slot's PIN is at or below the
    /// shared retry floor, blocked, or unreadable, so no VERIFY was
    /// sent. The counter is unaffected.
    RetryFloor(RetryFloorRefusal),
    /// The card enforces changing its initial PIN 2 before qualified
    /// signing is allowed (EstEID 2025, `GED24035_015` sections 3.1,
    /// 7.8.1 and 8.3.4: `DF 2F == 00`). No VERIFY PIN 2 was sent.
    Pin2ChangeRequired,
    /// The PIN entry produced no PIN; nothing was sent to the card.
    PinEntry(PinEntryError),
    /// Card returned an unexpected status word at one of the
    /// sign-chain stages.
    SignSw {
        /// Pipeline stage label (e.g. "MSE:SET DST",
        /// "PSO:HASH", "PSO:Compute Digital Signature").
        stage: &'static str,
        /// Card-returned status word per ISO 7816-4 §5.1.3, as the
        /// raw wire value for the diagnostic.
        sw: u16,
    },
    /// Card returned a signature with the wrong length (e.g. an
    /// ECDSA card on this RSA-pinned path).
    UnexpectedSignatureLength(usize),
    /// The on-card cert is missing or unparseable.
    CertUnavailable {
        /// Which key's certificate was read.
        slot: SignSlot,
        /// Human-readable detail from the cert reader / parser.
        detail: String,
    },
    /// Cert was readable but its public key type is not supported
    /// (not RSA, not ECDSA P-384, or uses explicit EC params).
    UnsupportedKeyType(SignSlot),
    /// Cert carries an EC key on a curve other than secp384r1.
    /// The Newer-scheme sign chain handles only secp384r1 + SHA-384
    /// (S4-1 v4.2 §4.2); the other supported curve OIDs land here
    /// rather than at the wire layer where the card would reject
    /// the algRef byte.
    UnsupportedCurve {
        /// Which key's certificate carried the curve.
        slot: SignSlot,
        /// Curve the cert was issued on.
        curve: EcCurve,
    },
    /// Cert + signature parsed but the local verify failed -- the card
    /// Card returned a signature that doesn't match the on-card public key
    /// over our input.
    LocalVerifyFailed(String),
    /// Signing input was rejected before transmitting any card command (for
    /// example a degenerate sentinel digest).
    InvalidSigningInput(&'static str),
    /// Lower-level transport / APDU failure not covered by the
    /// per-stage variants.
    Transport(String),
    /// The card sealed PKCS#15 behind PACE (contactless
    /// interface) and no CAN was provided to open it.
    NeedCan,
    /// PACE failed with the wrong-CAN signature: card-reported
    /// authentication failure or a mutual-auth tag mismatch.
    BadCan,
    /// PACE establishment failed for a non-CAN reason.
    Pace(String),
    /// The document's own failure, as the shared part of the service
    /// reports it: the request, the format, the certificate pairing,
    /// a timestamp authority, the long-term material, the input or
    /// the output file.
    Document(SignErrorKind),
}

impl fmt::Display for ReaderSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReaderPick(e) => write!(f, "{e}"),
            Self::Pcsc(e) => write!(f, "PC/SC: {e}"),
            Self::DisplayedCard(detail) => write!(f, "displayed card: {detail}"),
            Self::RetryFloor(refusal) => write!(f, "{refusal}"),
            Self::Pin2ChangeRequired => f.write_str("Change PIN 2 so you can sign documents."),
            Self::PinEntry(error) => write!(f, "{error}"),
            Self::PinRejected {
                slot,
                outcome: VerifyOutcome::WrongPin { retries_left },
            } => {
                write!(
                    f,
                    "{} rejected (wrong PIN, {retries_left} retries left)",
                    slot.pin_label()
                )
            }
            Self::PinRejected {
                slot,
                outcome: VerifyOutcome::Locked,
            } => {
                write!(
                    f,
                    "{} is blocked -- card needs a PUK unblock",
                    slot.pin_label()
                )
            }
            Self::PinRejected {
                slot,
                outcome: VerifyOutcome::Other(sw),
            } => {
                let sw_val = sw.as_u16();
                write!(
                    f,
                    "{} verify: unexpected SW={sw_val:#06X}",
                    slot.pin_label()
                )
            }
            Self::PinRejected {
                outcome: VerifyOutcome::Ok,
                ..
            } => write!(f, "internal: PinRejected(Ok) is not an error state"),
            Self::SignSw { stage, sw } => {
                write!(f, "sign chain failed at {stage}: SW={sw:#06X}")
            }
            Self::UnexpectedSignatureLength(n) => {
                write!(
                    f,
                    "card returned {n}-byte signature; expected 384 (RSA-3072)"
                )
            }
            Self::CertUnavailable { slot, detail } => {
                write!(
                    f,
                    "{} cert unavailable for local verify: {detail}",
                    slot.key_label()
                )
            }
            Self::UnsupportedKeyType(slot) => {
                write!(
                    f,
                    "{} cert has an unsupported key type (not RSA, not ECDSA P-384, or explicit EC params)",
                    slot.key_label()
                )
            }
            Self::UnsupportedCurve { slot, curve } => {
                write!(
                    f,
                    "{} cert is EC on {} ({}-bit); refineid currently only signs ECDSA on secp384r1",
                    slot.key_label(),
                    curve.label(),
                    curve.bits()
                )
            }
            Self::LocalVerifyFailed(s) => write!(f, "local verify failed: {s}"),
            Self::InvalidSigningInput(detail) => write!(f, "invalid signing input: {detail}"),
            Self::Transport(s) => write!(f, "transport: {s}"),
            Self::NeedCan => write!(
                f,
                "contactless card: the PKCS#15 application is sealed behind \
                 PACE; enter the CAN printed on the front of a personal card"
            ),
            Self::BadCan => write!(f, "PACE failed: the CAN did not match the card"),
            Self::Pace(s) => write!(f, "PACE: {s}"),
            Self::Document(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for ReaderSignError {}

impl From<PcscError> for ReaderSignError {
    fn from(e: PcscError) -> Self {
        Self::Pcsc(e)
    }
}

impl From<ReaderPickError> for ReaderSignError {
    fn from(e: ReaderPickError) -> Self {
        Self::ReaderPick(e)
    }
}

impl From<SignErrorKind> for ReaderSignError {
    fn from(e: SignErrorKind) -> Self {
        Self::Document(e)
    }
}

/// Hoist [`QualifiedUnlockError`] onto [`ReaderSignError`]: a refused
/// PIN 2 is [`ReaderSignError::PinRejected`], a refused walk from the MF
/// to DF.ESIGN is a sign-chain status, and the rest is transport.
pub(super) fn unlock_err_to_kind<TE: fmt::Display>(
    slot: SignSlot,
    e: QualifiedUnlockError<TE>,
) -> ReaderSignError {
    match e {
        QualifiedUnlockError::Pin2ChangeRequired
        | QualifiedUnlockError::Verify(AuthError::Pin2ChangeRequired) => {
            ReaderSignError::Pin2ChangeRequired
        }
        QualifiedUnlockError::PinRefused(outcome) => ReaderSignError::PinRejected { slot, outcome },
        QualifiedUnlockError::Directory(Pkcs15Error::Status(sw)) => ReaderSignError::SignSw {
            stage: "SELECT MF and DF.ESIGN",
            sw: sw.as_u16(),
        },
        directory @ QualifiedUnlockError::Directory(_) => {
            ReaderSignError::Transport(format!("{directory}"))
        }
        QualifiedUnlockError::Verify(AuthError::RetryFloor(refusal)) => {
            ReaderSignError::RetryFloor(refusal)
        }
        QualifiedUnlockError::Verify(verify) => ReaderSignError::Transport(format!("{verify}")),
    }
}

/// Hoist [`PaceError`] onto [`ReaderSignError`], with the
/// same wrong-CAN classification `emrtd::read_personal_data`
/// applies: a card-reported authentication failure or a
/// mutual-auth tag mismatch both mean the CAN-derived key
/// disagreed with the card.
pub(super) fn pace_err_to_kind<TE: fmt::Display>(e: &PaceError<TE>) -> ReaderSignError {
    match e {
        PaceError::Status(_, sw) if *sw == StatusWord::AuthenticationFailed => {
            ReaderSignError::BadCan
        }
        PaceError::AuthMismatch => ReaderSignError::BadCan,
        _ => ReaderSignError::Pace(format!("{e}")),
    }
}

/// Hoist [`SignError`] variants onto [`ReaderSignError`].
pub(super) fn sign_err_to_kind<TE: fmt::Display>(e: SignError<TE>) -> ReaderSignError {
    match e {
        SignError::Transport(t) => ReaderSignError::Transport(format!("{t}")),
        SignError::Outcome(outcome) => ReaderSignError::Transport(format!("{outcome}")),
        SignError::Status(stage, sw) => ReaderSignError::SignSw {
            stage,
            sw: sw.as_u16(),
        },
        SignError::Command(err) => ReaderSignError::Transport(format!("{err}")),
        SignError::UnsupportedKey { scheme, key } => {
            ReaderSignError::Transport(format!("key {key:?} is not supported under {scheme:?}"))
        }
        SignError::UnexpectedSignatureLength { got, .. } => {
            ReaderSignError::UnexpectedSignatureLength(got)
        }
        SignError::MalformedSignature => {
            ReaderSignError::Transport("card returned a degenerate zero signature".to_owned())
        }
        SignError::DegenerateDigest => {
            ReaderSignError::InvalidSigningInput("digest equals a degenerate sentinel value")
        }
    }
}
