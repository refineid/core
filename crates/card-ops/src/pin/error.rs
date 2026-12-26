// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Error type and `refineid-auth` mapping for card inspection and PIN
//! maintenance workflows.

use core::fmt;

use refineid_atr::fineid::CardClassificationError;
use refineid_auth::{
    ActivationScheme, AuthError, CredentialInputError, PinLengthRefusal, PinStatus,
    RetryFloorRefusal,
};
use refineid_pcsc::{PcscError, ReaderPickError};

use super::types::{PIN2_CHANGE_NOTICE, PinManageSlot};

/// Error returned by card inspection and PIN-management entrypoints.
#[derive(Debug)]
pub enum CardPinError {
    /// Reader enumeration / filter resolution failed.
    ReaderPick(ReaderPickError),
    /// PC/SC transport / transmit error.
    Pcsc(PcscError),
    /// Local credential-shape rejection before any APDU went out.
    PinInput(CredentialInputError),
    /// Card PIN-length policy rejection before any APDU went out.
    PinLength(PinLengthRefusal),
    /// Could not SELECT the PKCS#15 or qualified-signature application.
    Pkcs15Select(String),
    /// Lower-level transport / APDU / certificate-parse failure.
    Transport(String),
    /// PACE refused the access number (CAN); the card was power-reset so the
    /// next attempt starts clean.
    AccessNumberRejected(String),
    /// Factory activation is not supported for this card (e.g. Estonian eID).
    ActivationUnsupported,
    /// The entered activation code length does not match the card's
    /// [`ActivationScheme`].
    ActivationLengthMismatch {
        /// The card's activation scheme.
        scheme: ActivationScheme,
        /// Exact digit count accepted by `scheme`.
        expected: usize,
    },
    /// The card published no PKCS#15 serial to bind the session to.
    CardSerialUnavailable {
        /// Human-readable detail naming where the serial was missing.
        description: String,
    },
    /// The transaction failed to reset after the card confirmed changes.
    ActivationCleanup {
        /// Only confirmed slots. Treat all other requested writes as uncertain.
        confirmed: super::ActivationTarget,
        /// Transaction cleanup failure.
        cause: Box<CardPinError>,
    },
    /// PIN 1 was set, but completion of PIN 2 is unconfirmed.
    PartialActivation {
        /// Failure after the first successful activation.
        cause: Box<CardPinError>,
    },
    /// The bound card session was invalidated between session open and the
    /// operation (card swap, removal, or reader change).
    CardSessionRevoked {
        /// Human-readable detail from [`super::re_verify_session`] or
        /// [`super::ensure_serial`].
        reason: String,
    },
    /// The card's contact-interface ATR did not match a supported citizen
    /// FINEID card model.
    CardModelNotSupported(CardClassificationError),
    /// `change_pin`: the PIN's counter-safe probes show a PIN awaiting factory
    /// activation, or the status probe returned no status word.
    CardLooksUnactivated {
        /// Which PIN slot the probe targeted.
        slot: PinManageSlot,
        /// Raw status probe outcome, or `None` if no status word arrived.
        probe: Option<PinStatus>,
    },
    /// The retry floor refused a command that would spend an attempt: one try
    /// left or an unreadable counter. Nothing was sent.
    RetryFloor(RetryFloorRefusal),
    /// `EstEID` 2025 initial Signature PIN 2 has not been changed yet.
    Pin2ChangeRequired,
    /// `activate`: the new PINs supplied do not match the requested or
    /// awaiting slots. Nothing was sent.
    ActivationEntriesMismatch {
        /// Whether PIN 1 awaits activation.
        pin1_awaits: bool,
        /// Whether PIN 2 awaits activation.
        pin2_awaits: bool,
    },
}

impl fmt::Display for CardPinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ActivationCleanup { confirmed, cause } => write!(
                f,
                "activation confirmed for {confirmed:?} only, reset failed: {cause}"
            ),
            Self::PartialActivation { cause } => write!(f, "PIN 1 set, PIN 2 unconfirmed: {cause}"),
            Self::ReaderPick(e) => write!(f, "{e}"),
            Self::Pcsc(e) => write!(f, "PC/SC: {e}"),
            Self::PinInput(r) => write!(f, "PIN / PUK rejected locally: {r}"),
            Self::PinLength(r) => write!(f, "PIN / PUK rejected locally: {r}"),
            Self::Pkcs15Select(s) => write!(f, "SELECT PKCS#15 app: {s}"),
            Self::Transport(s) => write!(f, "transport: {s}"),
            Self::AccessNumberRejected(s) => write!(f, "access number rejected: {s}"),
            Self::ActivationUnsupported => {
                f.write_str("factory activation is not supported on this card")
            }
            Self::ActivationLengthMismatch {
                scheme: _,
                expected,
            } => write!(
                f,
                "activation PIN length wrong for this card: the card \
                 expects {expected} digits. Sending it anyway would \
                 burn a card-side try; refusing"
            ),
            Self::CardSerialUnavailable { description } => {
                write!(f, "card serial unavailable -- {description}")
            }
            Self::CardSessionRevoked { reason } => write!(
                f,
                "card session revoked before the operation: \
                 {reason}. The session does not survive card removal, reader unplug, \
                 reader rename, or card swap. Re-run the command after restoring \
                 the original reader + card."
            ),
            Self::CardModelNotSupported(e) => write!(f, "{e}"),
            Self::CardLooksUnactivated { slot, probe } => {
                let probe_desc = probe
                    .as_ref()
                    .map_or_else(|| "no probe result".to_owned(), |s| format!("{s:?}"));
                write!(
                    f,
                    "{} looks unactivated (pin_status probe: {probe_desc}); refusing to send \
                     a modify APDU that could land on an unset slot. Activate the card \
                     first to set Basic PIN 1 and Signature PIN 2.",
                    slot.label()
                )
            }
            Self::RetryFloor(refusal) => write!(f, "{refusal}"),
            Self::Pin2ChangeRequired => f.write_str(PIN2_CHANGE_NOTICE),
            Self::ActivationEntriesMismatch {
                pin1_awaits,
                pin2_awaits,
            } => {
                let awaiting = match (pin1_awaits, pin2_awaits) {
                    (true, true) => "Basic PIN 1 and Signature PIN 2",
                    (true, false) => "Basic PIN 1",
                    (false, true) => "Signature PIN 2",
                    (false, false) => "no PIN",
                };
                write!(
                    f,
                    "{awaiting} awaits activation on this card; enter a new value for exactly \
                     the PINs that await it. Nothing was sent to the card."
                )
            }
        }
    }
}

impl core::error::Error for CardPinError {}

impl From<PcscError> for CardPinError {
    fn from(e: PcscError) -> Self {
        Self::Pcsc(e)
    }
}

impl From<ReaderPickError> for CardPinError {
    fn from(e: ReaderPickError) -> Self {
        Self::ReaderPick(e)
    }
}

/// Maps a `refineid-auth` [`AuthError`] into [`CardPinError`].
pub(crate) fn auth_to_card_pin(e: AuthError<impl fmt::Display>) -> CardPinError {
    match e {
        AuthError::Transport(t) => CardPinError::Transport(format!("{t}")),
        AuthError::Outcome(o) => CardPinError::Transport(format!("{o}")),
        AuthError::Command(c) => CardPinError::Transport(format!("{c}")),
        AuthError::RetryFloor(r) => CardPinError::RetryFloor(r),
        AuthError::Pin2ChangeRequired => CardPinError::Pin2ChangeRequired,
        AuthError::PinLength(r) => CardPinError::PinLength(r),
        AuthError::UnsupportedSlot { scheme, slot } => {
            CardPinError::Transport(format!("{slot:?} is not supported under {scheme:?}"))
        }
        AuthError::ActivationRequired(slot) => CardPinError::CardLooksUnactivated {
            slot: match slot {
                refineid_auth::PinSlot::Pin1 => PinManageSlot::Pin1,
                refineid_auth::PinSlot::Pin2 => PinManageSlot::Pin2,
            },
            probe: None,
        },
        AuthError::ActivationChannelRefused | AuthError::ActivationUnconfirmed => {
            CardPinError::Transport("activation could not be confirmed".into())
        }
        AuthError::PinNotAwaitingActivation(slot) => {
            CardPinError::Transport(format!("{slot:?} is not awaiting activation"))
        }
    }
}

impl<E: fmt::Display> From<AuthError<E>> for CardPinError {
    fn from(error: AuthError<E>) -> Self {
        auth_to_card_pin(error)
    }
}
