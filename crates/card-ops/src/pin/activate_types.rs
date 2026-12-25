// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Input, option, pre-flight, and report types for FINEID factory activation.

use core::fmt;

use refineid_apdu::StatusWord;
use refineid_auth::credentials::{CredentialRole, PIN_MAX_LENGTH, PIN_MIN_LENGTH};
use refineid_auth::{
    ActivationCode, ActivationScheme, CredentialInputError, ManageOutcome, Pin1, Pin2, Puk,
    UnvalidatedSecret,
};
use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing};

use super::error::CardPinError;
use super::types::{PinActivation, PinManageSlot, fmt_line};

/// Syntactically validated activation code entered before the card's
/// [`ActivationScheme`] has been read.
///
/// Enforces ASCII-digit shape (`4..=12` digits) at the input boundary and
/// zeroizes on drop; exact scheme length (7 or 8 digits) is verified through
/// [`ActivationCode::reconstruct`] once the card session decides the scheme.
#[derive(ZeroizeOnDrop)]
pub struct ActivationInput(Zeroizing<Vec<u8>>);

impl ActivationInput {
    /// Validates and takes ownership of `bytes` as an activation code
    /// candidate.
    ///
    /// # Errors
    /// Returns [`CredentialInputError`] unless `bytes` contains
    /// `PIN_MIN_LENGTH..=PIN_MAX_LENGTH` ASCII digits.
    pub fn new(mut bytes: Vec<u8>) -> Result<Self, CredentialInputError> {
        let role = CredentialRole::ActivationCode;
        if bytes.is_empty() {
            bytes.zeroize();
            return Err(CredentialInputError::Empty { role });
        }
        if bytes.len() < PIN_MIN_LENGTH || bytes.len() > PIN_MAX_LENGTH {
            bytes.zeroize();
            return Err(CredentialInputError::WrongLength {
                role,
                expected_min: PIN_MIN_LENGTH,
                expected_max: PIN_MAX_LENGTH,
            });
        }
        if bytes.iter().any(|byte| !byte.is_ascii_digit()) {
            bytes.zeroize();
            return Err(CredentialInputError::NonDigit { role });
        }
        Ok(Self(Zeroizing::new(bytes)))
    }
}

impl fmt::Debug for ActivationInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ActivationInput([redacted])")
    }
}

/// Activation code validated against the card's [`ActivationScheme`] via
/// [`ActivationCode::reconstruct`] and retained only for the duration of a
/// single activation transaction.
pub(super) struct ValidatedActivationCode {
    digits: Zeroizing<Vec<u8>>,
    pub(super) scheme: ActivationScheme,
}

impl ValidatedActivationCode {
    pub(super) fn for_scheme(
        scheme: ActivationScheme,
        input: ActivationInput,
    ) -> Result<Self, CardPinError> {
        let _verified: ActivationCode = ActivationCode::reconstruct(
            UnvalidatedSecret::from_owned_bytes(input.0.to_vec()),
            scheme,
        )
        .map_err(|error| match error {
            CredentialInputError::NonDigit { .. } => CardPinError::PinInput(error),
            CredentialInputError::Empty { .. } | CredentialInputError::WrongLength { .. } => {
                CardPinError::ActivationLengthMismatch {
                    scheme,
                    expected: scheme.activation_entry_digit_count(),
                }
            }
        })?;
        let digits = Zeroizing::new(input.0.to_vec());
        Ok(Self { digits, scheme })
    }

    pub(super) fn as_activation_code(&self) -> Result<ActivationCode, CardPinError> {
        ActivationCode::reconstruct(
            UnvalidatedSecret::from_owned_bytes(self.digits.to_vec()),
            self.scheme,
        )
        .map_err(CardPinError::PinInput)
    }

    pub(super) fn as_pin1(&self) -> Result<Pin1, CardPinError> {
        Pin1::reconstruct(UnvalidatedSecret::from_owned_bytes(self.digits.to_vec()))
            .map_err(CardPinError::PinInput)
    }

    pub(super) fn as_pin2(&self) -> Result<Pin2, CardPinError> {
        Pin2::reconstruct(UnvalidatedSecret::from_owned_bytes(self.digits.to_vec()))
            .map_err(CardPinError::PinInput)
    }

    pub(super) fn as_puk(&self) -> Result<Puk, CardPinError> {
        Puk::reconstruct(UnvalidatedSecret::from_owned_bytes(self.digits.to_vec()))
            .map_err(CardPinError::PinInput)
    }
}

/// Which PIN slots an activation run targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationTarget {
    /// Both Basic PIN 1 and Signature PIN 2.
    Both,
    /// Only one PIN slot; the other keeps its existing state.
    One(PinManageSlot),
}

/// How [`super::activate`] reconciles the entered new PINs against the card's
/// per-PIN awaiting flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationMode {
    /// Require the supplied new PINs to match the exact set of PINs that await
    /// activation (unless `allow_reactivate` is set). Suitable for card-manager
    /// UI forms that display both awaiting slots together.
    AllAwaiting,
    /// Activate only the supplied slot(s), checking preflight on the targeted
    /// slot(s) alone (unless `allow_reactivate` is set). Suitable for CLI
    /// commands such as `pin activate 1` or `pin activate 2`.
    SelectedSlots,
}

/// Inputs for [`super::activate`].
#[derive(Debug)]
pub struct ActivateOptions {
    /// The activation PIN from the DVV activation letter.
    pub activation_code: ActivationInput,
    /// New Basic PIN 1 value, if PIN 1 is being activated.
    pub new_pin1: Option<Pin1>,
    /// New Signature PIN 2 value, if PIN 2 is being activated.
    pub new_pin2: Option<Pin2>,
    /// Override the pre-flight refusal when targeted PINs already look
    /// activated.
    pub allow_reactivate: bool,
    /// Slot-matching policy against the card's awaiting flags.
    pub mode: ActivationMode,
}

/// What the per-PIN pre-flight saw before any modification was attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivatePreflightOutcome {
    /// At least one PIN (or every targeted PIN in [`ActivationMode::SelectedSlots`])
    /// awaits factory activation; activation proceeded.
    AwaitsActivation {
        /// PIN 1 verdict.
        pin1: PinActivation,
        /// PIN 2 verdict.
        pin2: PinActivation,
    },
    /// No targeted PIN awaits factory activation (or a targeted PIN in
    /// [`ActivationMode::SelectedSlots`] already looks activated). Refused
    /// unless `allow_reactivate` is set.
    NothingAwaits {
        /// PIN 1 verdict.
        pin1: PinActivation,
        /// PIN 2 verdict.
        pin2: PinActivation,
    },
}

impl ActivatePreflightOutcome {
    /// `true` when the pre-flight reports that activation is not needed.
    #[must_use]
    pub const fn looks_activated(&self) -> bool {
        matches!(self, Self::NothingAwaits { .. })
    }
}

/// Outcome report of [`super::activate`] or a refused
/// [`super::probe_activation_gate`].
#[derive(Debug, Clone)]
pub struct ActivateReport {
    /// PC/SC reader name the activation APDUs landed against.
    pub reader: String,
    /// Which PIN slot(s) the run set out to activate.
    pub target: ActivationTarget,
    /// For [`ActivationTarget::One`]: `true` when the other PIN's probes
    /// showed it still awaiting activation before the run.
    pub other_looks_unactivated: bool,
    /// The per-PIN pre-flight verdict.
    pub preflight: ActivatePreflightOutcome,
    /// Card outcome for the PIN 1 activation command, or `None` if skipped.
    pub pin1_outcome: Option<ManageOutcome>,
    /// Card outcome for the PIN 2 activation command, or `None` if skipped.
    pub pin2_outcome: Option<ManageOutcome>,
}

impl ActivateReport {
    /// `true` when every slot in [`Self::target`] returned
    /// [`ManageOutcome::Ok`].
    #[must_use]
    pub const fn all_set(&self) -> bool {
        match self.target {
            ActivationTarget::Both => matches!(
                (self.pin1_outcome, self.pin2_outcome),
                (Some(ManageOutcome::Ok), Some(ManageOutcome::Ok))
            ),
            ActivationTarget::One(PinManageSlot::Pin1) => {
                matches!(self.pin1_outcome, Some(ManageOutcome::Ok))
            }
            ActivationTarget::One(PinManageSlot::Pin2) => {
                matches!(self.pin2_outcome, Some(ManageOutcome::Ok))
            }
        }
    }
}

impl fmt::Display for ActivateReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_line(f, &format!("reader: {}", self.reader))?;
        match &self.preflight {
            ActivatePreflightOutcome::AwaitsActivation { pin1, pin2 } => {
                fmt_line(
                    f,
                    &format!(
                        "preflight: card awaits activation (Basic PIN 1: {pin1:?}, Signature PIN 2: {pin2:?}); proceeding"
                    ),
                )?;
            }
            ActivatePreflightOutcome::NothingAwaits { pin1, pin2 } => {
                fmt_line(
                    f,
                    &format!(
                        "preflight: no targeted PIN awaits activation \
                         (Basic PIN 1: {pin1:?}, Signature PIN 2: {pin2:?})"
                    ),
                )?;
                if self.pin1_outcome.is_none() && self.pin2_outcome.is_none() {
                    fmt_line(
                        f,
                        "  refused without --allow-reactivate; nothing was sent to the card",
                    )?;
                    return Ok(());
                }
            }
        }
        match self.pin1_outcome {
            Some(o) => fmt_line(
                f,
                &format!(
                    "{} setup: {}",
                    PinManageSlot::Pin1.label(),
                    fmt_activation_outcome(o, PinManageSlot::Pin1.label())
                ),
            )?,
            None => fmt_line(
                f,
                &format!("{} setup: not attempted", PinManageSlot::Pin1.label()),
            )?,
        }
        match (self.pin1_outcome, self.pin2_outcome) {
            (_, Some(o)) => fmt_line(
                f,
                &format!(
                    "{} setup: {}",
                    PinManageSlot::Pin2.label(),
                    fmt_activation_outcome(o, PinManageSlot::Pin2.label())
                ),
            )?,
            (Some(o), None) if !activation_continues_after_pin1(o) => fmt_line(
                f,
                &format!(
                    "{} setup: not attempted ({} setup failed; re-run after fixing \
                     the activation PIN -- each invocation consumes one card-side try)",
                    PinManageSlot::Pin2.label(),
                    PinManageSlot::Pin1.label()
                ),
            )?,
            _ => fmt_line(
                f,
                &format!("{} setup: not attempted", PinManageSlot::Pin2.label()),
            )?,
        }
        Ok(())
    }
}

fn fmt_activation_outcome(o: ManageOutcome, label: &str) -> String {
    match o {
        ManageOutcome::Ok => format!("ok ({label} set; retry counter reset to max)"),
        ManageOutcome::WrongCredential { retries_left } => {
            format!("WRONG activation PIN ({retries_left} card-side tries left; lockout pending)")
        }
        ManageOutcome::Locked => {
            "ACTIVATION PIN LOCKED -- order a PUK from DVV to recover (paid)".to_owned()
        }
        ManageOutcome::Other(StatusWord::WrongLength) => {
            "card rejected APDU length (SW=6700) -- host bug".to_owned()
        }
        ManageOutcome::Other(sw) => format!("card returned unexpected SW={:#06X}", sw.as_u16()),
    }
}

pub(super) const fn activation_continues_after_pin1(outcome: ManageOutcome) -> bool {
    matches!(outcome, ManageOutcome::Ok)
}
