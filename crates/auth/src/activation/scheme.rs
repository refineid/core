// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card activation scheme, state records, and validated activation codes
//! (FINEID S4-1 section 4.6).

use core::fmt;

use zeroize::ZeroizeOnDrop;

use crate::credentials::{CredentialInputError, CredentialRole, SecretDigits, UnvalidatedSecret};
use crate::manage::ManageOutcome;
use crate::verify::{PinReferenceScheme, PinStatus};

/// DVV cutover epoch seconds: 13 January 2026 00:00:00 UTC (FINEID S4-1 section 4.6).
pub(super) const DVV_PRESET_PIN_CUTOVER_EPOCH_SECONDS: i64 = 1_768_262_400;

/// Number of digits for the preset activation PIN under FINEID S4-1 section 4.6.2.
const PRESET_ACTIVATION_PIN_DIGIT_COUNT: usize = 7;
/// Number of digits for the activation PIN (PUK) under FINEID S4-1 section 4.6.1.
const ACTIVATION_CODE_PUK_DIGIT_COUNT: usize = 8;

/// How a card is activated (FINEID S4-1 v4.2 section 4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationScheme {
    /// Section 4.6.1: PINs ship blocked, the activation PIN is the
    /// 8-digit PUK, and RESET RETRY COUNTER sets each PIN. Citizen cards
    /// issued before 13 January 2026 and organization cards.
    ActivationCodeIsPuk,
    /// Section 4.6.2: PINs ship set to one 7-digit preset activation
    /// PIN, and CHANGE REFERENCE DATA sets each PIN. Citizen cards issued
    /// from 13 January 2026.
    PresetActivationPin,
}

impl ActivationScheme {
    /// Decide the activation scheme from the card's resolved credential
    /// numbering and its authentication certificate's validity start
    /// (notBefore, epoch seconds).
    ///
    /// The organization numbering (FINEID S4-2 v4.0 section 4.2) means
    /// section 4.6.1 whatever the date. Under the citizen numbering the
    /// validity start decides: from 13 January 2026 section 4.6.2,
    /// before it section 4.6.1. A citizen card whose validity start was
    /// not read gives `None`, and no activation decision follows.
    #[must_use]
    pub const fn from_numbering_and_validity_start(
        numbering: PinReferenceScheme,
        auth_certificate_validity_start: Option<i64>,
    ) -> Option<Self> {
        match numbering {
            PinReferenceScheme::Organizational => Some(Self::ActivationCodeIsPuk),
            PinReferenceScheme::Estonian => None,
            PinReferenceScheme::Citizen => match auth_certificate_validity_start {
                Some(not_before) if not_before >= DVV_PRESET_PIN_CUTOVER_EPOCH_SECONDS => {
                    Some(Self::PresetActivationPin)
                }
                Some(_) => Some(Self::ActivationCodeIsPuk),
                None => None,
            },
        }
    }

    /// The exact digit count the card accepts for the activation entry.
    #[must_use]
    pub const fn activation_entry_digit_count(self) -> usize {
        match self {
            Self::ActivationCodeIsPuk => ACTIVATION_CODE_PUK_DIGIT_COUNT,
            Self::PresetActivationPin => PRESET_ACTIVATION_PIN_DIGIT_COUNT,
        }
    }
}

/// What the PIN container reports about whether a PIN was changed since manufacture
/// (FINEID S1 v4.2 section 3.15.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinChangeRecord {
    /// Changed at least once since manufacture.
    Changed,
    /// Never changed: the factory state under either scheme.
    Unchanged,
    /// Absent or carrying an unrecognised flag value.
    Unreadable,
}

/// Whether one PIN still awaits factory activation (FINEID S4-1 section 4.6).
///
/// The PIN changed flag is the authority under both schemes: activation
/// sets it for each PIN, so `Unchanged` is the factory state and
/// `Changed` means the holder has set the PIN at least once. Under
/// section 4.6.1 the factory PINs are blocked, and the card reports that
/// either as a blocked method or as an exhausted counter; a blocked PIN
/// whose flag says `Changed` was activated and then used up, and belongs
/// to PUK recovery instead.
///
/// When the flag cannot be read, section 4.6.1 falls back to the
/// counter: a blocked or exhausted PIN is served the activation, which
/// is the same RESET RETRY COUNTER under the PUK that recovery sends.
/// Section 4.6.2 then answers `false`, because presenting the
/// activation PIN to a PIN the holder already set spends a retry.
#[must_use]
pub const fn pin_awaits_activation(
    scheme: ActivationScheme,
    record: PinChangeRecord,
    status: PinStatus,
) -> bool {
    match record {
        PinChangeRecord::Unchanged => true,
        PinChangeRecord::Changed => false,
        PinChangeRecord::Unreadable => match scheme {
            ActivationScheme::PresetActivationPin => false,
            ActivationScheme::ActivationCodeIsPuk => match status {
                PinStatus::Locked => true,
                PinStatus::Remaining(retries) => retries.is_exhausted(),
                PinStatus::Verified | PinStatus::NoInfo | PinStatus::Other(_) => false,
            },
        },
    }
}

/// Which PINs still await factory activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardActivationNeeds {
    /// Whether PIN1 still awaits its initial holder value.
    pub pin1: bool,
    /// Whether PIN2 still awaits its initial holder value.
    pub pin2: bool,
}

impl CardActivationNeeds {
    /// Whether the card has any activation work remaining.
    #[must_use]
    pub const fn any(&self) -> bool {
        self.pin1 || self.pin2
    }
}

/// A single locally entered candidate before the issuing scheme is known.
/// The only refinement left is matching the selected card's scheme.
///
/// ```compile_fail
/// fn duplicate(input: refineid_auth::ActivationInput) { let _copy = input.clone(); }
/// ```
#[derive(ZeroizeOnDrop)]
pub struct ActivationInput(SecretDigits);

impl ActivationInput {
    /// Take custody of a platform entry and wipe the ingress buffer.
    ///
    /// # Errors
    /// Reject malformed credentials without disclosing their contents.
    pub fn reconstruct(input: UnvalidatedSecret) -> Result<Self, CredentialInputError> {
        SecretDigits::reconstruct(
            input,
            CredentialRole::ActivationCode,
            crate::credentials::PIN_MIN_LENGTH,
            crate::credentials::PIN_MAX_LENGTH,
        )
        .map(Self)
    }

    /// Bind an entry to the activation scheme without duplicating it.
    ///
    /// # Errors
    /// The entry must match the scheme selected from the card.
    pub fn for_scheme(
        self,
        scheme: ActivationScheme,
    ) -> Result<ActivationCode, CredentialInputError> {
        let count = scheme.activation_entry_digit_count();
        if self.0.digit_count() != count {
            return Err(CredentialInputError::WrongLength {
                role: CredentialRole::ActivationCode,
                expected_min: count,
                expected_max: count,
            });
        }
        Ok(ActivationCode {
            input: self,
            scheme,
        })
    }
}

impl fmt::Debug for ActivationInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ActivationInput([redacted])")
    }
}

/// A validated activation PIN of either scheme.
///
/// Ensures the entered digits strictly match the scheme-specific digit count
/// (7 digits for preset PIN, 8 digits for PUK), carries the scheme it was
/// validated for, and zeroizes on drop.
pub struct ActivationCode {
    input: ActivationInput,
    scheme: ActivationScheme,
}

/// The owned input wipes its digits on every exit.
impl ZeroizeOnDrop for ActivationCode {}

impl ActivationCode {
    /// Reconstruct an activation PIN from unvalidated secret bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialInputError`] if the length does not match the
    /// expected digit count for `scheme` or contains non-digits.
    pub fn reconstruct(
        input: UnvalidatedSecret,
        scheme: ActivationScheme,
    ) -> Result<Self, CredentialInputError> {
        let count = scheme.activation_entry_digit_count();
        SecretDigits::reconstruct(input, CredentialRole::ActivationCode, count, count).map(
            |digits| Self {
                input: ActivationInput(digits),
                scheme,
            },
        )
    }

    /// The scheme whose digit count this code was validated against.
    #[must_use]
    pub const fn scheme(&self) -> ActivationScheme {
        self.scheme
    }

    /// Borrow validated secret digits for credential commands.
    pub(crate) fn digits(&self) -> &[u8] {
        self.input.0.secret_bytes()
    }
}

impl fmt::Debug for ActivationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ActivationCode([redacted])")
    }
}

/// Outcome of one card activation execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivationReport {
    /// The scheme under which activation was executed.
    pub scheme: ActivationScheme,
    /// Outcome of activating PIN1, or `None` if skipped.
    pub pin1: Option<ManageOutcome>,
    /// Outcome of activating PIN2, or `None` if skipped.
    pub pin2: Option<ManageOutcome>,
}

/// Overall credential status and health summary for UI display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialHealthReport {
    /// Counter-safe status for PIN1.
    pub pin1_status: PinStatus,
    /// Counter-safe status for PIN2.
    pub pin2_status: PinStatus,
    /// PUK status (attempts remaining, locked, or no information).
    pub puk_status: PinStatus,
    /// Resolved credential numbering scheme.
    pub pin_reference_scheme: PinReferenceScheme,
    /// Activation scheme decided from the numbering and the
    /// authentication certificate's validity start; `None` for a citizen
    /// card whose validity start was not read.
    pub activation_scheme: Option<ActivationScheme>,
    /// Activation needs under the decided scheme; `None` without one.
    pub activation_needs: Option<CardActivationNeeds>,
    /// Whether the card enforces changing its initial PIN 2 before
    /// qualified document signing is allowed (EstEID 2025, `GED24035_015`
    /// sections 3.1, 7.8.1 and 8.3.4: PIN 2 `DF 2F == 00`).
    pub pin2_requires_change_before_signing: bool,
}
