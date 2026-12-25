// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Validated EF.AOD password parameters and type-level credential role markers.

use core::fmt;

use refineid_pkcs15::{PasswordLengthRange, PasswordObject};

use crate::credentials::CredentialRole;
use crate::pin_lengths::PinLengthRefusal;

use super::scheme::{
    MAX_PADDED_PIN_BLOCK_LENGTH, PinBlockEncoding, PinPadByte, PinReferenceScheme,
};

/// Why a parsed EF.AOD [`PasswordObject`] could not be turned into
/// [`CardPinParameters`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AodPinParametersError {
    /// `pwdFlags` set `needs-padding`, but EF.AOD omitted `padChar`.
    MissingPadChar,
    /// `pwdFlags` cleared `needs-padding`, yet EF.AOD still supplied
    /// `padChar`; refused rather than guessing whether to pad.
    ConflictingPaddingFlags,
    /// `storedLength` is zero, smaller than the accepted maximum digit
    /// length, or exceeds [`MAX_PADDED_PIN_BLOCK_LENGTH`].
    InvalidStoredLength {
        /// The `storedLength` published by the card.
        stored_length: u8,
    },
    /// The EF.AOD `PasswordObject` carries the wrong credential role
    /// (for example, an `unblockingPassword` PUK object handed to a PIN
    /// parameter builder, or a PIN object handed to a PUK parameter
    /// builder).
    WrongRole {
        /// The role required by the requested [`CardPinParameters`] type.
        expected: CredentialRole,
    },
}

impl fmt::Display for AodPinParametersError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPadChar => {
                f.write_str("EF.AOD password object sets needs-padding without padChar")
            }
            Self::ConflictingPaddingFlags => {
                f.write_str("EF.AOD password object clears needs-padding while publishing padChar")
            }
            Self::InvalidStoredLength { stored_length } => write!(
                f,
                "EF.AOD storedLength {stored_length} is incompatible with accepted length bounds"
            ),
            Self::WrongRole { expected } => write!(
                f,
                "EF.AOD password object role does not match expected {expected:?}"
            ),
        }
    }
}

impl core::error::Error for AodPinParametersError {}

mod parameter_role_sealed {
    pub trait Sealed {}
}

/// Sealed marker trait binding [`CardPinParameters`] to a single
/// credential role at the type level so a PUK parameter object cannot be
/// handed to a PIN verify/change function (or vice versa).
pub trait PinParameterRole: parameter_role_sealed::Sealed + Copy + core::fmt::Debug {
    /// The credential role represented by this marker.
    const ROLE: CredentialRole;

    /// Whether `object` is permitted for this role (`unblockingPassword`
    /// separates PUK from PIN 1 / PIN 2).
    #[must_use]
    fn accepts(object: &PasswordObject) -> bool;
}

/// Type-level role marker for authentication PIN 1 parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pin1Role;
impl parameter_role_sealed::Sealed for Pin1Role {}
impl PinParameterRole for Pin1Role {
    const ROLE: CredentialRole = CredentialRole::Pin1;

    fn accepts(object: &PasswordObject) -> bool {
        !object.flags().unblocking_password()
    }
}

/// Type-level role marker for qualified-signature PIN 2 parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pin2Role;
impl parameter_role_sealed::Sealed for Pin2Role {}
impl PinParameterRole for Pin2Role {
    const ROLE: CredentialRole = CredentialRole::Pin2;

    fn accepts(object: &PasswordObject) -> bool {
        !object.flags().unblocking_password()
    }
}

/// Type-level role marker for unblocking PUK parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PukRole;
impl parameter_role_sealed::Sealed for PukRole {}
impl PinParameterRole for PukRole {
    const ROLE: CredentialRole = CredentialRole::Puk;

    fn accepts(object: &PasswordObject) -> bool {
        object.flags().unblocking_password()
    }
}

/// Validated card-side wire parameters for one PIN or PUK object,
/// derived from the card's parsed EF.AOD [`PasswordObject`] and bound at
/// the type level to its [`PinParameterRole`] (`Pin1Role`, `Pin2Role`, or
/// `PukRole`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardPinParameters<R: PinParameterRole = Pin1Role> {
    scheme: PinReferenceScheme,
    reference: u8,
    lengths: PasswordLengthRange,
    encoding: PinBlockEncoding,
    _role: core::marker::PhantomData<R>,
}

impl<R: PinParameterRole> CardPinParameters<R> {
    /// Validate a parsed EF.AOD [`PasswordObject`] into wire-ready
    /// credential parameters for `scheme` and role `R`.
    ///
    /// Fails closed if `object`'s `unblockingPassword` flag disagrees with
    /// `R`, if `needs-padding` is set without `padChar`, if `needs-padding`
    /// is clear while `padChar` is present, or if a padded `storedLength`
    /// is zero, shorter than `lengths.max()`, or above
    /// [`MAX_PADDED_PIN_BLOCK_LENGTH`].
    ///
    /// # Errors
    ///
    /// [`AodPinParametersError`] on role mismatch or missing, conflicting,
    /// or out-of-bounds padding attributes.
    pub fn from_aod(
        scheme: PinReferenceScheme,
        object: &PasswordObject,
    ) -> Result<Self, AodPinParametersError> {
        // FINEID activation evidence is scoped to the scheme's PIN references.
        // An arbitrary directory reference cannot inherit that evidence.
        let expected_slot = match R::ROLE {
            CredentialRole::Pin1 => Some(super::PinSlot::Pin1),
            CredentialRole::Pin2 => Some(super::PinSlot::Pin2),
            _ => None,
        };
        if !R::accepts(object)
            || (scheme != PinReferenceScheme::Estonian
                && expected_slot.is_some_and(|slot| scheme.reference(slot) != object.reference()))
        {
            return Err(AodPinParametersError::WrongRole { expected: R::ROLE });
        }
        let encoding = if object.flags().needs_padding() {
            let Some(pad) = PinPadByte::from_password_object(object) else {
                return Err(AodPinParametersError::MissingPadChar);
            };
            let stored = usize::from(object.stored_length());
            if stored == 0
                || stored > MAX_PADDED_PIN_BLOCK_LENGTH
                || object.lengths().max() > stored
            {
                return Err(AodPinParametersError::InvalidStoredLength {
                    stored_length: object.stored_length(),
                });
            }
            PinBlockEncoding::Padded {
                stored_length: object.stored_length(),
                pad,
            }
        } else {
            if object.pad_char().is_some() {
                return Err(AodPinParametersError::ConflictingPaddingFlags);
            }
            PinBlockEncoding::Bare
        };
        Ok(Self {
            scheme,
            reference: object.reference(),
            lengths: object.lengths(),
            encoding,
            _role: core::marker::PhantomData,
        })
    }

    /// Retry-scale and protocol scheme associated with this card.
    #[must_use]
    pub const fn scheme(self) -> PinReferenceScheme {
        self.scheme
    }

    /// VERIFY / CHANGE / RESET P2 reference byte from EF.AOD.
    #[must_use]
    pub const fn reference(self) -> u8 {
        self.reference
    }

    /// Accepted digit-length range from EF.AOD.
    #[must_use]
    pub const fn lengths(self) -> PasswordLengthRange {
        self.lengths
    }

    /// Wire block encoding (padded with `storedLength` + `padChar`, or
    /// bare typed digits) from EF.AOD.
    #[must_use]
    pub const fn encoding(self) -> PinBlockEncoding {
        self.encoding
    }

    /// Verify that `digit_count` lies within [`Self::lengths`].
    ///
    /// # Errors
    ///
    /// [`PinLengthRefusal::OutsideAcceptedRange`] when `digit_count`
    /// falls outside the card's published range.
    pub const fn check_length(
        self,
        role: CredentialRole,
        digit_count: usize,
    ) -> Result<(), PinLengthRefusal> {
        if self.lengths.contains(digit_count) {
            Ok(())
        } else {
            Err(PinLengthRefusal::OutsideAcceptedRange {
                role,
                accepted: self.lengths,
            })
        }
    }
}
