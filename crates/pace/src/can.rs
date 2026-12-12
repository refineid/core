// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Refined Card Access Number input.
//!
//! A CAN is printed on the card, but it is sensitive access data because it
//! enables PACE access to the chip. Consuming construction checks the value
//! once; downstream code receives only the opaque, zeroizing [`Can`] type.
//!
//! A client may remember a CAN across sessions -- an operating-system
//! keystore under user consent is a legitimate home for this credential
//! class (see the credential-custody policy). Persistence happens upstream
//! of this border: the input surface that collected the digits stores its
//! own copy at collection time, and a keystore read is another input
//! surface whose bytes re-enter through [`UnvalidatedCan`]. A [`Can`]
//! never exports its value; past the border it flows only toward the PACE
//! handshake.

use core::fmt;
use core::marker::PhantomData;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Number of ASCII digits in a FINEID Card Access Number.
///
/// ICAO Doc 9303 Part 5 section 3.2.3 specifies a six-digit numeric CAN.
pub const CAN_DIGITS: usize = 6;

/// Explicitly unvalidated, owned CAN text at an input boundary.
///
/// The wrapper must be created immediately after secure UI or terminal input.
/// It owns and zeroizes the original allocation on every exit path.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UnvalidatedCan {
    text: String,
}

impl UnvalidatedCan {
    /// Take ownership of text read from an input surface.
    #[must_use]
    pub fn from_owned_text(text: String) -> Self {
        Self { text }
    }
}

impl fmt::Debug for UnvalidatedCan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnvalidatedCan([redacted])")
    }
}

/// Card type classification for CAN custody decisions (see
/// `Documentation/security/can-custody.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanCardType {
    /// Personal (citizen) card carrying a printed 6-digit CAN presence proof.
    /// May be stored in device-only, non-synced OS secret storage.
    Personal,
    /// Organizational card whose PACE password is PIN 1 or PIN 2 (FINEID S1
    /// v4.0, organizational cards, section 2.1). PIN-grade secret; must
    /// never be persisted.
    Organisation,
}

impl CanCardType {
    /// Whether this card type permits storing its CAN in OS device-only
    /// protected storage.
    #[must_use]
    pub const fn is_storable(self) -> bool {
        matches!(self, Self::Personal)
    }
}

/// Type-level marker for a CAN whose card type has not yet been proven.
/// Defaults to non-storable custody until classified as [`Personal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownCan;

/// Type-level marker for a CAN proven to belong to a personal (citizen) card.
/// Storage APIs accept only `Can<Personal>` so storing an organizational or
/// unclassified CAN is a compile-time error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Personal;

/// Type-level marker for a CAN/PACE password in an organizational-card context.
/// Never accepted by persistent storage APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Organisation;

/// A validated, opaque FINEID Card Access Number, typed by card custody class
/// (`UnknownCan` by default, [`Personal`], or [`Organisation`]).
///
/// The type is deliberately non-clonable, non-copyable, zeroizing, and has no
/// public raw-value accessor. Storage APIs accept only `Can<Personal>`.
pub struct Can<K = UnknownCan>([u8; CAN_DIGITS], PhantomData<fn() -> K>);

impl<K> Drop for Can<K> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<K> ZeroizeOnDrop for Can<K> {}

impl<K> fmt::Debug for Can<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Can([redacted])")
    }
}

/// Structural reason that candidate CAN input was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanError {
    /// No bytes were supplied.
    Empty,
    /// The candidate did not contain exactly [`CAN_DIGITS`] bytes.
    WrongLength,
    /// The candidate contained a non-ASCII-digit byte.
    NonDigit,
}

impl Can<UnknownCan> {
    /// Consume unvalidated input and reconstruct it as an unclassified
    /// [`Can`] (`Can<UnknownCan>`, non-storable until proven [`Personal`]).
    ///
    /// # Errors
    ///
    /// Returns [`CanError`] for empty, wrong-length, or non-digit input.
    pub fn reconstruct(input: UnvalidatedCan) -> Result<Self, CanError> {
        let bytes = input.text.as_bytes();
        if bytes.is_empty() {
            return Err(CanError::Empty);
        }
        if bytes.len() != CAN_DIGITS {
            return Err(CanError::WrongLength);
        }
        if bytes.iter().any(|byte| !byte.is_ascii_digit()) {
            return Err(CanError::NonDigit);
        }

        let mut reconstructed = [0_u8; CAN_DIGITS];
        reconstructed.copy_from_slice(bytes);
        Ok(Self(reconstructed, PhantomData))
    }

    /// Promote this CAN to [`Can<Personal>`] after proving the card is a
    /// personal (citizen) card; returns `None` for [`CanCardType::Organisation`]
    /// so an organizational-card password can never enter persistent storage.
    #[must_use]
    pub fn classify_for_storage(self, card_type: CanCardType) -> Option<Can<Personal>> {
        match card_type {
            CanCardType::Personal => Some(self.into_marker()),
            CanCardType::Organisation => None,
        }
    }

    /// Mark this CAN as belonging to an organizational card (non-storable).
    #[must_use]
    pub fn classify_as_organisation(self) -> Can<Organisation> {
        self.into_marker()
    }
}

impl<K> Can<K> {
    /// Move the secret bytes into a differently typed `Can<M>` while
    /// zeroizing the source copy on drop.
    fn into_marker<M>(self) -> Can<M> {
        let copy = self.0;
        Can(copy, PhantomData)
    }

    /// Number of validated CAN digits.
    #[must_use]
    pub const fn digit_count(&self) -> usize {
        CAN_DIGITS
    }

    /// Borrow the validated digits for the PACE key-derivation step.
    ///
    /// This is the crate-private path the handshake consumes the CAN
    /// through: the value never leaves this crate as raw bytes, and no
    /// public `as_bytes` accessor exists.
    pub(crate) const fn password_bytes(&self) -> &[u8; CAN_DIGITS] {
        &self.0
    }
}

impl fmt::Display for CanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("CAN cannot be empty"),
            Self::WrongLength => {
                write!(f, "CAN must contain exactly {CAN_DIGITS} digits")
            }
            Self::NonDigit => f.write_str("CAN must contain ASCII digits only"),
        }
    }
}

impl core::error::Error for CanError {}

#[cfg(test)]
mod tests {
    use super::{CAN_DIGITS, Can, CanError, UnvalidatedCan};

    fn input(text: &str) -> UnvalidatedCan {
        UnvalidatedCan::from_owned_text(text.to_owned())
    }

    #[test]
    fn valid_input_is_reconstructed_once() {
        let can = Can::reconstruct(input("123456")).expect("fixture is a valid CAN");
        assert_eq!(can.digit_count(), CAN_DIGITS);
        assert_eq!(can.0, *b"123456");
    }

    #[test]
    fn structural_failures_are_typed() {
        assert!(matches!(Can::reconstruct(input("")), Err(CanError::Empty)));
        assert!(matches!(
            Can::reconstruct(input("12345")),
            Err(CanError::WrongLength)
        ));
        assert!(matches!(
            Can::reconstruct(input("1234567")),
            Err(CanError::WrongLength)
        ));
        assert!(matches!(
            Can::reconstruct(input("12a456")),
            Err(CanError::NonDigit)
        ));
    }

    #[test]
    fn can_error_format_does_not_leak_candidate_length_or_offset() {
        let empty = CanError::Empty;
        assert_eq!(format!("{empty}"), "CAN cannot be empty");
        assert_eq!(format!("{empty:?}"), "Empty");

        let wrong_len = CanError::WrongLength;
        assert_eq!(
            format!("{wrong_len}"),
            format!("CAN must contain exactly {CAN_DIGITS} digits")
        );
        assert_eq!(format!("{wrong_len:?}"), "WrongLength");

        let non_digit = CanError::NonDigit;
        assert_eq!(format!("{non_digit}"), "CAN must contain ASCII digits only");
        assert_eq!(format!("{non_digit:?}"), "NonDigit");
    }

    #[test]
    fn every_six_digit_value_is_structurally_valid() {
        for text in ["000000", "000001", "100000", "012300", "010101"] {
            assert!(
                Can::reconstruct(input(text)).is_ok(),
                "valid six-digit candidate should be accepted"
            );
        }
    }

    #[test]
    fn debug_is_always_redacted() {
        let raw = input("123456");
        assert_eq!(format!("{raw:?}"), "UnvalidatedCan([redacted])");

        let can = Can::reconstruct(input("123456")).expect("fixture is a valid CAN");
        assert_eq!(format!("{can:?}"), "Can([redacted])");
    }

    #[test]
    fn organisation_can_cannot_be_classified_for_storage() {
        use super::{CanCardType, Personal};

        let org = Can::reconstruct(input("123456")).expect("valid");
        assert!(
            org.classify_for_storage(CanCardType::Organisation)
                .is_none()
        );

        let personal = Can::reconstruct(input("123456")).expect("valid");
        let storable: Can<Personal> = personal
            .classify_for_storage(CanCardType::Personal)
            .expect("personal card CAN is storable");
        assert_eq!(storable.digit_count(), CAN_DIGITS);
        assert_eq!(format!("{storable:?}"), "Can([redacted])");
    }
}
