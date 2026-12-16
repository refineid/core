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

/// Crate-private wrapper keeping [`CanSecret`] unnameable outside `refineid-pace`
/// while satisfying visibility bounds inside [`crate::handshake::sealed`].
pub(crate) mod secret {
    use super::CAN_DIGITS;
    use crate::crypto::symmetric::{Aes256Key, KdfParam, kdf_aes256};
    use core::fmt;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    /// Validated, zeroizing, debug-redacted CAN digit storage owned exclusively
    /// by [`super::Can`].
    ///
    /// Private field visibility guarantees a [`CanSecret`] can only be
    /// constructed inside [`super::Can::reconstruct`], and no raw
    /// `&[u8; CAN_DIGITS]` slice ever crosses out of [`crate::can`].
    pub struct CanSecret(pub(super) [u8; CAN_DIGITS]);

    impl Drop for CanSecret {
        fn drop(&mut self) {
            self.0.zeroize();
        }
    }

    impl ZeroizeOnDrop for CanSecret {}

    impl fmt::Debug for CanSecret {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("CanSecret([redacted])")
        }
    }

    impl CanSecret {
        /// Derive the PACE nonce key `K_pi` directly inside the owning module so
        /// the raw CAN digits never leave [`crate::can`].
        pub(crate) fn pace_password_key(&self) -> Aes256Key {
            kdf_aes256(&self.0, KdfParam::Password)
        }
    }
}

pub(crate) use secret::CanSecret;

/// A validated, opaque FINEID Card Access Number, typed by card custody class
/// (`UnknownCan` by default, [`Personal`], or [`Organisation`]).
///
/// The type is deliberately non-clonable, non-copyable, zeroizing, and has no
/// public raw-value accessor. Storage APIs accept only `Can<Personal>`.
pub struct Can<K = UnknownCan>(CanSecret, PhantomData<fn() -> K>);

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

        let reconstructed: [u8; CAN_DIGITS] =
            bytes.try_into().map_err(|_| CanError::WrongLength)?;
        Ok(Self(CanSecret(reconstructed), PhantomData))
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
        let copy = self.0.0;
        Can(CanSecret(copy), PhantomData)
    }

    /// Number of validated CAN digits.
    #[must_use]
    pub const fn digit_count(&self) -> usize {
        CAN_DIGITS
    }

    /// Borrow the validated, redacted CAN secret for the PACE handshake.
    ///
    /// No raw byte slice leaves this module; the handshake derives `K_pi`
    /// through [`CanSecret::pace_password_key`].
    pub(crate) const fn secret(&self) -> &CanSecret {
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
mod tests;
