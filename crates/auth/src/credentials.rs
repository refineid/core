// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Refined PIN input types.
//!
//! Raw input exists only in [`UnvalidatedSecret`]. Consuming construction
//! validates the candidate and reconstructs a fixed-capacity, role-specific
//! value. The resulting types are not `Clone`, `Copy`, serializable, or
//! raw-debuggable.

use core::fmt;

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::verify::PinSlot;

/// Shortest PIN either PIN role type accepts. The card in session is the
/// authority on its PIN lengths, and the signing and login paths do not
/// read them, so [`Pin1`] and [`Pin2`] accept every length a FINEID card
/// may list: down to the PIN 1 minimum of FINEID S4-1 v4.2 section 4.1.
pub const PIN_MIN_LENGTH: usize = 4;
/// Minimum PIN1 length from FINEID S4-1 v4.2 section 4.1; the fallback
/// when the card lists no PIN 1 length.
pub const FINEID_PIN1_MIN_LENGTH: usize = 4;
/// Minimum PIN2 length from FINEID S4-1 v4.2 section 4.1; the fallback
/// when a FINEID card lists no PIN 2 length.
pub const FINEID_PIN2_MIN_LENGTH: usize = 6;
/// Minimum PIN2 length from GED24035_015 section 3.1; the fallback when
/// an Estonian eID card lists no PIN 2 length.
pub const ESTONIAN_PIN2_MIN_LENGTH: usize = 5;
/// Stored length for both PIN roles from FINEID S4-1 v4.2 section 4.1;
/// the longest PIN either PIN role type carries.
pub const PIN_MAX_LENGTH: usize = 12;
/// Minimum PUK length from FINEID S4-1 v4.2 section 8.1.5 (EF.AOD): the
/// unblocking password is eight to twelve digits. The 7-digit preset
/// activation PIN of FINEID S4-1 v4.2 section 4.6.2 is the factory value
/// of PIN 1 and PIN 2, not the PUK, and does not unblock a PIN.
pub const PUK_MIN_LENGTH: usize = 8;
/// Maximum PUK length: the stored (padded) block length from FINEID S4-1
/// v4.2 section 8.1.5, as for the PIN roles.
pub const PUK_MAX_LENGTH: usize = 12;

/// Explicitly unvalidated secret bytes at an input boundary.
///
/// This is the only public type in this module that owns a byte vector. It
/// exists to make the raw state visible in the type system and zeroizes its
/// allocation on every exit path. It must be consumed to obtain a PIN role.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UnvalidatedSecret {
    bytes: Vec<u8>,
}

impl UnvalidatedSecret {
    /// Take ownership of bytes read from a secure input surface.
    #[must_use]
    pub fn from_owned_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }
}

impl fmt::Debug for UnvalidatedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnvalidatedSecret([redacted])")
    }
}

/// Credential role being reconstructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialRole {
    /// PIN protecting authentication-key signing and decipher operations.
    Pin1,
    /// Qualified-signature PIN.
    Pin2,
    /// PIN Unblocking Key: resets a blocked PIN's retry counter while
    /// setting a new value. It never authorises an operation, and it
    /// spends its own counter.
    Puk,
    /// Activation PIN of either FINEID S4-1 section 4.6 scheme.
    ActivationCode,
}

impl fmt::Display for CredentialRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pin1 => f.write_str("PIN1"),
            Self::Pin2 => f.write_str("PIN2"),
            Self::Puk => f.write_str("PUK"),
            Self::ActivationCode => f.write_str("ActivationCode"),
        }
    }
}

/// Structural reason that secret input was rejected.
///
/// The error reports shape only. It never contains candidate lengths, byte
/// offsets, rejected bytes, or any credential material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialInputError {
    /// No bytes were supplied.
    Empty {
        /// Role that was being reconstructed.
        role: CredentialRole,
    },
    /// Candidate length was outside the role's accepted range.
    WrongLength {
        /// Role that was being reconstructed.
        role: CredentialRole,
        /// Minimum accepted digit count.
        expected_min: usize,
        /// Maximum accepted digit count.
        expected_max: usize,
    },
    /// Candidate contained a non-ASCII-digit byte.
    NonDigit {
        /// Role that was being reconstructed.
        role: CredentialRole,
    },
}

#[derive(Zeroize)]
pub(crate) struct SecretDigits {
    bytes: [u8; PIN_MAX_LENGTH],
    length: u8,
}

impl SecretDigits {
    pub(crate) fn reconstruct(
        input: UnvalidatedSecret,
        role: CredentialRole,
        minimum: usize,
        maximum: usize,
    ) -> Result<Self, CredentialInputError> {
        if input.bytes.is_empty() {
            return Err(CredentialInputError::Empty { role });
        }
        if input.bytes.len() < minimum || input.bytes.len() > maximum {
            return Err(CredentialInputError::WrongLength {
                role,
                expected_min: minimum,
                expected_max: maximum,
            });
        }
        if input.bytes.iter().any(|byte| !byte.is_ascii_digit()) {
            return Err(CredentialInputError::NonDigit { role });
        }
        let length = match u8::try_from(input.bytes.len()) {
            Ok(length) => length,
            Err(_) => {
                return Err(CredentialInputError::WrongLength {
                    role,
                    expected_min: minimum,
                    expected_max: maximum,
                });
            }
        };

        let mut reconstructed = [0_u8; PIN_MAX_LENGTH];
        reconstructed[..input.bytes.len()].copy_from_slice(&input.bytes);
        Ok(Self {
            bytes: reconstructed,
            length,
        })
    }

    pub(crate) const fn digit_count(&self) -> usize {
        self.length as usize
    }

    pub(crate) fn secret_bytes(&self) -> &[u8] {
        &self.bytes[..self.digit_count()]
    }
}

/// Validated PIN1 value.
///
/// The type deliberately does not implement `Clone`, `Copy`, serialization,
/// or a raw-byte accessor. The PIN operations consume it through a
/// crate-private, zeroizing path. A host may hold a PIN1 the card accepted
/// only in process memory, until an invalidation event, as the credential
/// custody contract says.
#[derive(ZeroizeOnDrop)]
pub struct Pin1(SecretDigits);

impl Pin1 {
    /// Consume unvalidated input and reconstruct a PIN1.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialInputError`] unless the input is
    /// [`PIN_MIN_LENGTH`] through [`PIN_MAX_LENGTH`] ASCII digits.
    pub fn reconstruct(input: UnvalidatedSecret) -> Result<Self, CredentialInputError> {
        SecretDigits::reconstruct(input, CredentialRole::Pin1, PIN_MIN_LENGTH, PIN_MAX_LENGTH)
            .map(Self)
    }

    /// Number of validated digits.
    #[must_use]
    pub const fn digit_count(&self) -> usize {
        self.0.digit_count()
    }

    /// Borrow the validated digits for the verification command builder.
    ///
    /// This is the crate-private path the PIN operations consume PIN1
    /// through: the digits never leave this crate as raw bytes, and no
    /// public `as_bytes` accessor exists.
    pub(crate) fn digits(&self) -> &[u8] {
        self.0.secret_bytes()
    }
}

impl fmt::Debug for Pin1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pin1([redacted])")
    }
}

/// Validated PIN2 value.
///
/// PIN2 is entered for every signature, or once for a batch the holder
/// sees whole, and is never held between operations (credential custody
/// contract). The type deliberately does not implement `Clone`, `Copy`,
/// serialization, or a raw-byte accessor.
#[derive(ZeroizeOnDrop)]
pub struct Pin2(SecretDigits);

impl Pin2 {
    /// Consume unvalidated input and reconstruct a PIN2.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialInputError`] unless the input is
    /// [`PIN_MIN_LENGTH`] through [`PIN_MAX_LENGTH`] ASCII digits.
    pub fn reconstruct(input: UnvalidatedSecret) -> Result<Self, CredentialInputError> {
        SecretDigits::reconstruct(input, CredentialRole::Pin2, PIN_MIN_LENGTH, PIN_MAX_LENGTH)
            .map(Self)
    }

    /// Number of validated digits.
    #[must_use]
    pub const fn digit_count(&self) -> usize {
        self.0.digit_count()
    }

    /// Borrow the validated digits for the verification command builder.
    ///
    /// This is the crate-private path the PIN operations consume PIN2
    /// through: the digits never leave this crate as raw bytes, and no
    /// public `as_bytes` accessor exists.
    pub(crate) fn digits(&self) -> &[u8] {
        self.0.secret_bytes()
    }
}

impl fmt::Debug for Pin2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pin2([redacted])")
    }
}

/// Length of a PIN rejection fingerprint: an HMAC-SHA-256 tag, 32 bytes.
pub(crate) const CACHE_FINGERPRINT_LEN: usize = 32;
/// Length of the per-process fingerprint key, 32 bytes (256 bits).
pub(crate) const CACHE_FINGERPRINT_KEY_LEN: usize = 32;

/// Domain-separation tag bound into the fingerprint preimage for PIN1.
const SLOT_TAG_PIN1: u8 = 1;
/// Domain-separation tag bound into the fingerprint preimage for PIN2.
const SLOT_TAG_PIN2: u8 = 2;

/// A PIN role whose card rejection [`crate::pin_cache::PinSafetyCache`] may
/// remember.
///
/// Crate-private and implemented only for [`Pin1`] and [`Pin2`]. The PUK is
/// deliberately excluded -- it authorises nothing, spends its own retry
/// counter, and has no cache path.
///
/// Keeping the trait and its [`Self::keyed_fingerprint`] method inside this
/// crate ensures no external caller can compute a PIN digest under a chosen
/// key while the negative cache still absorbs digits only into a per-process
/// random-keyed HMAC-SHA-256 tag.
pub(crate) trait CachedPin {
    /// The slot this PIN targets.
    #[must_use]
    fn slot(&self) -> PinSlot;

    /// The keyed fingerprint of this PIN for the card identified by
    /// `serial_bytes`, under the process-local `key`. Domain-separated so no
    /// two `(serial, slot, pin)` triples share a tag.
    #[must_use]
    fn keyed_fingerprint(
        &self,
        serial_bytes: &[u8],
        key: &[u8; CACHE_FINGERPRINT_KEY_LEN],
    ) -> [u8; CACHE_FINGERPRINT_LEN];
}

impl CachedPin for Pin1 {
    fn slot(&self) -> PinSlot {
        PinSlot::Pin1
    }

    fn keyed_fingerprint(
        &self,
        serial_bytes: &[u8],
        key: &[u8; CACHE_FINGERPRINT_KEY_LEN],
    ) -> [u8; CACHE_FINGERPRINT_LEN] {
        pin_fingerprint(SLOT_TAG_PIN1, serial_bytes, self.digits(), key)
    }
}

impl CachedPin for Pin2 {
    fn slot(&self) -> PinSlot {
        PinSlot::Pin2
    }

    fn keyed_fingerprint(
        &self,
        serial_bytes: &[u8],
        key: &[u8; CACHE_FINGERPRINT_KEY_LEN],
    ) -> [u8; CACHE_FINGERPRINT_LEN] {
        pin_fingerprint(SLOT_TAG_PIN2, serial_bytes, self.digits(), key)
    }
}

/// HMAC-SHA-256 over a domain-separated preimage so that no two distinct
/// `(serial, slot, pin)` triples share a tag: the serial length as a
/// fixed-width big-endian integer, then the serial, a slot tag, the pin
/// length, and the pin digits. Fail-closed -- if the key is somehow
/// unusable, every value collapses to one tag and is refused after the
/// first rejection, never replayed to the card.
fn pin_fingerprint(
    slot_tag: u8,
    serial_bytes: &[u8],
    digits: &[u8],
    key: &[u8; CACHE_FINGERPRINT_KEY_LEN],
) -> [u8; CACHE_FINGERPRINT_LEN] {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
        return [0_u8; CACHE_FINGERPRINT_LEN];
    };
    let Ok(serial_len) = u32::try_from(serial_bytes.len()) else {
        return [0_u8; CACHE_FINGERPRINT_LEN];
    };
    let Ok(pin_len) = u8::try_from(digits.len()) else {
        return [0_u8; CACHE_FINGERPRINT_LEN];
    };
    mac.update(&serial_len.to_be_bytes());
    mac.update(serial_bytes);
    mac.update(&[slot_tag]);
    mac.update(&[pin_len]);
    mac.update(digits);
    mac.finalize().into_bytes().into()
}

/// Validated PUK value.
///
/// The PUK is not a PIN: it never authorises an operation on the user's
/// behalf. It resets a blocked PIN's retry counter while setting a new
/// value (RESET RETRY COUNTER, FINEID S1 v4.2 section 3.5.4). The PUK
/// spends its own retry counter, and exhausting it is terminal for the
/// card, so every operation that presents it applies the retry floor to
/// the PUK's counter, not the target PIN's. Like the PIN roles, this type is not `Clone`, `Copy`,
/// serializable, or raw-debuggable, and there is no cache path.
#[derive(ZeroizeOnDrop)]
pub struct Puk(SecretDigits);

impl Puk {
    /// Consume unvalidated input and reconstruct a PUK.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialInputError`] unless the input is
    /// [`PUK_MIN_LENGTH`] through [`PUK_MAX_LENGTH`] ASCII digits.
    pub fn reconstruct(input: UnvalidatedSecret) -> Result<Self, CredentialInputError> {
        SecretDigits::reconstruct(input, CredentialRole::Puk, PUK_MIN_LENGTH, PUK_MAX_LENGTH)
            .map(Self)
    }

    /// Number of validated digits.
    #[must_use]
    pub const fn digit_count(&self) -> usize {
        self.0.digit_count()
    }

    /// Borrow the validated digits for the credential-command builder.
    ///
    /// This is the crate-private path the unblock operations consume the
    /// PUK through: the digits never leave this crate as raw bytes, and no
    /// public `as_bytes` accessor exists.
    pub(crate) fn digits(&self) -> &[u8] {
        self.0.secret_bytes()
    }
}

impl fmt::Debug for Puk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Puk([redacted])")
    }
}

impl fmt::Display for CredentialInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty { role } => write!(f, "{role} cannot be empty"),
            Self::WrongLength {
                role,
                expected_min,
                expected_max,
            } => write!(
                f,
                "{role} must contain {expected_min}-{expected_max} digits"
            ),
            Self::NonDigit { role } => write!(f, "{role} must contain only ASCII digits"),
        }
    }
}

impl core::error::Error for CredentialInputError {}

#[cfg(test)]
mod tests;
