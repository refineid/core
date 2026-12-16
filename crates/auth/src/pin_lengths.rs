// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The PIN and PUK lengths the card in session accepts.
//!
//! The card's EF.AOD lists each password object's length range (FINEID
//! S4-1 v4.2 section 8.1.5; FINEID S4-2 v4.0 sections 4.6.10 and 4.7.10)
//! and is the authority. On a citizen card whose EF.AOD does not list a
//! credential, the PIN policy in that credential's PIN container is the
//! second source (FINEID S1 v4.2 section 3.15.3). A listed range is used
//! as the card lists it, within the lengths its role type can carry
//! ([`Pin1`] and [`Pin2`] 4-12 digits, [`Puk`] 8-12): a listed maximum
//! above that is taken as the role type's maximum, a listed minimum below
//! it as the role type's minimum. A credential neither source lists takes
//! the FINEID bounds (FINEID S4-1 v4.2 section 4.1: PIN 1 4-12 digits,
//! PIN 2 6-12, PUK 8-12).
//!
//! The lengths are read where PINs are set -- activation, change and
//! reset -- never on the signing or login paths.

use core::fmt;

use refineid_pkcs15::{AuthenticationObjects, PasswordLengthRange};

use crate::credentials::{
    CredentialRole, ESTONIAN_PIN2_MIN_LENGTH, FINEID_PIN1_MIN_LENGTH, FINEID_PIN2_MIN_LENGTH,
    PIN_MAX_LENGTH, PIN_MIN_LENGTH, PUK_MAX_LENGTH, PUK_MIN_LENGTH, Pin1, Pin2, Puk,
};
use crate::verify::{PinReferenceScheme, PinSlot};

/// The ISO/IEC 7816-4 reference qualifier bit marking a specific (local)
/// reference; FINEID S1 v4.2 section 3.15.3 Table 19 sets it on local
/// PINs. A card may list a reference in EF.AOD with or without it.
const SPECIFIC_REFERENCE_BIT: u8 = 0x80;

/// Which card source a listed range came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardLengthSource {
    /// The password object in EF.AOD.
    AuthenticationObjectDirectory,
    /// The PIN policy in the citizen card's PIN container.
    PinPolicy,
}

/// What the card lists for one credential's length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListedLength {
    /// The card lists this range.
    Listed {
        /// The range as the card lists it.
        range: PasswordLengthRange,
        /// Where the card lists it.
        source: CardLengthSource,
    },
    /// Neither source lists the credential, or its entry did not decode;
    /// the FINEID bounds apply.
    NotListed,
}

/// One credential's lengths: what the card lists, and what an entry is
/// checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialLengths {
    listed: ListedLength,
    accepted: Option<PasswordLengthRange>,
}

impl CredentialLengths {
    /// Take what the card lists within the role type's `capacity`, or
    /// the FINEID `fallback` when it lists nothing.
    fn new(
        listed: ListedLength,
        capacity: PasswordLengthRange,
        fallback: PasswordLengthRange,
    ) -> Self {
        let accepted = match listed {
            ListedLength::Listed { range, .. } => range.intersection(capacity),
            ListedLength::NotListed => Some(fallback),
        };
        Self { listed, accepted }
    }

    /// What the card lists.
    #[must_use]
    pub const fn listed(&self) -> ListedLength {
        self.listed
    }

    /// The lengths an entry may have: the card's range within the lengths
    /// the role type carries, or the FINEID bounds when the card lists
    /// nothing. `None` when the card's range shares no length with what
    /// the role type carries, and no entry is accepted.
    #[must_use]
    pub const fn accepted(&self) -> Option<PasswordLengthRange> {
        self.accepted
    }

    fn check(&self, role: CredentialRole, digit_count: usize) -> Result<(), PinLengthRefusal> {
        match self.accepted {
            Some(range) if range.contains(digit_count) => Ok(()),
            Some(range) => Err(PinLengthRefusal::OutsideAcceptedRange {
                role,
                accepted: range,
            }),
            None => Err(PinLengthRefusal::NoAcceptedLength { role }),
        }
    }
}

/// An entry whose length the card in session does not accept, refused
/// before any command carrying it is sent.
///
/// It names the role and the accepted range, never the entry's length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinLengthRefusal {
    /// The entry's length is outside the accepted range.
    OutsideAcceptedRange {
        /// The credential the entry was for.
        role: CredentialRole,
        /// The lengths accepted for it.
        accepted: PasswordLengthRange,
    },
    /// The card's range shares no length with what the role type
    /// carries.
    NoAcceptedLength {
        /// The credential the entry was for.
        role: CredentialRole,
    },
}

impl fmt::Display for PinLengthRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutsideAcceptedRange { role, accepted } => write!(
                f,
                "{role} must contain {}-{} digits on this card",
                accepted.min(),
                accepted.max()
            ),
            Self::NoAcceptedLength { role } => {
                write!(f, "this card lists no {role} length that can be set")
            }
        }
    }
}

impl core::error::Error for PinLengthRefusal {}

/// The PIN 1, PIN 2 and PUK lengths of the card in session, under the
/// numbering they were mapped by.
///
/// Produced by [`crate::PinManageOps::read_card_pin_lengths`]; the
/// change, unblock and activation operations take it, address the card
/// under its numbering, and refuse an entry outside its ranges before any
/// command. It describes one card session; a new session reads it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CardPinLengths {
    numbering: PinReferenceScheme,
    pin1: CredentialLengths,
    pin2: CredentialLengths,
    puk: CredentialLengths,
}

/// The lengths the PIN role types carry.
const PIN_CAPACITY: PasswordLengthRange = length_range(PIN_MIN_LENGTH, PIN_MAX_LENGTH);
/// The lengths the PUK role type carries.
const PUK_CAPACITY: PasswordLengthRange = length_range(PUK_MIN_LENGTH, PUK_MAX_LENGTH);
/// FINEID bounds of PIN 1, the fallback when the card lists none.
const FINEID_PIN1_BOUNDS: PasswordLengthRange =
    length_range(FINEID_PIN1_MIN_LENGTH, PIN_MAX_LENGTH);
/// FINEID bounds of PIN 2, the fallback when a FINEID card lists none.
const FINEID_PIN2_BOUNDS: PasswordLengthRange =
    length_range(FINEID_PIN2_MIN_LENGTH, PIN_MAX_LENGTH);
/// Estonian eID bounds of PIN 2 (GED24035_015 section 3.1), the fallback
/// when an Estonian eID card lists none.
const ESTONIAN_PIN2_BOUNDS: PasswordLengthRange =
    length_range(ESTONIAN_PIN2_MIN_LENGTH, PIN_MAX_LENGTH);
/// FINEID and Estonian eID bounds of the PUK, the fallback when the card lists none.
const FINEID_PUK_BOUNDS: PasswordLengthRange = PUK_CAPACITY;

/// A length constant pair as a range, evaluated at compile time: bounds
/// that do not fit one octet or admit nothing fail the build.
const fn length_range(min: usize, max: usize) -> PasswordLengthRange {
    assert!(min <= u8::MAX as usize && max <= u8::MAX as usize);
    #[expect(
        clippy::expect_used,
        reason = "private const fn called only in const initializers; invalid bounds abort compilation"
    )]
    PasswordLengthRange::new(min as u8, max as u8).expect("the bounds admit a length")
}

/// Whether an EF.AOD reference names the credential VERIFY addresses as
/// `expected`, with or without the specific-reference bit.
const fn names(listed: u8, expected: u8) -> bool {
    listed | SPECIFIC_REFERENCE_BIT == expected | SPECIFIC_REFERENCE_BIT
}

/// The one EF.AOD range for `expected`, or nothing when the directory
/// lists no object for it or more than one.
fn directory_range(objects: &AuthenticationObjects, expected: u8) -> Option<PasswordLengthRange> {
    let mut matching = objects
        .passwords()
        .iter()
        .filter(|object| names(object.reference(), expected));
    let first = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    Some(first.lengths())
}

impl CardPinLengths {
    /// Lengths for a card that lists none: every credential takes its
    /// FINEID bounds.
    #[must_use]
    pub fn not_listed(numbering: PinReferenceScheme) -> Self {
        Self::from_listed(
            numbering,
            ListedLength::NotListed,
            ListedLength::NotListed,
            ListedLength::NotListed,
        )
    }

    fn from_listed(
        numbering: PinReferenceScheme,
        pin1: ListedLength,
        pin2: ListedLength,
        puk: ListedLength,
    ) -> Self {
        let pin2_fallback = match numbering {
            PinReferenceScheme::Estonian => ESTONIAN_PIN2_BOUNDS,
            PinReferenceScheme::Citizen | PinReferenceScheme::Organizational => FINEID_PIN2_BOUNDS,
        };
        Self {
            numbering,
            pin1: CredentialLengths::new(pin1, PIN_CAPACITY, FINEID_PIN1_BOUNDS),
            pin2: CredentialLengths::new(pin2, PIN_CAPACITY, pin2_fallback),
            puk: CredentialLengths::new(puk, PUK_CAPACITY, FINEID_PUK_BOUNDS),
        }
    }

    /// Map EF.AOD's password objects onto PIN 1, PIN 2 and the PUK by the
    /// references `numbering` gives them; objects under other references
    /// are not consulted. `policy` supplies the second source for a
    /// credential the directory does not list.
    pub(crate) fn from_card(
        numbering: PinReferenceScheme,
        objects: Option<&AuthenticationObjects>,
        mut policy: impl FnMut(u8) -> Option<PasswordLengthRange>,
    ) -> Self {
        let mut listed = |reference: u8| {
            let directory = objects.and_then(|objects| directory_range(objects, reference));
            if let Some(range) = directory {
                return ListedLength::Listed {
                    range,
                    source: CardLengthSource::AuthenticationObjectDirectory,
                };
            }
            match policy(reference) {
                Some(range) => ListedLength::Listed {
                    range,
                    source: CardLengthSource::PinPolicy,
                },
                None => ListedLength::NotListed,
            }
        };
        let pin1 = listed(numbering.reference(PinSlot::Pin1));
        let pin2 = listed(numbering.reference(PinSlot::Pin2));
        let puk = listed(numbering.puk_reference());
        Self::from_listed(numbering, pin1, pin2, puk)
    }

    /// The numbering the lengths were mapped by, and the operations
    /// taking them address the card under.
    #[must_use]
    pub const fn numbering(&self) -> PinReferenceScheme {
        self.numbering
    }

    /// PIN 1's lengths.
    #[must_use]
    pub const fn pin1(&self) -> CredentialLengths {
        self.pin1
    }

    /// PIN 2's lengths.
    #[must_use]
    pub const fn pin2(&self) -> CredentialLengths {
        self.pin2
    }

    /// The PUK's lengths.
    #[must_use]
    pub const fn puk(&self) -> CredentialLengths {
        self.puk
    }

    /// The lengths of the PIN in `slot`.
    #[must_use]
    pub const fn slot(&self, slot: PinSlot) -> CredentialLengths {
        match slot {
            PinSlot::Pin1 => self.pin1,
            PinSlot::Pin2 => self.pin2,
        }
    }

    /// Check a PIN 1 entry against PIN 1's accepted lengths.
    ///
    /// # Errors
    ///
    /// [`PinLengthRefusal`] when the card does not accept its length.
    pub fn check_pin1(&self, pin: &Pin1) -> Result<(), PinLengthRefusal> {
        self.pin1.check(CredentialRole::Pin1, pin.digit_count())
    }

    /// Check a PIN 2 entry against PIN 2's accepted lengths.
    ///
    /// # Errors
    ///
    /// [`PinLengthRefusal`] when the card does not accept its length.
    pub fn check_pin2(&self, pin: &Pin2) -> Result<(), PinLengthRefusal> {
        self.pin2.check(CredentialRole::Pin2, pin.digit_count())
    }

    /// Check a PUK entry against the PUK's accepted lengths.
    ///
    /// # Errors
    ///
    /// [`PinLengthRefusal`] when the card does not accept its length.
    pub fn check_puk(&self, puk: &Puk) -> Result<(), PinLengthRefusal> {
        self.puk.check(CredentialRole::Puk, puk.digit_count())
    }

    /// Check an activation entry presented in place of the PUK, or of the
    /// PIN in `slot` when `slot` is given.
    pub(crate) fn check_activation_entry(
        &self,
        presented_as: Option<PinSlot>,
        digit_count: usize,
    ) -> Result<(), PinLengthRefusal> {
        let lengths = match presented_as {
            Some(slot) => self.slot(slot),
            None => self.puk,
        };
        lengths.check(CredentialRole::ActivationCode, digit_count)
    }
}

#[cfg(test)]
mod tests;
