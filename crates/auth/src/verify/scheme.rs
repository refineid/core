// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Credential reference schemes, APDU constants, and PIN block encodings.

use refineid_apdu::CREDENTIAL_BODY_MAX;
use refineid_pkcs15::PasswordObject;

/// Citizen-card PIN1 reference: the global authentication PIN (FINEID S1
/// v4.2 section 3.5.2).
pub const PIN1_REFERENCE: u8 = 0x11;
/// Citizen-card PIN2 reference: the local qualified-signature PIN (FINEID
/// S1 v4.2 section 3.5.2).
pub const PIN2_REFERENCE: u8 = 0x82;

/// Estonian eID PIN1 reference, from the card's EF.AOD (GED24035, the
/// Estonian eID developer guide, EF.AOD).
pub const PIN1_REFERENCE_ESTONIAN: u8 = 0x81;
/// Estonian eID PIN2 reference, from the card's EF.AOD.
pub const PIN2_REFERENCE_ESTONIAN: u8 = 0x82;
/// Estonian eID PUK reference, from the card's EF.AOD.
pub const PUK_REFERENCE_ESTONIAN: u8 = 0x83;

/// Organizational-card PIN1 reference: the PIN AUTH security-data-object
/// identifier (FINEID S4-2 v4.0 section 4.2).
pub const PIN1_REFERENCE_ORGANIZATIONAL: u8 = 0x03;
/// Organizational-card PIN2 reference: the PIN SIG security-data-object
/// identifier (FINEID S4-2 v4.0 section 4.2).
pub const PIN2_REFERENCE_ORGANIZATIONAL: u8 = 0x04;

/// Citizen-card PUK reference: the unblocking password's reference from
/// FINEID S4-1 v4.2 section 8.1.5 (EF.AOD). Used to read the PUK's state;
/// the citizen unblock command carries the PUK in its data field rather
/// than under this reference.
pub const PUK_REFERENCE: u8 = 0x83;
/// Organizational-card PUK reference: the PIN PUK security-data-object
/// identifier (FINEID S4-2 v4.0 section 4.3.2). The organizational
/// unblock verifies the PUK under this reference before the reset.
pub const PUK_REFERENCE_ORGANIZATIONAL: u8 = 0x12;

/// PIN attempts on the FINEID citizen and organizational profiles.
const FINEID_PIN_RETRY_LIMIT: u8 = 5;
/// PIN attempts on the Estonian eID profile.
const ESTONIAN_PIN_RETRY_LIMIT: u8 = 3;

/// VERIFY instruction byte (ISO 7816-4 section 7.5.6).
pub const VERIFY_INS: u8 = 0x20;
/// VERIFY P1 selecting the verify operation. ISO/IEC 7816-4 VERIFY.
pub const VERIFY_P1: u8 = 0x00;

/// FINEID stored length for both PIN slots: the padded block length in
/// bytes (FINEID S1 v4.2 section 3.5).
pub const PIN_STORED_LENGTH: usize = 12;
/// Stored length as a single octet for fixed-profile encoding.
const PIN_STORED_LENGTH_U8: u8 = 12;

/// FINEID S1 v4.2 section 3.5: the octet the cards accept to the right
/// of the typed digits.
pub const FINEID_PAD_OCTET: u8 = 0x00;

/// The byte the Estonian eID card accepts to the right of typed digits.
/// The card stores a twelve-byte credential block and accepts zero
/// padding after a shorter value.
pub const ESTONIAN_EID_PAD_OCTET: u8 = 0x00;

/// Number of credential blocks carried by a two-group management
/// command (CHANGE REFERENCE DATA or RESET RETRY COUNTER).
pub(super) const TWO_CREDENTIAL_BLOCKS: usize = 2;

/// Maximum padded single-PIN block length supported by credential
/// commands (half of [`CREDENTIAL_BODY_MAX`] so both single-block
/// VERIFY and two-block CHANGE / UNBLOCK commands fit without
/// truncation).
pub const MAX_PADDED_PIN_BLOCK_LENGTH: usize = CREDENTIAL_BODY_MAX / TWO_CREDENTIAL_BLOCKS;

/// The octet a card expects to the right of the typed digits in a
/// credential block. Constructed only from specification constants or a
/// parsed EF.AOD [`PasswordObject`]; no caller supplies a bare octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinPadByte(u8);

impl PinPadByte {
    /// FINEID S1 v4.2 section 3.5.
    pub const FINEID: Self = Self(FINEID_PAD_OCTET);

    /// GED24035, the Estonian eID profile.
    pub const ESTONIAN_EID: Self = Self(ESTONIAN_EID_PAD_OCTET);

    /// Construct from the `padChar` published by a parsed EF.AOD
    /// [`PasswordObject`], or `None` when EF.AOD omitted `padChar`.
    #[must_use]
    pub const fn from_password_object(object: &PasswordObject) -> Option<Self> {
        match object.pad_char() {
            Some(octet) => Some(Self(octet)),
            None => None,
        }
    }

    /// The wire octet this profile fills with.
    #[must_use]
    pub const fn octet(self) -> u8 {
        self.0
    }
}

/// Wire encoding of one PIN or PUK block inside a credential APDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinBlockEncoding {
    /// Bare typed digits at their own length (no padding).
    Bare,
    /// Typed digits right-padded with `pad` to `stored_length` octets.
    Padded {
        /// Stored block length in octets
        /// (`1..=MAX_PADDED_PIN_BLOCK_LENGTH`).
        stored_length: u8,
        /// Pad octet from the card's EF.AOD (or FINEID specification).
        pad: PinPadByte,
    },
}

/// Which PIN slot a status probe targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinSlot {
    /// PIN1: the authentication and digital-signature PIN.
    Pin1,
    /// PIN2: the qualified-signature PIN.
    Pin2,
}

impl PinSlot {
    /// The citizen-card VERIFY P2 reference byte for this slot.
    #[must_use]
    pub const fn reference(self) -> u8 {
        PinReferenceScheme::Citizen.reference(self)
    }
}

/// Which credential-reference numbering the card in session uses.
///
/// Citizen cards number their credentials as FINEID S1 v4.2 section
/// 3.5.2 reads; organizational cards number them by their FINEID S4-2
/// v4.0 section 4.2 security-data-object identifiers instead. The
/// Estonian eID numbers PIN1 by the reference its EF.AOD lists, over
/// the same twelve-byte padded credential block as a citizen card. The S4-2
/// v4.0 section 5.2 sample prints references that contradict the same
/// document's section 4.2 tables and shipped cards, so the numbering is
/// resolved by asking the card rather than trusting the sample; the
/// probe is counter-safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinReferenceScheme {
    /// FINEID S1 v4.2 numbering: the citizen cards.
    Citizen,
    /// FINEID S4-2 v4.0 numbering: the organizational cards.
    Organizational,
    /// Estonian eID numbering: EF.AOD references on a padded block.
    Estonian,
}

impl PinReferenceScheme {
    /// The VERIFY P2 reference byte for `slot` under this numbering.
    #[must_use]
    pub const fn reference(self, slot: PinSlot) -> u8 {
        match (self, slot) {
            (Self::Citizen, PinSlot::Pin1) => PIN1_REFERENCE,
            (Self::Citizen, PinSlot::Pin2) => PIN2_REFERENCE,
            (Self::Organizational, PinSlot::Pin1) => PIN1_REFERENCE_ORGANIZATIONAL,
            (Self::Organizational, PinSlot::Pin2) => PIN2_REFERENCE_ORGANIZATIONAL,
            (Self::Estonian, PinSlot::Pin1) => PIN1_REFERENCE_ESTONIAN,
            (Self::Estonian, PinSlot::Pin2) => PIN2_REFERENCE_ESTONIAN,
        }
    }

    /// The PUK reference byte under this numbering.
    #[must_use]
    pub const fn puk_reference(self) -> u8 {
        match self {
            Self::Citizen => PUK_REFERENCE,
            Self::Organizational => PUK_REFERENCE_ORGANIZATIONAL,
            Self::Estonian => PUK_REFERENCE_ESTONIAN,
        }
    }

    /// The pad byte this numbering uses to fill a padded credential block.
    #[must_use]
    pub const fn pad(self) -> PinPadByte {
        match self {
            Self::Citizen => PinPadByte::FINEID,
            Self::Organizational => PinPadByte::FINEID,
            Self::Estonian => PinPadByte::ESTONIAN_EID,
        }
    }

    /// The number of attempts a pristine PIN has under this numbering.
    #[must_use]
    pub const fn pin_retry_limit(self) -> u8 {
        match self {
            Self::Citizen | Self::Organizational => FINEID_PIN_RETRY_LIMIT,
            Self::Estonian => ESTONIAN_PIN_RETRY_LIMIT,
        }
    }
}

/// Default block encoding for a fixed [`PinReferenceScheme`] and pad
/// byte.
pub(super) const fn scheme_encoding(
    scheme: PinReferenceScheme,
    pad: PinPadByte,
) -> PinBlockEncoding {
    const { assert!(PIN_STORED_LENGTH_U8 as usize == PIN_STORED_LENGTH) };
    match scheme {
        PinReferenceScheme::Citizen | PinReferenceScheme::Estonian => PinBlockEncoding::Padded {
            stored_length: PIN_STORED_LENGTH_U8,
            pad,
        },
        PinReferenceScheme::Organizational => PinBlockEncoding::Bare,
    }
}
