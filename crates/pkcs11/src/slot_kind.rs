// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! What kind of device a slot is, decided where that fact is known.
//!
//! A slot is either a physical PC/SC reader this computer drives over
//! USB, or a paired mobile RAPP reader whose credential is verified on
//! the device. The distinction governs PIN1 handling, login, and sign
//! routing, so it is carried as a type rather than recovered from a
//! reader name: a reader name is a string the reader's own driver
//! reports, and the driver is a USB device that chose it.
//!
//! Two trust origins, two constructors. A [`SlotKind::Local`] is
//! admitted at the PC/SC enumeration border and can only ever be a
//! reader this computer drives, whatever it calls itself. A
//! [`SlotKind::Remote`] is admitted from the host's installed
//! [`crate::remote::RemoteTokenSource`] and carries a validated
//! [`RemoteSlotId`], so holding one is proof the host admitted the
//! pairing rather than a claim.

use alloc::string::{String, ToString};

use refineid_pcsc::ReaderId;
use refineid_remote::DisplayText;

/// Byte length of the pair identifier that names a remote reader.
///
/// RAPP v26.11.8 derives `pair_id` as the first 16 bytes of
/// `SHA-512("RAPP-pair-id-v1" || h)`. This crate states the length
/// locally rather than depending on `refineid-rapp`: the PKCS#11 module
/// needs the pair identifier only as a slot key, and taking a
/// dependency on the RAPP protocol crate to read its own key length
/// would couple the module to a wire format it never parses.
pub const PAIR_ID_SIZE: usize = 16;

/// Hex-encoded characters a [`RemoteSlotId`] renders as: two per byte.
const PAIR_ID_HEX_SIZE: usize = PAIR_ID_SIZE * 2;

/// Leading bytes of the pair identifier that name a remote token's
/// serial number; eight hex characters tell pairings apart in a
/// token list without printing the whole identifier.
const SERIAL_PAIR_ID_BYTES: usize = 4;

/// Prefix of a remote token's serial number, before the pair
/// identifier's leading hex.
const REMOTE_SERIAL_PREFIX: &str = "REMOTE-";

/// Prefix a remote reader's display name carries, so a paired phone is
/// distinguishable from a USB reader in a slot list.
const REMOTE_DISPLAY_PREFIX: &str = "RefineID Remote ";

/// Why a candidate pair identifier is not a [`RemoteSlotId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteSlotIdError {
    /// The candidate is not a whole number of hex-encoded bytes.
    NotHex,
    /// The candidate decodes to a different number of bytes than a
    /// RAPP pair identifier.
    WrongLength,
}

impl core::fmt::Display for RemoteSlotIdError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotHex => f.write_str("pair identifier is not hex"),
            Self::WrongLength => f.write_str("pair identifier is not a RAPP pair id length"),
        }
    }
}

/// The pair identifier of one paired remote RAPP reader.
///
/// The predicate -- a hex encoding of exactly [`PAIR_ID_SIZE`] bytes --
/// is checked once, here, so that every later holder of the value may
/// read it, use it as a slot key, and render it back to hex without
/// re-checking. The hex form is regenerated from the bytes rather than
/// kept beside them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RemoteSlotId {
    bytes: [u8; PAIR_ID_SIZE],
}

impl RemoteSlotId {
    /// Validates a hex-encoded pair identifier from the pairing record.
    ///
    /// # Errors
    ///
    /// [`RemoteSlotIdError::NotHex`] when a character outside `[0-9a-f]`
    /// appears, [`RemoteSlotIdError::WrongLength`] when the decoded
    /// length is not [`PAIR_ID_SIZE`].
    ///
    /// [`RemoteSlotIdError`]: crate::slot_kind::RemoteSlotIdError
    pub fn parse(hex: &str) -> Result<Self, RemoteSlotIdError> {
        if hex.len() != PAIR_ID_HEX_SIZE || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(if hex.len() != PAIR_ID_HEX_SIZE {
                RemoteSlotIdError::WrongLength
            } else {
                RemoteSlotIdError::NotHex
            });
        }
        let decoded = hex::decode(hex).map_err(|_| RemoteSlotIdError::NotHex)?;
        let mut bytes = [0_u8; PAIR_ID_SIZE];
        bytes.copy_from_slice(&decoded);
        Ok(Self { bytes })
    }

    /// The pair identifier's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PAIR_ID_SIZE] {
        &self.bytes
    }

    /// The serial number a token served through this pairing
    /// reports: `REMOTE-` and the identifier's leading four bytes as
    /// lower-case hex.
    #[must_use]
    pub fn token_serial(self) -> String {
        let mut serial = String::from(REMOTE_SERIAL_PREFIX);
        serial.push_str(&hex::encode(
            self.bytes.get(..SERIAL_PAIR_ID_BYTES).unwrap_or_default(),
        ));
        serial
    }

    /// The pair identifier re-encoded as lower-case hex.
    #[must_use]
    pub fn to_hex(self) -> String {
        hex::encode(self.bytes)
    }
}

/// The device a slot is bound to, as decided at its border.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotKind {
    /// A physical PC/SC reader, named by the reader's own driver.
    Local {
        /// The PC/SC reader name used to open the card.
        reader: ReaderId,
    },
    /// A paired mobile RAPP reader; the credential is verified on the
    /// device, so this computer never holds a PIN1.
    Remote {
        /// The pairing this reader is trusted through.
        pair_id: RemoteSlotId,
        /// The name the phone is shown under.
        label: String,
        /// The text naming this computer to the holder on the phone.
        context: DisplayText,
    },
}

/// Tagged key for process-lifetime PIN-rejection state, keeping local PC/SC
/// readers and remote RAPP pairings in disjoint namespaces even if a USB
/// reader driver reports a 32-hex name matching a `pair_id`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SlotCacheKey {
    /// Physical PC/SC reader.
    Local(ReaderId),
    /// Paired remote RAPP reader.
    Remote(RemoteSlotId),
}

impl SlotKind {
    /// Whether this slot is a paired remote reader rather than a USB one.
    #[must_use]
    pub const fn is_remote(&self) -> bool {
        matches!(self, Self::Remote { .. })
    }

    /// The PC/SC reader to open, when this slot is a local reader.
    #[must_use]
    pub const fn local_reader(&self) -> Option<&ReaderId> {
        match self {
            Self::Local { reader } => Some(reader),
            Self::Remote { .. } => None,
        }
    }

    /// The pairing a remote slot is trusted through, when it is remote.
    #[must_use]
    pub const fn remote_pair_id(&self) -> Option<&RemoteSlotId> {
        match self {
            Self::Local { .. } => None,
            Self::Remote { pair_id, .. } => Some(pair_id),
        }
    }

    /// A tagged key for process-lifetime state that must not outlive
    /// the device it describes, so a local reader and a paired phone
    /// can never share an entry.
    #[must_use]
    pub fn cache_key(&self) -> SlotCacheKey {
        match self {
            Self::Local { reader } => SlotCacheKey::Local(reader.clone()),
            Self::Remote { pair_id, .. } => SlotCacheKey::Remote(*pair_id),
        }
    }

    /// The text a caller sees for this slot.
    #[must_use]
    pub fn display_name(&self) -> String {
        match self {
            Self::Local { reader } => reader.as_str().to_string(),
            Self::Remote { label, .. } => {
                let mut name = String::from(REMOTE_DISPLAY_PREFIX);
                name.push_str(label);
                name
            }
        }
    }
}

#[cfg(test)]
mod tests;
