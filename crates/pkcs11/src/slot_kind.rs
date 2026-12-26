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

pub use refineid_card_ops::document::{PAIR_ID_SIZE, RemoteSlotId, RemoteSlotIdError};

/// Prefix a remote reader's display name carries, so a paired phone is
/// distinguishable from a USB reader in a slot list.
const REMOTE_DISPLAY_PREFIX: &str = "RefineID Remote ";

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
