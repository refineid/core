// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Personal FINEID profiles on a PC/SC proximity interface.
//! A profile selects a reader path. Only PACE and the protected chip
//! identity can establish which card is present.

use super::{FineidCardModel, tables};
use crate::{Atr, Convention};

/// Known Finnish citizen NFC interfaces. Excludes contact, passport,
/// organizational and unrecognized presentations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CitizenNfc {
    /// S4-1 v3.1.
    Gemalto,
    /// S4-1 v4.0, first chip revision.
    ThalesRev1,
    /// S4-1 v4.0, second chip revision.
    ThalesRev2,
}

impl CitizenNfc {
    /// Every profile with a PC/SC registration.
    pub const ALL: &'static [Self] = &[Self::Gemalto, Self::ThalesRev1, Self::ThalesRev2];

    /// Match the contactless envelope and the complete published or
    /// observed history. The ATR parser has already checked the checksum.
    #[must_use]
    pub fn from_atr(atr: &Atr) -> Option<Self> {
        if !atr.has_contactless_envelope() {
            return None;
        }
        Self::ALL
            .iter()
            .copied()
            .find(|profile| profile.history() == atr.historical_bytes().as_bytes())
    }

    /// The chip family shared with the contact interface.
    #[must_use]
    pub const fn model(self) -> FineidCardModel {
        match self {
            Self::Gemalto => FineidCardModel::GemaltoMultiAppV4_2,
            Self::ThalesRev1 | Self::ThalesRev2 => FineidCardModel::ThalesMultiAppV5_0,
        }
    }

    // These citizen cards share their historical field across interfaces.
    // The contact prefix is TS, T0, TA1, TB1, TC1 (T=0, no TCK).
    const fn history(self) -> &'static [u8] {
        let contact = match self {
            Self::Gemalto => tables::GEMALTO_MULTIAPP_V4_2_CONTACT_ATR,
            Self::ThalesRev1 => tables::THALES_MULTIAPP_V5_0_REV_1_0_CONTACT_ATR,
            Self::ThalesRev2 => tables::THALES_MULTIAPP_V5_0_REV_2_0_CONTACT_ATR,
        };
        let (_, history) = contact.split_at(CONTACT_HEADER);
        history
    }

    /// Exact machine registration bytes, including TCK. Never use as a serial.
    #[must_use]
    pub const fn pcsc_atr(self) -> [u8; RESPONSE_LEN] {
        let mut bytes = [0; RESPONSE_LEN];
        let (header, rest) = bytes.split_at_mut(HEADER.len());
        header.copy_from_slice(HEADER);
        let (history, _) = rest.split_at_mut(HISTORY);
        history.copy_from_slice(self.history());
        // ISO 7816-3 §8.2.5 excludes TS from the checksum.
        let mut i = 1;
        while i < CHECK_INDEX {
            bytes[CHECK_INDEX] ^= bytes[i];
            i += 1;
        }
        bytes
    }
}

const CONTACT_HEADER: usize = 5;
const HISTORY: usize = 15;
// PC/SC ISO 14443-4: TS, T0 (TD1 + K), TD1 (TD2), TD2 (T=1).
const HEADER: &[u8] = &[Convention::Direct.as_ts(), 0x8f, 0x80, 0x01];
const CHECK_INDEX: usize = HEADER.len() + HISTORY;
const RESPONSE_LEN: usize = CHECK_INDEX + 1;
