// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Recheck the selected chip inside a local card transaction.

use super::CardPinError;
use refineid_apdu::CardTransport;
use refineid_pkcs15::{ChipSerial, Pkcs15Ops as _, TokenSerial};

/// Verifies that the card currently displayed to the operator matches the live
/// card serial.
///
/// # Errors
/// Returns [`CardPinError::CardSessionRevoked`] on mismatch.
pub fn ensure_serial(expected: &ChipSerial, live: &ChipSerial) -> Result<(), CardPinError> {
    if expected == live {
        return Ok(());
    }
    Err(CardPinError::CardSessionRevoked {
        reason: "the displayed card no longer matches the card in the reader".to_owned(),
    })
}

/// Compare the complete token identity before a credential command.
/// Different encodings can have identical display text.
///
/// # Errors
/// A changed or unreadable token revokes this session.
pub fn re_verify_session<T: CardTransport>(
    transport: &mut T,
    expected: &TokenSerial,
) -> Result<(), CardPinError> {
    let current = transport
        .read_token_info()
        .ok()
        .and_then(|token| token.into_serial());
    if current.as_ref() == Some(expected) {
        return Ok(());
    }
    Err(CardPinError::CardSessionRevoked {
        reason: "the selected token has changed or is no longer readable".into(),
    })
}

/// Read the chip's display serial inside a card transaction.
///
/// # Errors
/// A missing or unreadable serial cannot establish credential continuity.
pub fn live_chip_serial<T: CardTransport>(transport: &mut T) -> Result<ChipSerial, CardPinError> {
    transport
        .read_token_info()
        .ok()
        .and_then(|token| token.into_serial())
        .map(|serial| serial.rendered())
        .ok_or_else(|| CardPinError::CardSessionRevoked {
            reason: "card no longer publishes a readable EF.TokenInfo serial".into(),
        })
}
