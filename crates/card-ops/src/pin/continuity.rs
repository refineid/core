// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Recheck the selected chip inside a local card transaction.

use super::CardPinError;
use refineid_apdu::CardTransport;
use refineid_pkcs15::{ChipSerial, Pkcs15Ops as _, render_chip_serial};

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

/// Re-verifies the bound card session by re-reading `EF.TokenInfo` and
/// checking that the physical card's [`ChipSerial`] still matches
/// `bound_serial`.
///
/// # Errors
/// Returns [`CardPinError::CardSessionRevoked`] on any divergence or read
/// failure.
pub fn re_verify_session<T: CardTransport>(
    transport: &mut T,
    bound_serial: &ChipSerial,
) -> Result<(), CardPinError> {
    ensure_serial(bound_serial, &live_chip_serial(transport)?)
}

/// Read the full chip identity inside an existing card transaction.
///
/// # Errors
/// A missing or unreadable serial cannot establish credential continuity.
pub fn live_chip_serial<T: CardTransport>(transport: &mut T) -> Result<ChipSerial, CardPinError> {
    let token = transport
        .read_token_info()
        .map_err(|e| CardPinError::CardSessionRevoked {
            reason: format!("re-read EF.TokenInfo failed: {e}"),
        })?;
    let now_serial =
        token
            .serial_number_hex()
            .cloned()
            .ok_or_else(|| CardPinError::CardSessionRevoked {
                reason: "card no longer publishes EF.TokenInfo serial".to_owned(),
            })?;
    let current_full = render_chip_serial(now_serial);
    if current_full.as_str().is_empty() {
        return Err(CardPinError::CardSessionRevoked {
            reason: "empty chip serial".to_owned(),
        });
    }
    Ok(current_full)
}
