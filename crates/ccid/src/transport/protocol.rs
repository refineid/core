// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! USB host transport trait, card protocol detection, and T=0/T=1 command preparation.

use alloc::vec::Vec;
use refineid_atr::Atr;

use crate::descriptor::CcidExchangeLevel;
use crate::error::CcidError;

/// USB Host Transport interface implemented by platform drivers (Android USB Host, libusb, etc.).
pub trait UsbHostTransport {
    /// Send data to Bulk-OUT endpoint.
    ///
    /// # Errors
    /// Returns `CcidError` on USB transmission failure or timeout.
    fn bulk_out(&mut self, endpoint: u8, data: &[u8], timeout_ms: u32) -> Result<usize, CcidError>;

    /// Receive data from Bulk-IN endpoint.
    ///
    /// # Errors
    /// Returns `CcidError` on USB reception failure or timeout.
    fn bulk_in(
        &mut self,
        endpoint: u8,
        buffer: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, CcidError>;

    /// Issue USB Control Transfer (used for CCID class-specific requests like ABORT).
    ///
    /// # Errors
    /// Returns `CcidError` on control transfer failure or timeout.
    fn control_transfer(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, CcidError>;
}

/// Smart card communication protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardProtocol {
    /// ISO/IEC 7816-3 T=0 (character / half-duplex byte transmission).
    T0,
    /// ISO/IEC 7816-3 T=1 (half-duplex block transmission).
    T1,
}

impl CardProtocol {
    /// Deduce protocol from parsed ATR.
    #[must_use]
    pub fn from_atr(atr: &Atr) -> Self {
        let has_t1 = atr
            .interface_groups()
            .iter()
            .any(|g| g.td().is_some_and(|td| td.protocol_indicator() == 1));
        if has_t1 { Self::T1 } else { Self::T0 }
    }
}

/// Convert one short ISO 7816 case-4 command into the case-3 command
/// CCID / PC-SC drivers expect for T=0. The card then announces the response
/// with 61xx, which continues with GET RESPONSE.
fn t0_case3_from_short_case4(apdu: &[u8]) -> Option<Vec<u8>> {
    const HEADER_AND_LC_BYTES: usize = 5;
    const TRAILING_LE_BYTES: usize = 1;

    let lc = usize::from(*apdu.get(4)?);
    if lc == 0 {
        return None;
    }
    let case4_len = HEADER_AND_LC_BYTES
        .checked_add(lc)?
        .checked_add(TRAILING_LE_BYTES)?;
    if apdu.len() != case4_len {
        return None;
    }
    Some(apdu[..apdu.len() - 1].to_vec())
}

/// Prepare outgoing command bytes according to card protocol and CCID exchange level.
///
/// Per USB-IF CCID Rev 1.1 §6.1.4:
/// - In TPDU and Character exchange modes, the host formats T=0 command headers (5-byte CLA, INS, P1, P2, P3).
///   Short Case-4 commands are converted to Case-3 headers for execution, with trailing data read via `GET RESPONSE`.
/// - T=1 in Character or TPDU mode requires transport-level block framing (NAD, PCB, LEN, EDC) and is
///   rejected with [`CcidError::UnsupportedProtocol`] unless APDU-level framing is provided by the reader.
pub(super) fn prepare_command_bytes(
    apdu: &[u8],
    protocol: CardProtocol,
    exchange_level: CcidExchangeLevel,
) -> Result<Vec<u8>, CcidError> {
    if (exchange_level == CcidExchangeLevel::Tpdu || exchange_level == CcidExchangeLevel::Character)
        && protocol == CardProtocol::T1
    {
        return Err(CcidError::UnsupportedProtocol);
    }
    if protocol == CardProtocol::T0
        && (exchange_level == CcidExchangeLevel::Tpdu
            || exchange_level == CcidExchangeLevel::Character)
        && let Some(case3) = t0_case3_from_short_case4(apdu)
    {
        return Ok(case3);
    }
    Ok(apdu.to_vec())
}
