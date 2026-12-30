// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! eMRTD application selection.

use refineid_apdu::iso7816::SelectByAidNoFci;
use refineid_apdu::{ApduClass, CardTransport, CommandApdu, CommandHeader, TransportOutcome};

use crate::error::EmrtdError;

/// Length of the eMRTD AID in bytes.
pub const EMRTD_AID_LEN: usize = 7;

/// Applet Application Identifier (AID) per ICAO 9303-11 section 4.1.2.
pub const EMRTD_APPLET_AID: [u8; EMRTD_AID_LEN] = [0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01];

/// Transmits a `SELECT` APDU for the ICAO 9303 eMRTD application.
///
/// # Errors
///
/// Returns an [`EmrtdError`] on transport failures or if the card refuses selection.
pub fn select_emrtd_application<T: CardTransport + ?Sized>(
    transport: &mut T,
) -> Result<(), EmrtdError<T::Error>> {
    let header = CommandHeader {
        class: ApduClass::Plain,
        instruction: SelectByAidNoFci::INS,
        p1: SelectByAidNoFci::P1,
        p2: SelectByAidNoFci::P2,
    };
    let command = CommandApdu::case_3(header, &EMRTD_APPLET_AID).map_err(EmrtdError::Command)?;
    let outcome = transport
        .transmit(&command)
        .map_err(EmrtdError::Transport)?;
    match outcome {
        TransportOutcome::Response(response) => {
            if response.is_ok() {
                Ok(())
            } else {
                Err(EmrtdError::Status {
                    operation: "SELECT eMRTD application",
                    sw: response.status_word(),
                })
            }
        }
        non_response => Err(EmrtdError::from(non_response)),
    }
}
