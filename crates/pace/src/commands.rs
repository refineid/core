// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The two ISO 7816-4 commands the PACE handshake issues.
//!
//! `MSE:Set AT` opens the handshake, carrying the mechanism, password
//! reference, and domain parameter. `GENERAL AUTHENTICATE` runs the four
//! authentication rounds; the first three set the command-chaining
//! class, the last does not. Both carry no credential material, so they
//! are ordinary replay-safe commands.

use refineid_apdu::{ApduClass, CommandApdu, CommandDataError, CommandHeader};

/// `MANAGE SECURITY ENVIRONMENT` instruction. ISO/IEC 7816-4 MANAGE SECURITY ENVIRONMENT.
pub(crate) const MSE_INS: u8 = 0x22;
/// P1 for `MSE:Set` used to configure verification. ISO/IEC 7816-4 MANAGE SECURITY ENVIRONMENT.
pub(crate) const MSE_P1_SET_AT: u8 = 0xC1;
/// P2 selecting the authentication template. ISO/IEC 7816-4 MANAGE SECURITY ENVIRONMENT.
pub(crate) const MSE_P2_AUTH_TEMPLATE: u8 = 0xA4;

/// `GENERAL AUTHENTICATE` instruction. ISO/IEC 7816-4 GENERAL AUTHENTICATE.
const GA_INS: u8 = 0x86;
/// P1 for `GENERAL AUTHENTICATE`. ISO/IEC 7816-4 GENERAL AUTHENTICATE.
const GA_P1: u8 = 0x00;
/// P2 for `GENERAL AUTHENTICATE`. ISO/IEC 7816-4 GENERAL AUTHENTICATE.
const GA_P2: u8 = 0x00;
/// Le requesting every available response byte.
const GA_LE_ANY: u8 = 0x00;

/// `MSE:Set AT`, the PACE opening command. The data field is the
/// pre-assembled BER-TLV mechanism, password-reference, and domain
/// objects.
#[derive(Debug, Clone)]
pub struct MseSetAt {
    /// Pre-assembled BER-TLV data field.
    pub data: Vec<u8>,
}

impl MseSetAt {
    /// Serialise into a case-3 command APDU.
    ///
    /// # Errors
    ///
    /// [`CommandDataError`] when the data field is empty or exceeds the
    /// short-form capacity.
    pub fn into_apdu(self) -> Result<CommandApdu, CommandDataError> {
        CommandApdu::case_3(
            CommandHeader {
                class: ApduClass::Plain,
                instruction: MSE_INS,
                p1: MSE_P1_SET_AT,
                p2: MSE_P2_AUTH_TEMPLATE,
            },
            &self.data,
        )
    }
}

/// `GENERAL AUTHENTICATE`, carrying a step-specific payload wrapped in
/// the dynamic-authentication-data template.
#[derive(Debug, Clone)]
pub struct GeneralAuthenticate {
    /// `true` for the chained rounds, `false` for the final round.
    pub chain: bool,
    /// The dynamic-authentication-data payload.
    pub payload: Vec<u8>,
}

impl GeneralAuthenticate {
    /// Serialise into a case-4 command APDU.
    ///
    /// # Errors
    ///
    /// [`CommandDataError`] when the payload is empty or exceeds the
    /// short-form capacity.
    pub fn into_apdu(self) -> Result<CommandApdu, CommandDataError> {
        let class = if self.chain {
            ApduClass::ChainedFirst
        } else {
            ApduClass::Plain
        };
        CommandApdu::case_4(
            CommandHeader {
                class,
                instruction: GA_INS,
                p1: GA_P1,
                p2: GA_P2,
            },
            &self.payload,
            GA_LE_ANY,
        )
    }
}

#[cfg(test)]
mod tests;
