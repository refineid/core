// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A synthetic organizational card for the tests of the crates layered
//! on the secure channel. Test-only: never enabled by a production
//! build.
//!
//! [`OrganizationalCard`] answers a real [`crate::run_pace`] honestly
//! over NIST P-384 -- the suite the organizational card's EF.CardAccess
//! leads with -- and then plays the card side of secure messaging: it
//! authenticates and decrypts every protected command, records the plain
//! command it carried, and answers it with the next scripted plain
//! response, protected. So a test drives the real terminal handshake and
//! the real channel and asserts the plain wire the card received.
//!
//! The emulator mints no session and no password proof; only the
//! terminal's own handshake does.

#![allow(
    clippy::expect_used,
    reason = "testkit-only card emulator; panics on invalid synthetic fixture"
)]

mod channel;
mod fixture;
mod handshake;

use std::collections::VecDeque;

use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord, TransportOutcome,
};

use self::channel::Channel;
pub use self::fixture::organizational_card_access;
use self::handshake::HandshakeState;

/// Exchange index of the opening `MSE:Set AT`.
const EXCHANGE_MSE: usize = 0;
/// Exchange index of the encrypted-nonce round.
const EXCHANGE_NONCE: usize = 1;
/// Exchange index of the mapping round.
const EXCHANGE_MAPPING: usize = 2;
/// Exchange index of the key-agreement round.
const EXCHANGE_KEY_AGREEMENT: usize = 3;
/// Exchange index of the mutual-authentication round.
const EXCHANGE_TOKENS: usize = 4;

/// A synthetic organizational card that runs PACE with one password and
/// then answers protected commands from a script.
pub struct OrganizationalCard {
    handshake: HandshakeState,
    exchanges: usize,
    channel: Option<Channel>,
    answers: VecDeque<ResponseApdu>,
    protected_commands: Vec<Vec<u8>>,
    credential_commands: usize,
    mse_status: StatusWord,
}

impl OrganizationalCard {
    /// A card whose PACE password is `password` -- ASCII digits, the
    /// character string the card derives the nonce key from (BSI
    /// TR-03110-3 table 5) -- under `password_reference`, and which
    /// answers the protected commands after the handshake with `answers`,
    /// in order.
    ///
    /// # Panics
    ///
    /// When the fixed card access names no generic-mapping suite, a
    /// defect in the fixture.
    #[must_use]
    pub fn new(password_reference: u8, password: &[u8], answers: Vec<ResponseApdu>) -> Self {
        let suite = organizational_card_access()
            .generic_mapping_suite()
            .expect("the fixture lists the P-384 generic suite");
        Self {
            handshake: HandshakeState::new(suite, password_reference, password),
            exchanges: 0,
            channel: None,
            answers: answers.into(),
            protected_commands: Vec::new(),
            credential_commands: 0,
            mse_status: StatusWord::Success,
        }
    }

    /// The same card answering `MSE:Set AT` with `status` in place of
    /// success: a counter, which BSI TR-03110-3 section B.14.1 reports
    /// for a PIN or PUK below its initial tries.
    #[must_use]
    pub const fn answering_mse_with(mut self, status: StatusWord) -> Self {
        self.mse_status = status;
        self
    }

    /// Every plain command the card recovered from the protected
    /// channel, in order, credential commands included.
    #[must_use]
    pub fn protected_commands(&self) -> &[Vec<u8>] {
        &self.protected_commands
    }

    /// How many commands arrived on the credential path.
    #[must_use]
    pub const fn credential_commands(&self) -> usize {
        self.credential_commands
    }

    /// How many scripted answers are still unused.
    #[must_use]
    pub fn answers_left(&self) -> usize {
        self.answers.len()
    }

    /// Authenticate and recover the plain command from a protected APDU.
    pub(crate) fn unwrap_command(&mut self, wire: &[u8]) -> Result<Vec<u8>, String> {
        let channel = self
            .channel
            .as_mut()
            .ok_or_else(|| "protected command before the handshake".to_owned())?;
        channel.unwrap_command(wire)
    }

    /// Protect one plain answer for the terminal.
    pub(crate) fn wrap_response(&mut self, answer: &ResponseApdu) -> Result<ResponseApdu, String> {
        let channel = self
            .channel
            .as_mut()
            .ok_or_else(|| "protected answer before the handshake".to_owned())?;
        channel.wrap_response(answer)
    }

    /// Rotate the emulated card's SM channel keys (for Chip Authentication tests).
    #[cfg(test)]
    pub(crate) fn rekey_channel(&mut self, shared_secret: &[u8]) {
        self.channel = Some(Channel::from_shared_secret(shared_secret));
    }

    /// Whether the PACE handshake has completed and SM is active.
    #[cfg(test)]
    pub(crate) fn has_channel(&self) -> bool {
        self.channel.is_some() && self.exchanges > EXCHANGE_TOKENS
    }

    /// Recover, record and answer one protected command.
    fn protected(&mut self, wire: &[u8]) -> Result<TransportOutcome, String> {
        let plain = self.unwrap_command(wire)?;
        self.protected_commands.push(plain);
        let answer = self
            .answers
            .pop_front()
            .ok_or_else(|| "the script has no answer left".to_owned())?;
        Ok(TransportOutcome::Response(self.wrap_response(&answer)?))
    }
}

impl CardTransport for OrganizationalCard {
    type Error = String;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        if self.exchanges == EXCHANGE_MSE && self.handshake.is_partner_probe(command)? {
            return Ok(TransportOutcome::Response(channel::success(Vec::new())));
        }
        let index = self.exchanges;
        self.exchanges = self.exchanges.saturating_add(1);
        match index {
            EXCHANGE_MSE => {
                if command.as_bytes() != self.handshake.expected_mse()?.as_slice() {
                    return Err("unexpected MSE:Set AT".to_owned());
                }
                let [sw1, sw2] = self.mse_status.as_u16().to_be_bytes();
                Ok(TransportOutcome::Response(ResponseApdu {
                    body: Vec::new(),
                    sw1,
                    sw2,
                }))
            }
            EXCHANGE_NONCE => self.handshake.encrypted_nonce(),
            EXCHANGE_MAPPING => self.handshake.map(command),
            EXCHANGE_KEY_AGREEMENT => {
                let (answer, channel) = self.handshake.agree(command)?;
                self.channel = Some(channel);
                Ok(answer)
            }
            EXCHANGE_TOKENS => self.handshake.authenticate(command),
            _ => self.protected(command.as_bytes()),
        }
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        self.credential_commands = self.credential_commands.saturating_add(1);
        let wire = command.expose_wire(<[u8]>::to_vec);
        self.protected(&wire)
    }
}
