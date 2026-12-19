// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Reader-backend abstraction unifying production PC/SC transactions and
//! deterministic mock-transport tests.

use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, TransportErrorExt, TransportOutcome,
};
use refineid_atr::{Atr, AtrError};
use refineid_pcsc::{PcscBackend, PcscCard, PcscError, ReaderAccessCap, ReaderBackend, ReaderId};

use crate::pin::CardPinError;

/// Connected card session capable of reporting its Answer-to-Reset and
/// resetting the card back to its post-ATR state.
pub trait CardSessionTransport: CardTransport {
    /// Parses the card's Answer-to-Reset bytes captured at connect time.
    ///
    /// # Errors
    /// Returns [`AtrError`] when the ATR structure or checksum is invalid.
    fn atr(&self) -> Result<Atr, AtrError>;

    /// Resets the card back to its post-ATR state, clearing any active PACE
    /// secure-messaging channel or verified security state.
    ///
    /// # Errors
    /// Returns [`CardTransport::Error`] when the reset fails.
    fn reset(&mut self) -> Result<(), Self::Error>;
}

impl CardSessionTransport for PcscCard {
    fn atr(&self) -> Result<Atr, AtrError> {
        PcscCard::atr(self)
    }

    fn reset(&mut self) -> Result<(), Self::Error> {
        PcscCard::reset(self)
    }
}

/// Sized [`CardTransport`] wrapper handed to closures inside
/// [`CardOpsBackend::run_pin_sequence`].
///
/// Wrapping a mutable trait object in a concrete `Sized` type lets every
/// `refineid-auth` and `refineid-pkcs15` extension trait run directly on the
/// transactional transport while keeping the backend trait object-free on the
/// outer surface and free of `unsafe`.
pub struct PinSequenceTransport<'a, E> {
    inner: &'a mut dyn CardTransport<Error = E>,
}

impl<'a, E> PinSequenceTransport<'a, E> {
    /// Wraps a transactional [`CardTransport`] for one PIN sequence.
    pub fn new(inner: &'a mut dyn CardTransport<Error = E>) -> Self {
        Self { inner }
    }

    /// Re-borrows the underlying transactional transport for nested wrappers
    /// such as [`refineid_pace::SmTransport`].
    pub fn reborrow(&mut self) -> PinSequenceTransport<'_, E> {
        PinSequenceTransport { inner: self.inner }
    }
}

impl<E: core::fmt::Debug + core::fmt::Display + TransportErrorExt> CardTransport
    for PinSequenceTransport<'_, E>
{
    type Error = E;

    fn transmit(&mut self, apdu: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.inner.transmit(apdu)
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        self.inner.transmit_credential(command)
    }
}

/// Reader backend capable of card inspection (ATR, read sessions, contactless
/// power resets) and transactional PIN-bearing command sequences.
pub trait CardOpsBackend:
    ReaderBackend<Transport: CardSessionTransport, Error: TransportErrorExt>
{
    /// Runs `body` inside one exclusive card transaction on `reader` that
    /// resets the card on every path out of `body`.
    ///
    /// Credential commands travel exclusively through the transport passed to
    /// `body`.
    ///
    /// # Errors
    /// Returns [`ReaderBackend::Error`] if connecting, beginning the transaction, or
    /// ending it with a card reset fails.
    fn run_pin_sequence<R>(
        &self,
        reader: &ReaderId,
        body: impl FnOnce(&mut PinSequenceTransport<'_, Self::Error>) -> R,
    ) -> Result<R, Self::Error>;

    /// Maps a backend error onto [`CardPinError`].
    ///
    /// [`PcscBackend`] overrides this to preserve [`CardPinError::Pcsc`].
    fn map_error(error: Self::Error) -> CardPinError {
        CardPinError::Transport(format!("{error}"))
    }
}

impl CardOpsBackend for PcscBackend {
    fn run_pin_sequence<R>(
        &self,
        reader: &ReaderId,
        body: impl FnOnce(&mut PinSequenceTransport<'_, Self::Error>) -> R,
    ) -> Result<R, Self::Error> {
        let card = self.open_exclusive(reader, ReaderAccessCap::PinSequence)?;
        card.pin_sequence(|mut tx| {
            let mut wrapped = PinSequenceTransport::new(&mut tx);
            body(&mut wrapped)
        })
    }

    fn map_error(error: PcscError) -> CardPinError {
        CardPinError::Pcsc(error)
    }
}
