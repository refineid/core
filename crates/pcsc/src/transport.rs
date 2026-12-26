// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! T=0 and T=1 APDU transport loop (`61xx` `GET RESPONSE` chaining, `6Cxx` wrong-Le
//! retry, and short case-4 adaptation) plus [`CardTransport`] implementations.

use pcsc::{Card, Protocol, Transaction};

pub(super) use refineid_apdu::continuation::EXTENDED_RESPONSE_DATA_MAX_BYTES;
use refineid_apdu::continuation::ResponseChain;
#[cfg(test)]
pub(super) use refineid_apdu::continuation::{MAX_GET_RESPONSE_CHUNKS, SW1_BYTES_AVAILABLE};
use refineid_apdu::{
    CardTransport, CommandApdu, CredentialCommand, ResponseApdu, StatusWord, TransportOutcome,
};

use crate::card::{PcscCard, PcscError};

/// Status word length in bytes (SW1 + SW2).
const STATUS_WORD_BYTES: usize = 2;
/// Full PC/SC receive buffer size: max extended response data plus SW1/SW2.
const EXTENDED_RESPONSE_BUFFER_BYTES: usize = EXTENDED_RESPONSE_DATA_MAX_BYTES + STATUS_WORD_BYTES;
/// Wrong Le on a replay-safe read.
pub(super) const SW1_WRONG_LE: u8 = 0x6C;

/// Convert one short ISO 7816 case-4 command into the case-3 command
/// Windows PC/SC accepts for T=0. The card then announces the response
/// with `61xx`, which [`run_t0_exchange`] continues with `GET RESPONSE`.
///
/// Returns `None` for case-1/2/3 commands and extended-length shapes.
pub(super) fn t0_case3_from_short_case4(apdu: &[u8]) -> Option<Vec<u8>> {
    const HEADER_AND_LC_BYTES: usize = 5;
    const CASE4_LC_OFFSET: usize = 4;
    const TRAILING_LE_BYTES: usize = 1;

    let lc = usize::from(*apdu.get(CASE4_LC_OFFSET)?);
    if lc == 0 {
        return None;
    }
    let case4_len = HEADER_AND_LC_BYTES
        .checked_add(lc)?
        .checked_add(TRAILING_LE_BYTES)?;
    if apdu.len() != case4_len {
        return None;
    }
    Some(apdu[..apdu.len() - TRAILING_LE_BYTES].to_vec())
}

/// The single low-level "send one C-APDU, receive its raw R-APDU"
/// primitive the T=0 transport loop drives.
pub(super) trait T0Transmitter {
    fn transmit<'buf>(
        &mut self,
        apdu: &[u8],
        buf: &'buf mut [u8],
    ) -> Result<&'buf [u8], TransmitBreak>;
}

/// Non-continuable result of one [`T0Transmitter::transmit`] call:
/// either a terminal [`TransportOutcome`] to hand straight back to
/// the caller, or a hard [`PcscError`].
pub(super) enum TransmitBreak {
    Outcome(TransportOutcome),
    Error(PcscError),
}

/// Production [`T0Transmitter`] over a live PC/SC transaction.
struct PcscTransmitter<'tx, 'card>(&'tx Transaction<'card>);

impl T0Transmitter for PcscTransmitter<'_, '_> {
    fn transmit<'buf>(
        &mut self,
        apdu: &[u8],
        buf: &'buf mut [u8],
    ) -> Result<&'buf [u8], TransmitBreak> {
        match self.0.transmit(apdu, buf) {
            Ok(response) => Ok(response),
            Err(pcsc::Error::NoSmartcard) => Err(TransmitBreak::Outcome(TransportOutcome::NoCard)),
            Err(pcsc::Error::RemovedCard) => {
                Err(TransmitBreak::Outcome(TransportOutcome::ReaderRemoved))
            }
            Err(pcsc::Error::ResetCard) => Err(TransmitBreak::Outcome(TransportOutcome::CardReset)),
            Err(e) => Err(TransmitBreak::Error(e.into())),
        }
    }
}

/// Drive one logical APDU exchange over `transmitter`, handling `SW=61xx`
/// `GET RESPONSE` chaining (inner loop bounded by progress plus the
/// [`EXTENDED_RESPONSE_DATA_MAX_BYTES`] ceiling).
pub(super) fn run_t0_exchange<T: T0Transmitter>(
    transmitter: &mut T,
    apdu_bytes: &[u8],
) -> Result<TransportOutcome, PcscError> {
    let mut recv_buf = vec![0_u8; EXTENDED_RESPONSE_BUFFER_BYTES];

    let response = match transmitter.transmit(apdu_bytes, &mut recv_buf) {
        Ok(response) => response,
        Err(TransmitBreak::Outcome(outcome)) => return Ok(outcome),
        Err(TransmitBreak::Error(e)) => return Err(e),
    };

    let Some((body, sw_bytes)) = response.split_last_chunk::<STATUS_WORD_BYTES>() else {
        return Ok(TransportOutcome::ProtocolDesync);
    };
    let [sw1, sw2] = *sw_bytes;

    let mut chain = ResponseChain::start(ResponseApdu {
        body: body.to_vec(),
        sw1,
        sw2,
    })
    .map_err(|error| PcscError::Transport(format!("GET RESPONSE: {error:?}")))?;
    loop {
        match chain {
            ResponseChain::Complete(response) => return Ok(TransportOutcome::Response(response)),
            ResponseChain::More(pending) => {
                let command = pending.command();
                let reply = match transmitter.transmit(command.as_bytes(), &mut recv_buf) {
                    Ok(response) => response,
                    Err(TransmitBreak::Outcome(outcome)) => return Ok(outcome),
                    Err(TransmitBreak::Error(error)) => return Err(error),
                };
                let Some((chunk, &[sw1, sw2])) = reply.split_last_chunk::<STATUS_WORD_BYTES>()
                else {
                    return Ok(TransportOutcome::ProtocolDesync);
                };
                chain = pending
                    .append(ResponseApdu {
                        body: chunk.to_vec(),
                        sw1,
                        sw2,
                    })
                    .map_err(|error| PcscError::Transport(format!("GET RESPONSE: {error:?}")))?;
            }
        }
    }
}

/// Begin a PC/SC transaction on `card`, mapping the card-state
/// failures to their [`TransportOutcome`] transitions.
fn begin_transaction(card: &mut Card) -> Result<Transaction<'_>, TransmitBreak> {
    match card.transaction() {
        Ok(tx) => Ok(tx),
        Err(pcsc::Error::NoSmartcard) => Err(TransmitBreak::Outcome(TransportOutcome::NoCard)),
        Err(pcsc::Error::RemovedCard) => {
            Err(TransmitBreak::Outcome(TransportOutcome::ReaderRemoved))
        }
        Err(pcsc::Error::ResetCard) => Err(TransmitBreak::Outcome(TransportOutcome::CardReset)),
        Err(e) => Err(TransmitBreak::Error(e.into())),
    }
}

/// The T=0 case-4 adaptation for `apdu`, when the active protocol
/// needs it.
fn t0_adaptation(protocol: Protocol, apdu: &[u8]) -> Option<Vec<u8>> {
    if protocol == Protocol::T0 {
        t0_case3_from_short_case4(apdu)
    } else {
        None
    }
}

/// One replay-safe exchange: the T=0 case-4 adaptation, the `61xx`
/// chain, and the single wrong-Le correction a case-2 builder
/// opted into.
pub(super) fn exchange_plain<T: T0Transmitter>(
    transmitter: &mut T,
    protocol: Protocol,
    command: &CommandApdu,
) -> Result<TransportOutcome, PcscError> {
    let t0_adapted = t0_adaptation(protocol, command.as_bytes());
    let bytes_to_send = t0_adapted.as_deref().unwrap_or_else(|| command.as_bytes());
    let outcome = run_t0_exchange(transmitter, bytes_to_send)?;

    if let TransportOutcome::Response(ref resp) = outcome
        && resp.sw1 == SW1_WRONG_LE
        && let Some(corrected) = command.corrected_wrong_le(resp.sw2)
    {
        let retry_t0 = t0_adaptation(protocol, corrected.as_bytes());
        let retry_bytes = retry_t0.as_deref().unwrap_or_else(|| corrected.as_bytes());
        return run_t0_exchange(transmitter, retry_bytes);
    }

    Ok(outcome)
}

/// One credential exchange: sent exactly once with the `61xx`
/// chain settled, never corrected and never resent.
pub(super) fn exchange_credential<T: T0Transmitter>(
    transmitter: &mut T,
    protocol: Protocol,
    command: CredentialCommand,
) -> Result<TransportOutcome, PcscError> {
    command.expose_wire(|wire| {
        let t0_adapted = t0_adaptation(protocol, wire).map(zeroize::Zeroizing::new);
        let bytes_to_send = t0_adapted.as_deref().map_or(wire, Vec::as_slice);
        run_t0_exchange(transmitter, bytes_to_send)
    })
}

/// Only a single, bodyless response can be a cold SELECT refusal.
/// A terminal status from GET RESPONSE or a length correction belongs
/// to that later command, even when the completed body is empty.
struct Standalone<'a, T> {
    inner: &'a mut T,
    sends: usize,
}

impl<T: T0Transmitter> T0Transmitter for Standalone<'_, T> {
    fn transmit<'buf>(
        &mut self,
        apdu: &[u8],
        buf: &'buf mut [u8],
    ) -> Result<&'buf [u8], TransmitBreak> {
        self.sends += 1;
        self.inner.transmit(apdu, buf)
    }
}

pub(super) fn exchange_standalone<T: T0Transmitter>(
    inner: &mut T,
    protocol: Protocol,
    command: &CommandApdu,
) -> Result<(TransportOutcome, Option<StatusWord>), PcscError> {
    let mut tx = Standalone { inner, sends: 0 };
    let outcome = exchange_plain(&mut tx, protocol, command)?;
    let direct = match &outcome {
        TransportOutcome::Response(reply) if tx.sends == 1 && reply.body.is_empty() => {
            Some(reply.status_word())
        }
        _ => None,
    };
    Ok((outcome, direct))
}

impl PcscCard {
    pub(crate) fn transmit_once(
        &mut self,
        command: &CommandApdu,
    ) -> Result<(TransportOutcome, Option<StatusWord>), PcscError> {
        let tx = match begin_transaction(&mut self.card) {
            Ok(tx) => tx,
            Err(TransmitBreak::Outcome(outcome)) => return Ok((outcome, None)),
            Err(TransmitBreak::Error(e)) => return Err(e),
        };
        let mut transmitter = PcscTransmitter(&tx);
        exchange_standalone(&mut transmitter, self.protocol, command)
    }
}

impl CardTransport for PcscCard {
    type Error = PcscError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        #[cfg(windows)]
        return self.transmit_first_or_next(command);
        #[cfg(not(windows))]
        self.transmit_once(command).map(|(outcome, _)| outcome)
    }

    /// Refused: a credential travels only inside
    /// [`PcscCard::pin_sequence`]. The command is consumed and its
    /// storage zeroizes.
    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err(PcscError::CredentialOutsideTransaction)
    }
}

/// A card inside one PC/SC transaction, handed to the body of
/// [`PcscCard::pin_sequence`].
///
/// This is the only transport on which a credential command
/// travels. It offers no reset and no way out of the transaction,
/// which ends with a card reset when the body returns.
pub struct PcscTransactionCard<'tx, 'card> {
    tx: &'tx Transaction<'card>,
    protocol: Protocol,
}

impl<'tx, 'card> PcscTransactionCard<'tx, 'card> {
    /// Wrap a borrowed PC/SC transaction and its active protocol.
    pub(super) const fn new(tx: &'tx Transaction<'card>, protocol: Protocol) -> Self {
        Self { tx, protocol }
    }
}

impl CardTransport for PcscTransactionCard<'_, '_> {
    type Error = PcscError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        let mut transmitter = PcscTransmitter(self.tx);
        exchange_plain(&mut transmitter, self.protocol, command)
    }

    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        let mut transmitter = PcscTransmitter(self.tx);
        exchange_credential(&mut transmitter, self.protocol, command)
    }
}

impl core::fmt::Debug for PcscTransactionCard<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PcscTransactionCard")
            .field("tx", &"<pcsc transaction>")
            .field("protocol", &self.protocol)
            .finish()
    }
}

/// A session that prevents another client from changing the current
/// application or selected file between public document reads.
pub trait DocumentSession: CardTransport + Sized {
    /// Borrowed for exactly one read transaction.
    type Channel<'a>: CardTransport<Error = Self::Error>;

    /// Consume the session and run one public read, without credential access.
    ///
    /// # Errors
    /// Returns an error if the session cannot start or finish the transaction.
    fn read_document<R>(self, body: impl FnOnce(Self::Channel<'_>) -> R) -> Result<R, Self::Error>;
}

/// A public document read cannot send a credential or retain the transaction.
pub struct PcscReadCard<'a>(PcscTransactionCard<'a, 'a>);

impl CardTransport for PcscReadCard<'_> {
    type Error = PcscError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        self.0.transmit(command)
    }

    fn transmit_credential(
        &mut self,
        _command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error> {
        Err(PcscError::CredentialOutsideTransaction)
    }
}

impl PcscReadCard<'_> {
    pub(super) const fn new<'a>(tx: &'a Transaction<'a>, protocol: Protocol) -> PcscReadCard<'a> {
        PcscReadCard(PcscTransactionCard::new(tx, protocol))
    }
}
