// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! T=0 APDU transport loop (`61xx` `GET RESPONSE` chaining, `6Cxx` wrong-Le
//! retry, and short case-4 adaptation) plus [`CardTransport`] implementations.

use pcsc::{Card, Protocol, Transaction};

use refineid_apdu::iso7816::GetResponse;
use refineid_apdu::{
    ApduClass, CardTransport, CommandApdu, CredentialCommand, ResponseApdu, TransportOutcome,
};

use crate::card::{PcscCard, PcscError};

/// Receive-buffer size for one PC/SC `transmit` call: the ISO 7816-4
/// extended-length APDU max response data field (`2^16` bytes, §5.3.2)
/// plus the 2 trailing status bytes (SW1, SW2). Allocated on the heap so
/// transmitting a max-length response cannot stack-bust on embedded targets.
pub(super) const EXTENDED_RESPONSE_DATA_MAX_BYTES: usize = 1 << 16;
/// Status word length in bytes (SW1 + SW2).
const STATUS_WORD_BYTES: usize = 2;
/// Full PC/SC receive buffer size: max extended response data plus SW1/SW2.
const EXTENDED_RESPONSE_BUFFER_BYTES: usize = EXTENDED_RESPONSE_DATA_MAX_BYTES + STATUS_WORD_BYTES;
/// Maximum number of `61xx` `GET RESPONSE` chaining iterations permitted for
/// a single logical APDU exchange, preventing a misbehaving card from
/// looping indefinitely with 1-byte chunks.
pub(super) const MAX_GET_RESPONSE_CHUNKS: usize = 256;

/// ISO 7816-3 T=0 procedure-byte `SW1` prefixes the transport loop
/// acts on. `61xx` -- more response bytes available; drive
/// `GET RESPONSE` with `SW2` as `Le`. `6Cxx` -- wrong `Le`; resend
/// the same command with `SW2` as the corrected `Le`. Every other
/// `SW1` is terminal and handed back to the caller.
pub(super) const SW1_BYTES_AVAILABLE: u8 = 0x61;
/// See [`SW1_BYTES_AVAILABLE`]: `6Cxx` wrong-`Le` retry prefix.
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
    let mut chain_buf = vec![0_u8; EXTENDED_RESPONSE_BUFFER_BYTES];

    let response = match transmitter.transmit(apdu_bytes, &mut recv_buf) {
        Ok(response) => response,
        Err(TransmitBreak::Outcome(outcome)) => return Ok(outcome),
        Err(TransmitBreak::Error(e)) => return Err(e),
    };

    let Some((body, sw_bytes)) = response.split_last_chunk::<STATUS_WORD_BYTES>() else {
        return Ok(TransportOutcome::ProtocolDesync);
    };
    let [sw1, sw2] = *sw_bytes;

    if sw1 == SW1_BYTES_AVAILABLE {
        let mut combined: Vec<u8> = body.to_vec();
        let mut next_le = sw2;
        let mut chained_sw1: u8;
        let mut chained_sw2: u8;
        let mut iterations: usize = 0;
        loop {
            if iterations >= MAX_GET_RESPONSE_CHUNKS {
                return Err(PcscError::Transport(
                    "61xx GET RESPONSE chain exceeded iteration ceiling".into(),
                ));
            }
            iterations = iterations.saturating_add(1);
            let get_resp = GetResponse {
                class: ApduClass::Plain,
                le: next_le,
            }
            .into_apdu();
            let chain_resp = match transmitter.transmit(get_resp.as_bytes(), &mut chain_buf) {
                Ok(response) => response,
                Err(TransmitBreak::Outcome(outcome)) => return Ok(outcome),
                Err(TransmitBreak::Error(e)) => return Err(e),
            };
            let Some((chain_body, chain_sw)) = chain_resp.split_last_chunk::<STATUS_WORD_BYTES>()
            else {
                return Ok(TransportOutcome::ProtocolDesync);
            };
            let progressed = !chain_body.is_empty();
            let Some(next_len) = combined.len().checked_add(chain_body.len()) else {
                return Err(PcscError::Transport(
                    "61xx GET RESPONSE chain exceeded 64 KiB".into(),
                ));
            };
            if next_len > EXTENDED_RESPONSE_DATA_MAX_BYTES {
                return Err(PcscError::Transport(
                    "61xx GET RESPONSE chain exceeded 64 KiB".into(),
                ));
            }
            combined.extend_from_slice(chain_body);
            chained_sw1 = chain_sw[0];
            chained_sw2 = chain_sw[1];
            if chained_sw1 == SW1_BYTES_AVAILABLE {
                if !progressed {
                    return Err(PcscError::Transport(
                        "card signalled 61xx but returned no bytes (stalled chain)".into(),
                    ));
                }
                next_le = chained_sw2;
                continue;
            }
            break;
        }
        return Ok(TransportOutcome::Response(ResponseApdu {
            body: combined,
            sw1: chained_sw1,
            sw2: chained_sw2,
        }));
    }

    Ok(TransportOutcome::Response(ResponseApdu {
        body: body.to_vec(),
        sw1,
        sw2,
    }))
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

impl PcscCard {
    pub(crate) fn transmit_once(
        &mut self,
        command: &CommandApdu,
    ) -> Result<TransportOutcome, PcscError> {
        let tx = match begin_transaction(&mut self.card) {
            Ok(tx) => tx,
            Err(TransmitBreak::Outcome(outcome)) => return Ok(outcome),
            Err(TransmitBreak::Error(e)) => return Err(e),
        };
        let mut transmitter = PcscTransmitter(&tx);
        exchange_plain(&mut transmitter, self.protocol, command)
    }
}

impl CardTransport for PcscCard {
    type Error = PcscError;

    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error> {
        #[cfg(windows)]
        return self.transmit_first_or_next(command);
        #[cfg(not(windows))]
        self.transmit_once(command)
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
