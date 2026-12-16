// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Card transport port.
//!
//! [`CardTransport`] is the boundary between the protocol layer and the
//! actual card-access mechanism (PC/SC, NFC, USB CCID, embedded HAL).
//! Adapters live in their own crates so the protocol layer stays unaware
//! of where the bytes are going. The port carries only typed commands:
//! there is no byte-slice transmit, so a builder-granted permission such
//! as the single wrong-Le correction survives to the adapter, and a
//! credential command cannot be smuggled through a generic path.

use crate::command::{CommandApdu, CredentialCommand};
use crate::status_word::StatusWord;

/// One card response: body plus the two status bytes.
///
/// `Debug` is redacted to the status word and the body length, never the
/// body bytes: a response body can carry recovered secrets -- the
/// PSO:DECIPHER plaintext, a secure-messaging-unwrapped payload -- so a
/// `{response:?}` in an adapter or a caller diagnostic must not spill them,
/// the same discipline the command direction keeps.
#[derive(Clone, PartialEq, Eq)]
pub struct ResponseApdu {
    /// Response data body, excluding SW1 and SW2. Empty for status-only
    /// responses.
    pub body: Vec<u8>,
    /// First status byte, per ISO 7816-4 section 5.1.3.
    pub sw1: u8,
    /// Second status byte, per ISO 7816-4 section 5.1.3.
    pub sw2: u8,
}

impl core::fmt::Debug for ResponseApdu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ResponseApdu")
            .field("sw1", &self.sw1)
            .field("sw2", &self.sw2)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl ResponseApdu {
    /// Decoded status word: the one accessor for the response status.
    /// Consumers match on the typed enum rather than compare raw bytes,
    /// and reach the raw value through [`StatusWord::as_u16`] when a
    /// diagnostic needs it.
    #[must_use]
    pub const fn status_word(&self) -> StatusWord {
        StatusWord::from_bytes(self.sw1, self.sw2)
    }

    /// `true` iff the status word is the success code.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.status_word().is_success()
    }
}

/// Transport-level state transitions and faults that matter above the
/// pure byte-moving layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportOutcome {
    /// A real APDU response; the pipeline matches on its status word and
    /// continues.
    Response(ResponseApdu),
    /// Card slot was sensed empty during the exchange.
    NoCard,
    /// Transport timed out with the card in an unknown state; the
    /// response may have landed before the timeout fired.
    TimeoutUnknownState,
    /// Card reset itself, warm or cold, during the exchange.
    CardReset,
    /// Protocol block or window state lost; subsequent frames cannot be
    /// interpreted.
    ProtocolDesync,
    /// Reader was unplugged or its session terminated.
    ReaderRemoved,
}

impl TransportOutcome {
    /// Drop the outcome wrapper if it carries a real APDU response;
    /// otherwise hand the outcome back for the caller's typed dispatch.
    ///
    /// # Errors
    ///
    /// Any non-response transport state.
    pub fn into_response(self) -> Result<ResponseApdu, Self> {
        match self {
            Self::Response(response) => Ok(response),
            other => Err(other),
        }
    }

    /// Project a non-response outcome to its [`TransportErrorKind`];
    /// `None` for the response variant.
    #[must_use]
    pub const fn kind(&self) -> Option<TransportErrorKind> {
        match self {
            Self::Response(_) => None,
            Self::NoCard => Some(TransportErrorKind::NoCard),
            Self::TimeoutUnknownState => Some(TransportErrorKind::TimeoutUnknownState),
            Self::CardReset => Some(TransportErrorKind::CardReset),
            Self::ProtocolDesync => Some(TransportErrorKind::ProtocolDesync),
            Self::ReaderRemoved => Some(TransportErrorKind::ReaderRemoved),
        }
    }
}

impl core::fmt::Display for TransportOutcome {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Response(response) => write!(
                f,
                "response {} body of {} bytes",
                response.status_word(),
                response.body.len()
            ),
            Self::NoCard => f.write_str("no card present"),
            Self::TimeoutUnknownState => f.write_str("transport timeout; card state unknown"),
            Self::CardReset => f.write_str("card reset during transport"),
            Self::ProtocolDesync => f.write_str("transport protocol desynchronised"),
            Self::ReaderRemoved => f.write_str("reader or card removed"),
        }
    }
}

/// Coarse classification for transport errors that are not already
/// represented as a [`TransportOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportErrorKind {
    /// Backend-specific error; the adapter's `Display` carries the
    /// detail.
    Backend,
    /// Card slot was sensed empty.
    NoCard,
    /// Transport timed out; card state unknown.
    TimeoutUnknownState,
    /// Card reset mid-exchange.
    CardReset,
    /// Protocol desync; block or window numbering corrupted.
    ProtocolDesync,
    /// Reader unplugged or session terminated.
    ReaderRemoved,
}

/// Adapter-specific transport errors classify themselves into a small
/// stable fault vocabulary so the use-case layer can match on a typed
/// kind rather than a substring of `Display`.
pub trait TransportErrorExt {
    /// Classify this error. The default is [`TransportErrorKind::Backend`];
    /// adapters with richer information override.
    fn kind(&self) -> TransportErrorKind {
        TransportErrorKind::Backend
    }
}

impl TransportErrorExt for String {}
impl TransportErrorExt for &'static str {}

/// Send-and-receive APDU primitive.
///
/// Adapters own the transport-level mechanics that never surface to the
/// protocol layer: response chaining, and at most one wrong-Le correction
/// obtained through [`CommandApdu::corrected_wrong_le`] -- the buffer
/// itself refuses further corrections.
///
/// The credential path is separate and consumed by value. An adapter
/// implementing [`CardTransport::transmit_credential`] must send the
/// exposed bytes exactly once: no retry on any status word or fault, no
/// correction, no re-sending of the credential buffer, no retention
/// beyond its send path, and no logging or tracing of the wire bytes.
/// It must still settle a chained response: a card may answer a
/// credential command with a "more data" status, and the adapter
/// fetches the remainder with follow-up commands that carry no
/// credential material. Scratch copies the backend requires must be
/// zeroized after the send.
pub trait CardTransport {
    /// Adapter-specific error type; `Display` for diagnostics and
    /// [`TransportErrorExt`] for the typed fault classifier.
    type Error: core::fmt::Debug + core::fmt::Display + TransportErrorExt;

    /// Synchronously transmit a replay-safe command and return either a
    /// concrete response or a transport-level state transition.
    ///
    /// # Errors
    ///
    /// Transport-specific failures other than the [`TransportOutcome`]
    /// state transitions.
    fn transmit(&mut self, command: &CommandApdu) -> Result<TransportOutcome, Self::Error>;

    /// Synchronously transmit a credential command exactly once,
    /// consuming it. See the trait documentation for the adapter
    /// obligations on this path.
    ///
    /// # Errors
    ///
    /// Transport-specific failures other than the [`TransportOutcome`]
    /// state transitions. A failure consumes the command; the caller
    /// rebuilds from the validated credential type if the user retries.
    fn transmit_credential(
        &mut self,
        command: CredentialCommand,
    ) -> Result<TransportOutcome, Self::Error>;
}

#[cfg(test)]
mod tests;
