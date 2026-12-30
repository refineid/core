// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! PC/SC context establishment, card connection, error mapping, and
//! [`PcscCard`] session lifecycle.

use alloc::ffi::CString;

use pcsc::{Card, Context, Disposition, Protocol, Protocols, Scope, ShareMode};

use refineid_apdu::{TransportErrorExt, TransportErrorKind};
use refineid_atr::{Atr, AtrError};

use crate::reader::ReaderAccessCap;
use crate::transport::PcscTransactionCard;

#[cfg(windows)]
mod startup;

/// Buffer capacity for `SCardListReaders` multi-string output.
const READER_LIST_BUFFER_BYTES: usize = 4096;
/// Buffer capacity for `SCardStatus` reader-names output.
const STATUS_NAMES_BUFFER_BYTES: usize = 256;

/// PC/SC adapter errors.
#[derive(Debug)]
pub enum PcscError {
    /// Underlying `pcsc` crate error (`SCardConnect` /
    /// `SCardTransmit` / `SCardGetStatusChange` / ...).
    Pcsc(pcsc::Error),
    /// Transport-layer logic error with no direct `pcsc::Error`
    /// counterpart (response shorter than 2 bytes, retry-loop
    /// ceiling exceeded, etc.).
    Transport(String),
    /// A credential command was offered outside a PIN-sequence
    /// transaction. Credentials travel only inside
    /// [`PcscCard::pin_sequence`].
    CredentialOutsideTransaction,
    /// [`PcscCard::pin_sequence`] was asked of a session opened
    /// for card-public reads.
    NotAPinSession,
}

impl From<pcsc::Error> for PcscError {
    fn from(e: pcsc::Error) -> Self {
        Self::Pcsc(e)
    }
}

impl core::fmt::Display for PcscError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Pcsc(e) => write!(f, "PCSC: {e}"),
            Self::Transport(s) => write!(f, "PCSC transport: {s}"),
            Self::CredentialOutsideTransaction => {
                f.write_str("PCSC: credential command outside a PIN-sequence transaction")
            }
            Self::NotAPinSession => f.write_str("PCSC: PIN sequence on a read-only session"),
        }
    }
}

impl core::error::Error for PcscError {}

impl TransportErrorExt for PcscError {
    fn kind(&self) -> TransportErrorKind {
        match self {
            Self::Pcsc(pcsc::Error::NoSmartcard) => TransportErrorKind::NoCard,
            Self::Pcsc(pcsc::Error::RemovedCard) => TransportErrorKind::ReaderRemoved,
            Self::Pcsc(pcsc::Error::ResetCard) => TransportErrorKind::CardReset,
            Self::Transport(_)
            | Self::Pcsc(_)
            | Self::CredentialOutsideTransaction
            | Self::NotAPinSession => TransportErrorKind::Backend,
        }
    }
}

/// Establish a fresh PC/SC user-scope context.
///
/// # Errors
/// PC/SC service unavailable or platform-level failure.
pub fn establish_context() -> Result<Context, PcscError> {
    Ok(Context::establish(Scope::User)?)
}

/// Enumerate reader names. Returns an empty `Vec` when no
/// readers are connected (rather than the `NoReadersAvailable`
/// PC/SC error), so callers can treat "no readers" as a normal
/// empty-state.
///
/// # Errors
/// PC/SC service errors other than `NoReadersAvailable`.
pub(crate) fn list_readers(ctx: &Context) -> Result<Vec<String>, PcscError> {
    let mut buffer = [0_u8; READER_LIST_BUFFER_BYTES];
    let readers = match ctx.list_readers(&mut buffer) {
        Ok(it) => it,
        Err(pcsc::Error::NoReadersAvailable) => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    Ok(readers
        .filter(|name| {
            !name
                .to_str()
                .is_ok_and(crate::ReaderStatus::is_internal_slot)
        })
        .map(|r| r.to_string_lossy().into_owned())
        .collect())
}

/// Connect to a card on `cstr`, falling back to single-protocol
/// offers if multi-protocol negotiation fails.
///
/// The multi-protocol mask (`Protocols::ANY`) is offered first,
/// the normal desktop path. A no-name "Generic EMV Smartcard
/// Reader" (field-observed 2026-08-12) botches that negotiation
/// and reports the card unresponsive, yet connects cleanly when
/// offered one protocol at a time -- so on exactly the
/// `UnresponsiveCard` failure the connect is retried with T=0
/// then T=1 before giving up. `Ok(None)` means the slot is empty.
pub(super) fn connect_resilient(ctx: &Context, cstr: &CString) -> Result<Option<Card>, PcscError> {
    for protocols in [Protocols::ANY, Protocols::T0, Protocols::T1] {
        match ctx.connect(cstr, ShareMode::Shared, protocols) {
            Ok(card) => return Ok(Some(card)),
            Err(pcsc::Error::NoSmartcard | pcsc::Error::RemovedCard) => return Ok(None),
            // Fall through to the next, narrower protocol offer
            // only on the unresponsive-reset failure the flaky
            // firmware raises.
            Err(pcsc::Error::UnresponsiveCard) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(PcscError::Pcsc(pcsc::Error::UnresponsiveCard))
}

/// Open a card on `reader` in shared mode, for `access`.
///
/// Returns `Ok(Some(_))` when a card is present, `Ok(None)`
/// when the reader is empty / just removed. Callers translate
/// `None` into "slot present, token absent".
///
/// The connection is shared with PC/SC's normal arbitration.
/// Every replay-safe APDU runs inside its own transaction; a
/// PIN sequence runs inside one transaction for all of its
/// commands (see [`PcscCard::pin_sequence`]).
///
/// # Errors
/// Reader name has interior NUL, PC/SC connect failure other
/// than "no card present", or status query failure.
pub(crate) fn connect(
    ctx: &Context,
    reader: &str,
    access: ReaderAccessCap,
) -> Result<Option<PcscCard>, PcscError> {
    let cstr = CString::new(reader)
        .map_err(|e| PcscError::Transport(format!("reader name has interior NUL: {e}")))?;
    let card = match connect_resilient(ctx, &cstr) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(None),
        Err(e) => return Err(e),
    };
    let (atr, protocol) = match connection_status(&card) {
        Ok(status) => status,
        Err(error) => {
            // No command or credential has run on this connection.
            let _ = release_public(card);
            return Err(error);
        }
    };
    Ok(Some(PcscCard {
        #[cfg(windows)]
        startup: startup::PublicRead::qualify(access, protocol, atr.parsed().ok()),
        card,
        atr,
        protocol,
        access,
    }))
}

/// A failed disconnect hands ownership back. Request LeaveCard again for
/// cleanup rather than immediately invoking the reset-on-drop fallback.
/// Never replay an APDU or report the failed read as successful.
pub(super) fn release_public(card: Card) -> Result<(), PcscError> {
    card.disconnect(Disposition::LeaveCard)
        .map_err(|(pending, error)| {
            let _ = pending.disconnect(Disposition::LeaveCard);
            error.into()
        })
}

/// A contactless reader can report a pseudo-ATR that is not ISO 7816.
/// Retain a rejected response only for detecting a change on warm start.
/// It never qualifies the card for a profile.
#[derive(PartialEq, Eq)]
enum ReaderAtr {
    Parsed(Atr),
    Rejected {
        reason: AtrError,
        response: [u8; pcsc::MAX_ATR_SIZE],
        used: usize,
    },
}

impl ReaderAtr {
    fn observe(bytes: &[u8]) -> Self {
        match Atr::new(bytes) {
            Ok(atr) => Self::Parsed(atr),
            Err(reason) => {
                let mut response = [0; pcsc::MAX_ATR_SIZE];
                response[..bytes.len()].copy_from_slice(bytes);
                Self::Rejected {
                    reason,
                    response,
                    used: bytes.len(),
                }
            }
        }
    }

    fn parsed(&self) -> Result<&Atr, AtrError> {
        match self {
            Self::Parsed(atr) => Ok(atr),
            Self::Rejected { reason, .. } => Err(*reason),
        }
    }
}

/// Decode each new PC/SC observation once. An invalid ATR cannot identify a
/// card, but it does not prevent the caller from releasing its connection.
fn connection_status(card: &Card) -> Result<(ReaderAtr, Protocol), PcscError> {
    let mut names = [0_u8; STATUS_NAMES_BUFFER_BYTES];
    let mut bytes = [0_u8; pcsc::MAX_ATR_SIZE];
    let status = card.status2(&mut names, &mut bytes)?;
    let protocol = status
        .protocol2()
        .ok_or_else(|| PcscError::Transport("connected card has no active protocol".into()))?;
    Ok((ReaderAtr::observe(status.atr()), protocol))
}

/// The single-protocol `Protocols` mask for an already-negotiated
/// [`Protocol`], for a reconnect that must not renegotiate.
pub(crate) const fn protocols_mask(protocol: Protocol) -> Protocols {
    match protocol {
        Protocol::T1 => Protocols::T1,
        // T=0 and the raw/undefined shapes reconnect as T=0; a
        // FINEID card is contact T=0 or contactless-as-T=1, both
        // covered by this and the `other_protocols_mask` fallback.
        Protocol::T0 | Protocol::RAW => Protocols::T0,
    }
}

/// The opposite single-protocol mask, tried when a reconnect on
/// the active protocol still reports the card unresponsive.
pub(crate) const fn other_protocols_mask(protocol: Protocol) -> Protocols {
    match protocol {
        Protocol::T1 => Protocols::T0,
        Protocol::T0 | Protocol::RAW => Protocols::T1,
    }
}

/// Whether a session opened with `access` may run a PIN sequence.
pub(super) fn pin_sequence_permitted(access: ReaderAccessCap) -> Result<(), PcscError> {
    match access {
        ReaderAccessCap::PinSequence => Ok(()),
        ReaderAccessCap::Read => Err(PcscError::NotAPinSession),
    }
}

/// Connected card wrapped around a `pcsc::Card`, opened with one
/// [`ReaderAccessCap`].
///
/// Standalone replay-safe commands run one PC/SC transaction each. A
/// credential command is refused on this type; it travels only
/// inside [`PcscCard::pin_sequence`], which a `PinSequence`
/// session alone can enter. Dropping the card releases the
/// handle through the `pcsc` crate's `Card` drop, which is
/// `SCardDisconnect(SCARD_RESET_CARD)`.
pub struct PcscCard {
    #[cfg(windows)]
    startup: Option<startup::PublicRead>,
    /// Owned `pcsc::Card` handle.
    pub(super) card: Card,
    /// Validated answer to reset, or the admission error from this connection.
    atr: ReaderAtr,
    /// Active protocol captured from `SCardStatus`.
    pub(super) protocol: Protocol,
    /// What the session was opened for; decides whether a PIN
    /// sequence may run on it.
    access: ReaderAccessCap,
}

impl PcscCard {
    /// Whether this connection negotiated T=1. A T=0 exchange must not
    /// be sent the case 4E envelope used for large protected image reads.
    #[must_use]
    pub const fn uses_t1(&self) -> bool {
        matches!(self.protocol, Protocol::T1)
    }

    /// Run one PIN-bearing command sequence inside a single PC/SC
    /// transaction and reset the card when it ends.
    ///
    /// `body` receives the only transport that accepts a credential
    /// command. The transaction begins before the body runs and
    /// ends with `SCARD_RESET_CARD` on every path out of the body,
    /// so the verified state a VERIFY established serves this
    /// sequence alone and does not outlive it. The card handle is
    /// consumed: nothing can be sent on it after the reset.
    ///
    /// # Errors
    /// [`PcscError::NotAPinSession`] when the session was opened
    /// with [`ReaderAccessCap::Read`]; the PC/SC error when the
    /// transaction cannot begin, or cannot end with the reset. In
    /// the last case the body's result is withheld, because the
    /// sequence did not deliver its guarantee, and the handle's
    /// release attempts the reset once more.
    pub fn pin_sequence<R>(
        self,
        body: impl FnOnce(PcscTransactionCard<'_, '_>) -> R,
    ) -> Result<R, PcscError> {
        pin_sequence_permitted(self.access)?;
        let Self {
            mut card, protocol, ..
        } = self;
        let result = {
            let tx = card.transaction()?;
            let result = body(PcscTransactionCard::new(&tx, protocol));
            tx.end(Disposition::ResetCard)
                .map_err(|(_ended_without_reset, error)| error)?;
            result
        };
        // The transaction's reset already cleared the card, so the
        // handle is released without a second reset. A refused
        // release hands the handle back; its drop releases it with
        // a reset.
        if let Err((card, _release_error)) = card.disconnect(Disposition::LeaveCard) {
            drop(card);
        }
        Ok(result)
    }

    /// Reset the card, returning it to its post-ATR state.
    ///
    /// # Errors
    /// `SCardReconnect` or the follow-up `SCardStatus` failing.
    pub fn reset(&mut self) -> Result<(), PcscError> {
        #[cfg(windows)]
        let _ = self.startup.take();
        // Reconnect on the protocol the card already negotiated
        // rather than re-offering the ANY mask: the card's
        // protocol has not changed across a power cycle, and the
        // ANY renegotiation is exactly what the no-name "Generic
        // EMV Smartcard Reader" firmware botches (it reports the
        // card unresponsive). Falls back to the other protocol on
        // that specific failure.
        let active = protocols_mask(self.protocol);
        match self
            .card
            .reconnect(ShareMode::Shared, active, Disposition::UnpowerCard)
        {
            Ok(()) => {}
            Err(pcsc::Error::UnresponsiveCard) => {
                self.card.reconnect(
                    ShareMode::Shared,
                    other_protocols_mask(self.protocol),
                    Disposition::UnpowerCard,
                )?;
            }
            Err(e) => return Err(e.into()),
        }
        (self.atr, self.protocol) = connection_status(&self.card)?;
        Ok(())
    }

    /// The answer to reset observed on connection or reset.
    ///
    /// # Errors
    /// Returns the original ATR validation error.
    pub fn atr(&self) -> Result<Atr, AtrError> {
        self.atr.parsed().cloned()
    }
}

impl core::fmt::Debug for PcscCard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PcscCard")
            .field("card", &"<pcsc handle>")
            .field("atr_valid", &self.atr.parsed().is_ok())
            .field("protocol", &self.protocol)
            .finish()
    }
}

impl crate::DocumentSession for PcscCard {
    type Channel<'a> = crate::PcscReadCard<'a>;

    fn read_document<R>(
        mut self,
        body: impl FnOnce(Self::Channel<'_>) -> R,
    ) -> Result<R, PcscError> {
        if self.access != ReaderAccessCap::Read {
            return Err(PcscError::Transport(
                "public read requires a read session".into(),
            ));
        }
        // End the public connection explicitly even if preparation or the
        // transaction fails. Dropping a raw pcsc::Card requests a reset.
        let result = self.public_transaction(body);
        let release = release_public(self.card);
        let value = result?;
        release?;
        Ok(value)
    }
}

impl PcscCard {
    fn public_transaction<R>(
        &mut self,
        body: impl FnOnce(crate::PcscReadCard<'_>) -> R,
    ) -> Result<R, PcscError> {
        // Only a cold Cosmo contact card may need its first public SELECT
        // repeated after a warm reset. Do that before locking the sequence.
        #[cfg(windows)]
        if self
            .startup
            .as_ref()
            .is_some_and(startup::PublicRead::needs_contact_select)
        {
            use refineid_pkcs15::fs::Pkcs15Ops as _;
            self.select_pkcs15_application()
                .map_err(|_| PcscError::Transport("contact application unavailable".into()))?;
        }
        let tx = self.card.transaction()?;
        let result = body(crate::PcscReadCard::new(&tx, self.protocol));
        tx.end(Disposition::LeaveCard).map_err(|(_, error)| error)?;
        Ok(result)
    }
}
